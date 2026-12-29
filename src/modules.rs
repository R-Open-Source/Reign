//! Runtime plug-ins. All imports are denied. Only the host owns durable storage.
use crate::{
    App, Shared,
    config::valid_id,
    error::{Error, Result},
};
use anyhow::{Context, ensure};
use axum::http::StatusCode;
use reign_module::{Request, Response as GuestResponse};
use rusqlite::{OptionalExtension, params};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::Path as FsPath,
    sync::Arc,
};
use wasmi::{
    Config, Engine, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder, TypedFunc,
};

const MAX_DOCUMENT: usize = 64 * 1024;
const MAX_OUTPUT: usize = 256 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    abi: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    pub routes: Vec<Route>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub method: String,
    pub path: String,
}

impl Route {
    pub fn operation(&self) -> String {
        format!(
            "{}.{}",
            self.path[1..].replace('/', "."),
            self.method.to_ascii_lowercase()
        )
    }

    pub fn scope(&self, id: &str) -> String {
        format!(
            "{id}:{}",
            if self.method == "GET" {
                "read"
            } else {
                "write"
            }
        )
    }
}

pub struct Plugin {
    pub manifest: Manifest,
    module: Module,
}

pub type Registry = BTreeMap<String, Arc<Plugin>>;

pub fn load(dir: &FsPath) -> anyhow::Result<Registry> {
    let mut cfg = Config::default();
    cfg.consume_fuel(true);
    let engine = Engine::new(&cfg);
    let mut registry = Registry::new();
    for file in fs::read_dir(dir).with_context(|| format!("无法打开模块目录 {}", dir.display()))?
    {
        let file = file?;
        let path = file.path();
        if path.extension().is_none_or(|ext| ext != "toml") {
            continue;
        }
        ensure!(
            registry.len() < 64
                && file.file_type()?.is_file()
                && file.metadata()?.len() <= 64 * 1024,
            "无效模块清单 {}",
            path.display()
        );
        let m: Manifest = toml::from_str(&fs::read_to_string(&path)?)
            .with_context(|| path.display().to_string())?;
        ensure!(
            m.abi == 1
                && valid_id(&m.id)
                && path.file_stem().and_then(|s| s.to_str()) == Some(&m.id)
                && !m.routes.is_empty()
                && !m.name.trim().is_empty()
                && !m.version.trim().is_empty(),
            "清单或模块版本不合法 {}",
            path.display()
        );
        let mut seen = HashSet::new();
        for route in &m.routes {
            ensure!(
                matches!(
                    route.method.as_str(),
                    "GET" | "POST" | "PUT" | "DELETE" | "PATCH"
                ) && route.path.starts_with('/')
                    && route.path[1..].split('/').all(valid_id)
                    && seen.insert((&route.method, &route.path)),
                "非法或重复的模块路由 {} {}",
                m.id,
                route.path
            );
        }
        let wasm = path.with_extension("wasm");
        let meta = wasm
            .symlink_metadata()
            .with_context(|| wasm.display().to_string())?;
        ensure!(
            meta.is_file() && meta.len() <= 8 * 1024 * 1024,
            "无效模块文件 {}",
            wasm.display()
        );
        let module =
            Module::new(&engine, fs::read(&wasm)?).with_context(|| wasm.display().to_string())?;
        ensure!(module.imports().len() == 0, "模块 {} 请求外部导入", m.id);
        let plugin = Plugin {
            manifest: m,
            module,
        };
        Instance::new(&plugin.module).with_context(|| wasm.display().to_string())?;
        registry.insert(plugin.manifest.id.clone(), Arc::new(plugin));
    }
    Ok(registry)
}

struct Instance {
    store: Store<StoreLimits>,
    memory: Memory,
    alloc: TypedFunc<u32, u32>,
    handle: TypedFunc<(), u64>,
}

impl Instance {
    fn new(module: &Module) -> anyhow::Result<Self> {
        let engine = module.engine();
        let limits = StoreLimitsBuilder::new()
            .memory_size(16 * 1024 * 1024)
            .instances(1)
            .memories(1)
            .tables(1)
            .table_elements(16_384)
            .build();
        let mut store = Store::new(engine, limits);
        store.limiter(|limits| limits);
        store.set_fuel(25_000_000)?;
        let instance = Linker::new(engine).instantiate_and_start(&mut store, module)?;
        let memory = instance
            .get_memory(&store, "memory")
            .context("缺少导出的 memory")?;
        let alloc = instance.get_typed_func(&store, "reign_alloc")?;
        let handle = instance.get_typed_func(&store, "reign_handle")?;
        Ok(Self {
            store,
            memory,
            alloc,
            handle,
        })
    }

    fn invoke(mut self, req: &Request) -> anyhow::Result<GuestResponse> {
        let bytes = serde_json::to_vec(req)?;
        let ptr = self.alloc.call(&mut self.store, bytes.len().try_into()?)?;
        self.memory.write(&mut self.store, ptr as usize, &bytes)?;
        let raw = self.handle.call(&mut self.store, ())?;
        let len = raw as u32 as usize;
        ensure!(len <= MAX_OUTPUT, "模块输出超限");
        let mut buffer = vec![0; len];
        self.memory
            .read(&self.store, (raw >> 32) as usize, &mut buffer)?;
        let res: GuestResponse = serde_json::from_slice(&buffer)?;
        ensure!(
            matches!(res.status,200..=203|400..=499|500..=599),
            "不支持的响应状态"
        );
        if res.save.is_some() {
            ensure!(
                req.method != "GET" && res.status < 300,
                "只读或失败的请求不能写入"
            );
        }
        Ok(res)
    }
}

impl App {
    pub fn registry(&self) -> Arc<Registry> {
        self.modules.read().unwrap().clone()
    }

    pub async fn reload(&self, session: crate::auth::Session) -> Result<()> {
        let _slot = self
            .reload_slot
            .try_acquire()
            .map_err(|_| Error::bad("正在重新加载，请稍后再试。"))?;
        let dir = self.cfg.module_dir.clone();
        let registry = tokio::task::spawn_blocking(move || load(&dir))
            .await?
            .map_err(|e| {
                eprintln!("模块加载失败 {e:#}");
                Error::bad("模块校验失败，已保留原版本。请检查服务端日志。")
            })?;
        if registry.keys().any(|id| self.managed.reserved(id)) {
            return Err(Error::bad("模块 ID 与受管服务冲突。"));
        }
        self.db
            .write(move |db| {
                session.check(db)?;
                crate::audit::record(
                    db,
                    &session.user.username,
                    "reign",
                    "modules.reload",
                    "success",
                    "",
                )?;
                Ok(())
            })
            .await?;
        *self.modules.write().unwrap() = Arc::new(registry);
        Ok(())
    }
}

pub async fn invoke(
    app: &Shared,
    identity: crate::auth::Identity,
    id: String,
    operation: &str,
    body: Value,
) -> Result<GuestResponse> {
    let registry = app.registry();
    let plugin = registry
        .get(&id)
        .cloned()
        .ok_or(Error::Api(StatusCode::NOT_FOUND, "module_not_found"))?;
    let route = plugin
        .manifest
        .routes
        .iter()
        .find(|r| r.operation() == operation)
        .ok_or(Error::Api(StatusCode::NOT_FOUND, "operation_not_found"))?;
    if !identity.granted(&route.scope(&id)) {
        return Err(Error::Api(StatusCode::FORBIDDEN, "insufficient_scope"));
    }
    let method = route.method.clone();
    let path = route.path.clone();
    let slot = app
        .module_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::Api(StatusCode::SERVICE_UNAVAILABLE, "module_busy"))?;
    let sub = identity.sub.clone();
    let key = id.clone();
    let (version, data) = app
        .db
        .run(move |db| {
            let record = db
                .query_row(
                    "SELECT version,data FROM module_data WHERE module_id=?1 AND user_id=?2",
                    params![key, sub],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
                )
                .optional()?;
            match record {
                None => Ok((0, Value::Null)),
                Some((version, data)) => Ok((
                    version,
                    serde_json::from_str(&data).context("模块数据损坏")?,
                )),
            }
        })
        .await?;
    let req = Request {
        sub: identity.sub.clone(),
        client_id: identity.client_id,
        method: method.to_string(),
        path,
        query: Vec::new(),
        body,
        data,
    };
    let mut res = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        Instance::new(&plugin.module)?.invoke(&req)
    })
    .await?
    .map_err(|_| Error::Api(StatusCode::BAD_GATEWAY, "module_failed"))?;
    if let Some(data) = res.save.take() {
        let text = data.to_string();
        if text.len() > MAX_DOCUMENT {
            return Err(Error::Api(
                StatusCode::PAYLOAD_TOO_LARGE,
                "document_too_large",
            ));
        }
        app.db
            .write(move |db| {
                // No database lock is held while the guest executes.
                let active: bool = db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM grants WHERE access_hash=?1
                 AND access_expires>unixepoch() AND expires>unixepoch())",
                    [&identity.hash],
                    |r| r.get(0),
                )?;
                if !active {
                    return Err(Error::unauthorized());
                }
                let updated = if version == 0 {
                    db.execute(
                        "INSERT OR IGNORE INTO module_data(module_id,user_id,data)
                     VALUES(?1,?2,?3)",
                        params![id, identity.sub, text],
                    )?
                } else {
                    db.execute(
                        "UPDATE module_data SET data=?3,version=version+1
                     WHERE module_id=?1 AND user_id=?2 AND version=?4",
                        params![id, identity.sub, text, version],
                    )?
                };
                if updated != 1 {
                    return Err(Error::Api(StatusCode::CONFLICT, "concurrent_update"));
                }
                Ok(())
            })
            .await?;
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn guest(code: &str) -> anyhow::Result<GuestResponse> {
        let dir = tempdir()?;
        fs::write(
            dir.path().join("preferences.toml"),
            include_str!("../modules/preferences/preferences.toml"),
        )?;
        fs::write(dir.path().join("preferences.wasm"), wat::parse_str(code)?)?;
        let registry = load(dir.path())?;
        let instance = Instance::new(&registry["preferences"].module)?;
        instance.invoke(&Request {
            sub: "alice".into(),
            client_id: "demo".into(),
            method: "GET".into(),
            path: "/settings".into(),
            query: vec![],
            body: Value::Null,
            data: Value::Null,
        })
    }

    fn program(body: &str) -> String {
        format!(
            r#"(module
            (memory (export "memory") 1)
            (func (export "reign_alloc") (param i32) (result i32) i32.const 2048)
            (func (export "reign_handle") (result i64) {body})
        )"#
        )
    }

    fn returning(json: &str) -> String {
        let mut source = program(&format!("i64.const {}", json.len()));
        source.pop();
        source.push_str(&format!(
            r#"(data (i32.const 0) "{}"))"#,
            json.replace('"', r#"\22"#)
        ));
        source
    }

    #[test]
    fn declared_route_and_valid_response() {
        let res = guest(&returning(r#"{"status":200,"body":{"ok":true}}"#)).unwrap();
        assert_eq!(res.body["ok"], true);
        assert_eq!(res.status, 200);
    }

    #[test]
    fn no_host_functions_or_missing_exports() {
        let source =
            program("i64.const 1").replace("(module", r#"(module (import "host" "read" (func))"#);
        assert!(guest(&source).unwrap_err().to_string().contains("外部导入"));
        assert!(guest("(module)").is_err());
    }

    #[test]
    fn memory_and_execution_are_bounded() {
        assert!(guest(&program("i64.const 1").replace(") 1)", ") 300)")).is_err());
        assert!(guest(&program("(loop br 0) unreachable")).is_err());
        assert!(guest(&program("i64.const 1000000")).is_err());
        assert!(guest(&program("i64.const -4294967295")).is_err());
    }

    #[test]
    fn guest_cannot_write_via_get_or_redirect_the_user() {
        for json in [
            r#"{"status":200,"body":null,"save":{"x":true}}"#,
            r#"{"status":302,"body":{}}"#,
            r#"{"status":200,"body":{},"headers":{}}"#,
        ] {
            assert!(guest(&returning(json)).is_err());
        }
    }

    #[test]
    fn manifest_is_strict() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("preferences.toml");
        let template = include_str!("../modules/preferences/preferences.toml");
        for invalid in [
            template.replace("abi = 1", "abi = 2"),
            template.replace("preferences", "../other"),
            template.replace("PUT", "GET"),
            template.replace("/settings", "/../admin"),
            template.replace("GET", "TRACE"),
        ] {
            fs::write(&file, invalid).unwrap();
            let message = load(dir.path()).err().unwrap().to_string();
            assert!(message.contains("清单") || message.contains("路由"));
        }
    }
}
