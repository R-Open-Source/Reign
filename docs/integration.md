# R Open Source 统一接入规范 v2

适用版本为 **Reign v0.4.0-pre.1** 和配套的 `reign-service`、`reign-package`、`reign-client`。原生服务的清单升级为 v2，Route 线协议与 C ABI 仍为 v1。旧的 v1 原生服务可以继续运行。Wasm 模块使用[独立的 ABI 和存储接口](modules.md)。

## 最小交付物

每个软件在自己的仓库维护 `server/`。管理员只部署 Reign，在服务中心导入或从签名目录选取 `.reign` 包。安装服务不会新增 Docker 容器、公开端口或 Compose 配置项。

| 交付物 | 由软件仓库维护 | Reign 负责 |
| --- | --- | --- |
| `service.toml` | 产品、服务、协议、权限、操作、资源需求与配置模式 | 签名校验、权限预览、版本准入、分配资源 |
| `clients.toml` | 各平台公开客户端、准确回调地址、允许的 scope | OAuth 登录、授权、令牌轮换与撤销 |
| `server/src/` | 业务逻辑、SQL、迁移、设备或对象授权、幂等语义 | 进程、私有 Route 连接、注册、健康检查、调用上下文 |
| 两个 Linux 制品 | amd64、arm64 静态程序，分别打包签名 | 核对 CPU 和摘要，在数据副本上切换版本 |
| 验收用例 | 旧格式样本、两个用户、拒绝场景、断线和恢复比对 | [跨服务测试示例](../tests/services.py)和[上版迁移示例](../tests/previous.py) |

直接参考可运行的 [relay-lab](../examples/relay-lab/src/main.rs)、[完整服务清单](../examples/relay-lab/service.toml)和[客户端清单](../examples/relay-lab/clients.toml)。操作、重试、签名及安装细则见[原生服务发布规范](services.md)。

### 引入 SDK

在产品的 `server/Cargo.toml` 中固定预发布标签，提交 `Cargo.lock`。首次构建按目标架构拉取签名的 [Route SDK](route-sdk.md)。通过 `reign_service::route` 使用配套类型，避免重复链接。SQLite 默认随 SDK 编译，不需要独立数据库容器。

```toml
[dependencies]
anyhow = "1"
serde = { version = "1", features = ["derive"] }
reign-service = { git = "https://github.com/R-Open-Source/Reign.git", tag = "v0.4.0-pre.1" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

客户端在自己的依赖中选择同一标签的 `reign-client`。本地联调可以把 Git 依赖替换为 `{ path = "../../Reign/crates/reign-service" }`。不需要数据库时可使用 `default-features = false`，并省略清单里的 `[database]`。使用 SDK 重新导出的 `reign_service::rusqlite` 以保持事务和连接类型一致。

在产品仓库根目录先校验清单。此步无需签名私钥，不执行服务程序。使用发布包中的 `bin/reign-pack` 或从 Reign 仓库编译。

```sh
reign-pack check --dir server
cargo test --locked --manifest-path server/Cargo.toml
```

## 一份清单如何声明资源

以下是 `service.toml` 的头部和资源段。打包前还要添加 `[[capabilities]]`、`[[operations]]` 和独立的 `clients.toml`。清单中的 `release` 是产品版本。请用产品自己的永久 ID 和版本号。

```toml
manifest_version = 2
app_id = "reader"
service_id = "reader-sync"
name = "阅读同步"
release = "1.0.0-pre.1"
min_reign = "0.4.0-pre.1"
kind = "service"
route_major = 1
api_major = 1
data_version = 1
isolation = "personal"

[database]
engine = "sqlite"
schema_version = 1
backup_before_migration = true

[storage]
files = true
cache = true
max_size_mb = 4096
cache_max_mb = 128

[logging]
level = "info"
retention_days = 14
max_size_mb = 64

[audit]
enabled = true

[config.read_only]
kind = "boolean"
label = "只读模式"
default = false

[config.batch_size]
kind = "integer"
label = "每批条数"
default = 50
min = 1
max = 200

[config.access_key]
kind = "secret"
label = "可选的业务密钥"
```

| 声明 | 含义和限制 |
| --- | --- |
| `manifest_version` | v2 必须有 `[storage]` 表。无文件需求时保留空表。v1 只接受旧的 `storage = "none"` 或 `"service"` |
| `[database]` | 可省略。引擎为 `sqlite`，结构版本从 1 开始，迁移前备份默认开启。缺少已初始化的库、检测到降级或声明不匹配时拒绝切换 |
| `data_version` | 整体业务数据格式，从 1 起。改变文件布局或数据含义时递增。能迁移旧版本时显式填写 `migrate_from = [1]` 等，要求每个版本均更低且不重复 |
| `[storage]` | `files` 与 `cache` 默认关闭。持久文件默认不限额，缓存默认 256 MiB。仅启用的区域能声明容量，单位 MiB，范围 1 至 16777216，按整个服务计 |
| `[logging]` | 默认 info、14 天、64 MiB。可用级别依次为 trace、debug、info、warn、error。天数 1 至 365，容量 1 至 4096 MiB。管理员设置优先 |
| `[audit]` | `enabled = true` 开启请求关联的业务审计。宿主独立记录账号、授权、安装、配置、备份和日志导出 |
| `[config.*]` | 最多 32 项，键为小写英文字母开头的 1 至 48 位小写字母、数字或下划线。类型为 `string`、`integer`、`boolean`、`choice`、`secret`。每项声明 `label`，除密钥外都要有合法默认值 |

整数可以用 `min`、`max`，枚举必须用 `choices` 指定 1 至 32 个不重复的合法字符串。普通字符串与密钥最多 1024 个 UTF-8 字节，禁止控制字符。密钥不可打包默认值。解析后的配置 JSON 总大小不超过 32 KiB。未设置的密钥不会出现在配置中，Rust 字段应使用 `Option<String>`。需要密钥才能工作的服务应支持先安装再配置，并在未配置时拒绝相关业务操作。

### 服务启动顺序

1. 只读一次 `Bootstrap::read()?`。引导通过 stdin 交付，包含一次性凭据和资源描述。不要打印、复制或保存完整引导。v2 的工作目录是临时目录，停机后可丢弃。
2. 读取 `bootstrap.resources()?` 和 `bootstrap.config::<Config>()?`。在注册前完成迁移和校验。启动及迁移失败应返回错误并退出。v2 从交付引导到注册和探测的预算为 120 秒。
3. 只取已声明的 `database`、`files`、`cache` 和 `audit`。未声明的资源会返回错误。不得自行拼宿主路径、读取其他服务或账号库、要求部署者配置数据库 URL。
4. `bootstrap.serve(Arc::new(handler)).await` 建立本机双向认证 Route 连接。SDK 处理实例注册、租约和健康探测。Reign 复核 SQLite 结构版本和完整性，提交活动版本后才接受流量。
5. 每次调用用 `CallContext::from_open(&call.open)?` 获取宿主下发的用户、权限和 `space_id`。先检查操作、授权范围和资源归属。业务请求体不能指定用户、权限或文件根目录。Reign 登录本身不授予设备控制权。

### 数据库和事务

单个服务拥有一份业务库。Reign 管理文件位置和版本切换，服务维护表、索引和迁移。按 `space_id` 分区，每次读写都带上该条件。输入的对象 ID 只在当前空间查找。迁移数组第一项把版本 0 升到 1，第二项把 1 升到 2，以此类推。长度必须等于 `schema_version`。

```rust
use reign_service::{Bootstrap, ServiceDb, rusqlite::Transaction};

fn schema_1(tx: &Transaction<'_>) -> anyhow::Result<()> {
    tx.execute_batch(
        "CREATE TABLE progress(
           space TEXT NOT NULL, book TEXT NOT NULL, page INTEGER NOT NULL,
           PRIMARY KEY(space, book)
         ) STRICT;"
    )?;
    Ok(())
}

async fn open(b: &Bootstrap) -> anyhow::Result<ServiceDb> {
    b.database(&[schema_1]).await
}
```

SDK 只运行尚未执行的步骤，在同一个 SQLite 事务中更新 `PRAGMA user_version` 并核对外键。迁移函数使用传入的事务，禁止自行提交、改写版本或修改其他库。`db.run(move |conn| …).await` 和 `db.transaction(move |tx| …).await` 由阻塞线程执行，同一连接串行访问。先提取拥有所有权的参数，事务中不等待网络。

### 文件和缓存

`bootstrap.files()?` 与 `bootstrap.cache()?` 返回独立的 `FileStore`。用 `put(space, key, reader)` 流式写入，成功后原子替换。`open` 返回只读文件或空值，`list` 返回按键排序的列表，`remove` 删除单个对象。`used_bytes` 重新统计占用，`quota_bytes` 返回可选上限。这些是同步 API，放在阻塞线程中使用。

空间和键各为 1 至 180 个 ASCII 字母、数字、点、下划线或短横线，首字符不能是点。空间取自可信上下文，文件键由服务生成。原书名、文件路径和用户输入应放在元数据中。写入新键后，在 SQL 事务里切换引用，提交后再清理旧对象。文件与数据库没有跨介质事务，产品应设计孤立文件回收、去重和并发读取策略。

持久文件由 SDK 整体替换，不允许就地修改。升级副本和迁移前快照可硬链接只读文件，文件系统不支持时回退到复制。手动备份独立复制。缓存随时可清理，不纳入备份。组件必须能在空缓存、旧缓存或恢复后的数据上启动。

### 配置、日志和审计

`config::<T>()` 使用声明和管理员覆盖值反序列化。保存配置会先做类型与范围检查。运行中的服务会在候选副本上重启，失败时保留原配置。停用中的服务在下次启动时验证。密钥通过 AES-256-GCM 加密保存，绑定服务和配置键。界面只显示是否已设置，留空保留，明确勾选后清除。业务私钥、凭据和未加密内容不得进入普通配置、日志和审计。

```rust
use reign_service::{Audit, CallContext, LogEvent, LogLevel, Outcome, route};

async fn after_write(audit: &Audit, ctx: &CallContext<'_>) -> route::Result<()> {
    audit.record(ctx, "progress.write", Outcome::Success)
        .await.map_err(|_| route::Code::OutcomeUnknown)?;
    let _ = LogEvent::new(LogLevel::Info, "已保存阅读进度")
        .request(ctx, "progress.put")
        .emit();
    Ok(())
}
```

- `LogEvent` 写一行长度不超过 4096 字节的结构化 stdout。可附加 `elapsed(ms)` 和 `error_code(code)`。普通 stdout、stderr 默认按 info、error 收集。宿主补充版本、实例、时间，并单独记录 Route 调用、用户标识、耗时和结果。输出仅用于诊断，繁忙时可能丢弃。
- 业务审计通过同一条双向认证的内部连接发送 `instances.audit`。仅允许当前已注册的实例关联其处理中请求，宿主绑定真实服务、用户和操作。事件动作使用 1 至 96 字节的小写字母、数字、下划线或短横线片段，以点分隔，结果取 `Success`、`Denied` 或 `Failure`。在业务请求返回前等待确认。
- 审计确认表示宿主已提交记录。业务库与宿主审计库分别提交。业务写入已完成但确认丢失时，按结果未知处理。对可重试写入将幂等键与结果一并持久化，禁止盲目重放副作用。
- 诊断日志只记录必要的状态，禁止终端输入输出、剪贴板、书籍正文、屏幕、设备密钥、令牌、回调 URL 和文件内容。宿主的脱敏和长度检查只是额外保护。所有原生服务共用容器的 OS 用户，必须与 Reign 同等可信。SDK 的命名空间及配额不能隔离恶意本机进程。

## 旧版服务如何迁移

v1 包继续使用原引导和 `data_dir`，不注入 v2 字段。带旧数据的服务第一次切换到 v2 时保持相同的 `app_id`、`service_id`、客户端 ID 和签名发布者。提高发行版本，调整数据格式时提高 `data_version` 并声明支持迁入的旧格式。旧数据库与文件的转换逻辑放在产品仓库。

升级或恢复时，`bootstrap.resources()?.previous` 提供旧清单版本、旧业务数据版本、可选旧 SQLite 版本和 `restoring` 标记。首次安装或普通重启通常为空。`bootstrap.data_dir` 在迁移时指向本次副本。只按产品已知的旧布局读取，转换到 SDK 分配的资源后再注册。[示例迁移](../examples/relay-lab/src/main.rs)把旧版按个人空间命名的 JSON 文件导入受管文件区与 SQLite。迁移应可重入，避免对其他设备或外部系统产生不可回滚的操作。

恢复时使用当前已签名程序。只接受同产品、同服务、同发布者、可兼容或可向前迁移的数据。禁止自动降低数据库结构版本。服务恢复会先保留当前状态，成功后撤销该服务的客户端授权。恢复点、整卷灾备及停机要求见[备份恢复手册](recovery.md)。

## 给三个产品的分工建议

| 产品 | 业务数据库 | 持久文件与缓存 | 业务审计示例 |
| --- | --- | --- | --- |
| Rift | 设备关系、连接元数据、同步游标 | 按需保存加密对象，缓存可重建索引 | `device.pair`、`device.revoke`、`transfer.delete` |
| Rime | 书目、进度、书签、版本与对象引用 | 原书与附件用持久文件，缩略图和索引用缓存 | `library.import`、`book.delete` |
| Remote | 可信设备、访问策略、会话授权 | 可无持久文件，仅按需使用缓存 | `device.approve`、`session.deny`、`device.revoke` |

这些动作名和业务拆分是接入建议。各产品自行确定实体模型、设备验证、资源授权和端到端内容保护。Reign 没有内置产品分支。

### 提交接入前的验收

- 两个账号的同名对象互不可见，伪造空间、错误权限、已撤销的令牌和错误的保护级别均拒绝。
- 新库初始化、旧库升级、重复启动、失败回退、旧格式恢复均可复跑，数据库降级和丢失不能静默创建空库。
- 文件越界、符号链接、超过配额和中断写入均不会破坏旧对象。删除缓存后服务仍能正常工作。
- 配置错误不会提交，密钥不回显。按请求 ID 能串起日志、服务调用和审计。业务审计未确认不能冒充成功。
- 两个 Linux 架构各自验证签名包、安装、更新和重启。全程只需一个 Reign 实例。
