# 开发服务模块

本章适用于 Reign 的 Wasm ABI v1。需要独立进程、长连接或自行管理数据文件的软件，使用[原生服务接入方式](services.md)。

Reign 启动时扫描模块目录，管理员也能在「Wasm 模块」里热更新。每个模块由同名的 TOML 清单和 Wasm 文件组成。宿主验证客户端令牌、区分用户、保存数据，模块只处理本次请求。

## 示例

[偏好同步](../modules/preferences)是一个完整示例。将下列清单保存为 `plugins/preferences.toml`，编译产物放在 `plugins/preferences.wasm`。

```toml
abi = 1
id = "preferences"
name = "偏好同步"
version = "0.1.0"

[[routes]]
method = "GET"
path = "/settings"

[[routes]]
method = "PUT"
path = "/settings"
```

模块 ID 和路径段仅允许 1 至 64 位小写英文字母、数字及短横线。清单的文件名与 ID 必须一致。路由使用精确路径，方法支持 GET、POST、PUT、PATCH、DELETE。这些方法和路径用于兼容模块 ABI，对外通过 Route 调用。将路径去掉前导斜杠，按点连接各段，再加小写方法名。例如 `PUT /settings` 对应 `preferences / 1 / settings.put`。不提供 HTTP 业务接口。

在客户端申请 `preferences:read preferences:write` 并通过 [reign-client](oauth.md) 登录后，验证同一用户的写入与读取。

```rust
use reign_client::route::{Open, Mode, Codec, Protection};
let conn = client.connect(&tokens).await?;
let op = |name: &str| Open::new("preferences", 1, name, Mode::Unary,
                                Codec::Json, Protection::Transport, 5000);
conn.unary(op("settings.put"), r#"{"theme":"night","language":"zh-CN"}"#).await?;
let result = conn.unary(op("settings.get"), "{}").await?;
conn.close();
```

## 编写新模块

1. 在 `modules/` 下创建独立的 Rust 库，加入 Cargo 工作区。参考[示例清单](../modules/preferences/Cargo.toml)，设置 `crate-type = ["cdylib"]` 并依赖 `reign-module`。
2. 实现 `fn handle(req: Request) -> Response`，使用 `reign_module::export!(handle)` 导出入口。用 `cargo build --release --target wasm32-unknown-unknown -p <包名>` 编译模块。其他语言可自行实现下面的 ABI。
3. 将新模块的两个文件放入 `plugins/`。添加新的客户端或扩大授权白名单时，更新 `reign.toml` 并重新创建容器。仅更换业务模块时直接重新加载，无需编译或重启主服务。
4. 升级前检查模块来源和 ID，先写完新的 Wasm，再替换清单。用 `docker compose exec reign /reign check` 验证磁盘内容，随后在管理页面重新加载。全部清单通过校验后才替换运行中的模块集合。加载失败会保留内存里的上一版，重启前需要修复磁盘上的文件。
5. 卸载时移走清单和 Wasm，再重新加载。对应路由停止服务，原数据保留。重新使用相同 ID 将继承原数据和仍有效的授权，不要把旧 ID 分配给其他业务。

## ABI v1 和隔离边界

每次请求使用全新 Wasm 实例，不提供 WASI、宿主函数、文件系统或网络导入。模块无需处理 Cookie、密码、令牌或数据库连接。宿主只传入经校验的用户标识和客户端 ID、路由、请求 JSON 和用户数据。例如下列输入。

```json
{
  "sub": "user-id",
  "client_id": "reign-cli",
  "method": "PUT",
  "path": "/settings",
  "query": [],
  "body": {"theme": "night"},
  "data": {"theme": "day"}
}
```

处理结果是一个 JSON 对象。下例返回成功，并请求宿主保存新的文档。

```json
{"status":200,"body":{"saved":true},"save":{"theme":"night"}}
```

- 省略 `save` 保持原值。第一次读取的 `data` 是 null。状态码支持 200 至 203、400 至 499 和 500 至 599。GET 或失败响应携带写操作会被拒绝。宿主只返回 JSON，模块无法设置浏览器 Cookie 或发起重定向。
- 存储按 `(module_id, sub)` 分区。相同用户在不同获授权客户端之间共享该模块的文档。提交时重新检查令牌，文档在处理期间被并发修改会返回 `CONFLICT`，客户端需重新读取再合并。
- 每个模块文件最多 8 MiB，清单和 JSON 请求体各最多 64 KiB。每用户每模块一份不超过 64 KiB 的 JSON 文档。每个实例最多 16 MiB 线性内存、2500 万 Wasmi fuel，模块返回的序列化结果最多 256 KiB，Route 单条 JSON 响应上限为 64 KiB。最多同时执行 8 个模块请求。
- 该版本适合设置、进度或小规模个人状态。大型附件、共享数据库、后台常驻任务、原生网络中继等需要额外的宿主能力。只安装受信任的模块。

非 Rust 实现须导出 32 位线性内存 `memory`、`reign_alloc(i32) -> i32` 和 `reign_handle() -> i64`。宿主调用 alloc 分配输入长度对应的缓冲区，将 UTF-8 JSON 写入返回的地址，再调用 handle。返回值高 32 位为输出地址，低 32 位为字节长度。宿主复制输出后释放整个实例。
