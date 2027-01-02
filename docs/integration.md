# R Open Source 统一接入规范 v3

适用 **Reign v0.5.3-pre.1** 和同标签的 `reign-service`、`reign-package`、`reign-client`。受管服务只加载 v3 签名包。Route 线协议与 C ABI 仍为 v1。旧版 SQLite 实例先[离线迁移](recovery.md#从-sqlite-离线迁移)，旧服务必须改造后重新签名。Wasm 模块保留[原有接口](modules.md)，数据由宿主写入 PostgreSQL。

## 三个产品先改哪些地方

| 接入点 | Rift | Rime | Remote |
| --- | --- | --- | --- |
| 包和客户端清单 | `server/reign/` | `server/` | `server/` |
| 保留的产品与服务 ID | `rift` | `rime` | `remote` |
| 客户端 ID | `rift-desktop`、`rift-android`、`rift-ios` | `rime-desktop`、`rime-android`、`rime-ios`、`rime-pico` | `remote-desktop`、`remote-mobile` |
| 业务权限 | `rift:connect`、`rift:sync`、`rift:manage` | `rime:read`、`rime:write` | `remote:connect` |
| 上版业务格式 / SQLite 结构 | 1 / 1 | 1 / 2 | 2 / 1 |
| 新格式建议 | `data_version = 2`，`migrate_from = [1]` | `data_version = 2`，`migrate_from = [1]` | `data_version = 3`，`migrate_from = [2]` |

以上是改造起点，按实际已发布的格式覆盖可导入版本。三方都要保持签名发布者和原客户端归属，提升软件自己的 `release`。后台只安装通过签名和新清单校验的包。

1. 客户端采用[内置 Route 登录](native-login.md)。扫码和粘贴共用 [ConnectionLink 接入规范](native-login.md#扫码与粘贴链接)。通用码核对根指纹，设备专属码使用本机公钥申请、由本机私钥解封。在每个受信任的自有客户端清单增加 `native_login = true`，支持直连或通过[在线可信目录](deployment.md#在线可信目录)使用永久 ID，首次核验指纹。使用在线目录时实现 `DirectoryCheckpoint` 保存版本。使用 `NativeClient` 的 `begin`、`approve`、`connect` 和 `refresh`。不再依赖本机 Portal。业务开关和设备配对均由产品决定。
2. 服务端使用 `manifest_version = 3`。数据库声明为 `postgresql`，以 SQLx 异步参数化查询重写旧 SQL。PostgreSQL 的 `schema_version` 重新从 1 建立。使用旧行迁移接口处理已有数据。
3. Rime 将原书和附件改用异步 `FileStore`。Rift、Remote 当前没有持久文件需求，保留 `files = false` 即可。不要将 S3 密钥或数据库地址引入产品配置。

存储由 Reign 统一设置。声明 `files = true` 的组件会在安装前检查主机的 S3 配置，缺失时可从服务中心进入「配置存储」。管理员可使用[配套 RustFS 或外部 S3](deployment.md#配套部署)。产品继续使用现有 `FileStore` 和 PostgreSQL 接口，不需要区分存储后端或为每个产品创建新桶。

## 可选的 UDP 来源

从本版起，服务可按操作申请 [UDP 来源](services.md#按操作申请-udp-来源)。仅当管理员批准了声明该权限的操作，且调用方通过 QUIC 连接网关时，服务 SDK 的 `CallContext::udp_source` 才有值。网络探测、会话归属和数据发送由产品实现。Reign 不开放公共 STUN 服务。

## 最小交付物

每个软件在自己的仓库维护 `server/`。管理员只部署 Reign，在服务中心选取 GitHub 自动发现的 `.reign` 包并审核权限，也可以使用自建目录或离线导入。安装服务不会新增 Docker 容器、公开端口或 Compose 配置项。仓库名、标签、签名和制品文件名须符合[GitHub 自动发现规则](services.md#github-自动发现)。

| 交付物 | 由软件仓库维护 | Reign 负责 |
| --- | --- | --- |
| `service.toml` | 产品、服务、协议、权限、操作、资源需求与配置模式 | 签名校验、权限预览、版本准入、分配资源 |
| `clients.toml` | 各平台公开客户端、原生登录开关、允许的 scope | Route 原生登录和 OAuth 登录、授权、令牌轮换与撤销 |
| `server/src/` | 业务逻辑、SQL、迁移、设备或对象授权、幂等语义 | 进程、私有 Route 连接、注册、健康检查、调用上下文 |
| 两个 Linux 制品 | amd64、arm64 静态程序，分别打包签名 | 核对 CPU 和摘要，在数据副本上切换版本 |
| 验收用例 | 旧格式样本、两个用户、拒绝场景、断线和恢复比对 | [跨服务测试示例](../tests/services.py)和[上版迁移示例](../tests/previous.py) |

直接参考可运行的 [relay-lab](../examples/relay-lab/src/main.rs)、[完整服务清单](../examples/relay-lab/service.toml)和[客户端清单](../examples/relay-lab/clients.toml)。操作、重试、签名及安装细则见[原生服务发布规范](services.md)。

### 引入 SDK

在产品的 `server/Cargo.toml` 中固定预发布标签，提交 `Cargo.lock`。首次构建按目标架构拉取签名的 [Route SDK](route-sdk.md)。通过 `reign_service::route` 使用配套类型，避免重复链接。Reign 统一管理 PostgreSQL 和 S3，软件无需独立配置基础设施。

```toml
[dependencies]
anyhow = "1"
serde = { version = "1", features = ["derive"] }
reign-service = { git = "https://github.com/R-Open-Source/Reign.git", tag = "v0.5.3-pre.1" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

客户端在自己的依赖中选择同一标签的 `reign-client`。本地联调可以把 Git 依赖替换为 `{ path = "../../Reign/crates/reign-service" }`。不需要数据库时可使用 `default-features = false`，并省略清单里的 `[database]`。使用 SDK 重新导出的 `reign_service::sqlx` 以保持事务和连接类型一致。

在产品仓库根目录先校验清单。此步无需签名私钥，不执行服务程序。使用发布包中的 `bin/reign-pack` 或从 Reign 仓库编译。

```sh
reign-pack check --dir server
cargo test --locked --manifest-path server/Cargo.toml
```

## 一份清单如何声明资源

以下是 `service.toml` 的头部和资源段。打包前还要添加 `[[capabilities]]`、`[[operations]]` 和独立的 `clients.toml`。清单中的 `release` 是产品版本。请用产品自己的永久 ID 和版本号。

```toml
manifest_version = 3
app_id = "reader"
service_id = "reader-sync"
name = "阅读同步"
release = "1.0.0-pre.1"
min_reign = "0.5.0-pre.1"
kind = "service"
route_major = 1
api_major = 1
data_version = 1
isolation = "personal"

[database]
engine = "postgresql"
schema_version = 1
backup_before_migration = true

[storage]
backend = "s3"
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
| `manifest_version` | v3 必须有 `[storage]` 表。无文件需求时保留空表。`files = true` 时必须写 `backend = "s3"`，否则省略 `backend` |
| `[database]` | 可省略。引擎只允许 `postgresql`，结构版本从 1 开始，迁移前备份默认开启。缺少已初始化的库、检测到降级或声明不匹配时拒绝切换 |
| `data_version` | 整体业务数据格式，从 1 起。改变文件布局或数据含义时递增。能迁移旧版本时显式填写 `migrate_from = [1]` 等，要求每个版本均更低且不重复 |
| `[storage]` | `files` 与 `cache` 默认关闭。持久文件默认不限额，缓存默认 256 MiB。仅启用的区域能声明容量，单位 MiB，范围 1 至 16777216，按整个服务计 |
| `[logging]` | 默认 info、14 天、64 MiB。可用级别依次为 trace、debug、info、warn、error。天数 1 至 365，容量 1 至 4096 MiB。管理员设置优先 |
| `[audit]` | `enabled = true` 开启请求关联的业务审计。宿主独立记录账号、授权、安装、配置、备份和日志导出 |
| `[config.*]` | 最多 32 项，键为小写英文字母开头的 1 至 48 位小写字母、数字或下划线。类型为 `string`、`integer`、`boolean`、`choice`、`secret`。每项声明 `label`，除密钥外都要有合法默认值 |

整数可以用 `min`、`max`，枚举必须用 `choices` 指定 1 至 32 个不重复的合法字符串。普通字符串与密钥最多 1024 个 UTF-8 字节，禁止控制字符。密钥不可打包默认值。解析后的配置 JSON 总大小不超过 32 KiB。未设置的密钥不会出现在配置中，Rust 字段应使用 `Option<String>`。需要密钥才能工作的服务应支持先安装再配置，并在未配置时拒绝相关业务操作。

### 服务启动顺序

1. 只读一次 `Bootstrap::read()?`。引导通过 stdin 交付，包含一次性凭据和资源描述。不要打印、复制或保存完整引导。v3 的工作目录是临时目录，停机后可丢弃。
2. 读取 `bootstrap.resources()?` 和 `bootstrap.config::<Config>()?`。运行 PostgreSQL 结构迁移并准备处理器。启动及迁移失败应返回错误并退出。从交付引导到就绪默认 180 秒，超时由宿主终止候选实例。
3. 只取已声明的 `database`、`files`、`cache` 和 `audit`。未声明的资源会返回错误。不得自行拼宿主路径、读取其他服务或账号库、要求部署者配置数据库 URL。
4. `bootstrap.serve(Arc::new(handler)).await` 建立本机双向认证 Route 连接。需要 S3 校验或旧数据导入时改用 `bootstrap.serve_with_init(handler, future).await`，初始化在注册后、发布前运行。SDK 处理注册、续租、就绪和健康探测。Reign 复核迁移表和旧行消费状态，提交活动版本后才接受流量。
5. 每次调用用 `CallContext::from_open(&call.open)?` 获取宿主下发的用户、权限和 `space_id`。先检查操作、授权范围和资源归属。业务请求体不能指定用户、权限或文件根目录。Reign 登录本身不授予设备控制权。

### 数据库和事务

每个服务的活动版本有独立登录角色与 PostgreSQL 业务库。更新、配置切换和恢复使用新的数据库及角色，服务应从每次引导读取配置。`ServiceDb` 是 `sqlx::PgPool`，默认至多 4 个连接。组件负责表、索引、查询和迁移。所有读写按可信 `space_id` 分区。

```rust
use reign_service::{Bootstrap, ServiceDb, sqlx};

const V1: &str = "CREATE TABLE progress(
  space TEXT NOT NULL, book TEXT NOT NULL, page INTEGER NOT NULL,
  PRIMARY KEY(space, book)
)";

async fn open(b: &Bootstrap) -> anyhow::Result<ServiceDb> {
    b.database(&[V1]).await
}

async fn save(db: &ServiceDb, space: &str, book: &str, page: i32) -> anyhow::Result<()> {
    let mut tx = db.begin().await?;
    sqlx::query("INSERT INTO progress(space, book, page) VALUES($1, $2, $3)
                 ON CONFLICT(space, book) DO UPDATE SET page = excluded.page")
        .bind(space).bind(book).bind(page).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
```

迁移数组第 1 项把版本 0 升到 1，长度必须等于 `schema_version`。SDK 在一个事务里检查 `public.reign_migrations` 的顺序与 SHA-256，执行新增 SQL。已执行的文本连空白都不要改，修正时追加新版本。禁止在迁移 SQL 里自行提交、跨库或修改 SDK 表。产品 SQL 使用 `$1` 形式的占位符、`BYTEA` 和明确的列类型，去掉 SQLite 专用的 PRAGMA、STRICT 和行号假设。

### S3 文件和缓存

`bootstrap.files()?` 返回异步 `FileStore`。可在 `serve_with_init` 的初始化任务或业务处理器中使用。服务通过内部 mTLS Route 流委托 Reign 访问 S3。宿主根据实例绑定服务和代次，组件只能传入空间与逻辑键。每条数据消息最多 64 KiB。

```rust
use reign_service::{FileStore, ObjectInfo};
use tokio::io::{AsyncRead, AsyncWrite};

async fn put(files: &FileStore, space: &str, key: &str,
             source: impl AsyncRead + Unpin) -> anyhow::Result<ObjectInfo> {
    files.put(space, key, source).await
}

async fn get(files: &FileStore, space: &str, key: &str,
             temporary: impl AsyncWrite + Unpin) -> anyhow::Result<Option<ObjectInfo>> {
    files.get(space, key, temporary).await
}
```

| 方法 | 语义 |
| --- | --- |
| `put` | 完整收齐后上传不可变对象，再事务切换映射。返回原始字节 `size`、编码字节 `stored_bytes`、`codec` 和原文 `sha256` |
| `get` | 校验长度与原文摘要后输出。不存在时为 `None`，空文件是 `Some`。接收方先写临时文件，成功后再发布 |
| `list(space, after)` | 字节序，每页最多 128 项。若 `more` 为真，用最后一项作为下一页游标 |
| `remove(space, key)` | 删除当前映射，返回是否存在。仍被备份或其他代次引用的对象保留 |
| `usage()` | 返回整个服务当前代次的逻辑字节 `bytes`、编码字节 `stored_bytes`、可选的逻辑配额 `quota` |

宿主尝试 Zstandard 级别 3。只有节省超过 32 字节且至少 3% 才采用 `zstd`，否则保留 `identity`。客户端读写原始字节。压缩不提供加密，端到端加密内容由产品在加密前自行决定是否压缩。压缩后的大小不抵扣逻辑配额。

空间和键各为 1 至 180 个 ASCII 字母、数字、点、下划线或短横线，首字符不能是点。空间取自可信上下文，键由服务生成。原书名、目录和用户输入留在业务元数据中。先写新键，再在业务数据库事务中切换引用，提交后回收旧键。业务库与文件映射分别提交。应处理失败后的孤立对象、幂等和并发读取。断线时先查询最终状态。

`bootstrap.cache()?` 返回本地同步 `Cache`，仅用于可重建内容。`put`、`open`、`list`、`remove`、`used_bytes` 和 `quota_bytes` 可在阻塞任务中使用。缓存不进入备份。程序必须能在空缓存下启动。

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

旧 v1/v2 包在检查、安装和运行时均不准入。使用[离线迁移工具](recovery.md#从-sqlite-离线迁移)把旧主库、组件数据和文件导入空实例。服务保留归属并处于卸载状态。管理员安装更高版本的 v3 包时，宿主将该服务的旧表行置入候选业务库，文件已按原空间和键写入 S3。

1. 从 `bootstrap.resources()?.previous` 取得 `manifest_version`、`data_version`、旧 `schema_version` 和 `restoring`。只有旧清单版本低于 3 才走旧行导入。首次安装和普通重启不假设存在旧表。
2. 在 `serve_with_init` 中按 `relation, ordinal` 分批读取 `public.reign_legacy_rows(relation TEXT, ordinal BIGINT, data JSONB)`。每条 `data` 是以原列名为键的对象。整数、有限浮点、普通文本和 NULL 保留 JSON 类型。二进制为 `{"$bytes":"标准 Base64"}`，含 NUL 文本为 `{"$utf8":"标准 Base64"}`，非有限浮点为 `{"$float":"inf"}` 等。顺序号从 1 开始，仅用于遍历。旧的单文件空间布局在 `legacy_files` 中标识，文件键为 `imported`。
3. 产品显式转换已知表，校验行数、外键、每个空间和对象引用。在同一业务事务写入新表并删除成功消费的旧行。未知结构、缺失对象、失败或剩余行都不能声明成功。禁止直接执行旧 SQL 或丢弃未知行。宿主在候选版本成功后才清除主库暂存行。可参考[完整迁移示例](../examples/relay-lab/src/main.rs)。
4. 若首次导入量超过启动预算，先在副本验证迁移耗时，按[部署说明](deployment.md)配置启动上限。不要在请求第一次到达时才迁移。

恢复时使用当前已签名程序。只接受同产品、同服务、同发布者、可兼容或可向前迁移的数据。禁止自动降低数据库结构版本。服务恢复会先保留当前状态，成功后撤销该服务的客户端授权。恢复点、整卷灾备及停机要求见[备份恢复手册](recovery.md)。

## 给三个产品的分工建议

| 产品 | 业务数据库 | 持久文件与缓存 | 业务审计示例 |
| --- | --- | --- | --- |
| Rift | 设备关系、连接元数据、同步游标 | 按需保存加密对象，缓存可重建索引 | `device.pair`、`device.revoke`、`transfer.delete` |
| Rime | 书目、进度、书签、版本与对象引用 | 原书与附件用持久文件，缩略图和索引用缓存 | `library.import`、`book.delete` |
| Remote | 可信设备、访问策略、会话授权 | 可无持久文件，仅按需使用缓存 | `device.approve`、`session.deny`、`device.revoke` |

这些动作名和业务拆分是接入建议。各产品自行确定实体模型、设备验证、资源授权和端到端内容保护。Reign 没有内置产品分支。

### 提交接入前的验收

- 分别测试通用码与设备专属码的扫描、粘贴和取消。拒绝错误设备、被替换的指纹、过期密文及旧版本。确认登录前没有提交口令，关闭同步后仍能单独登录。
- 不启动 Portal 即可用内置登录完成授权、刷新、续期、撤销。拒绝不匹配的指纹、旧票据和超范围权限。
- 两个账号的同名对象互不可见，伪造空间、错误权限、已撤销的令牌和错误的保护级别均拒绝。
- 新库初始化、旧库升级、重复启动、失败回退、旧格式恢复均可复跑，数据库降级和丢失不能静默创建空库。
- 文件越界、符号链接、超过配额和中断写入均不会破坏旧对象。删除缓存后服务仍能正常工作。
- 配置错误不会提交，密钥不回显。按请求 ID 能串起日志、服务调用和审计。业务审计未确认不能冒充成功。
- 两个 Linux 架构各自验证签名包、安装、更新和重启。全程只需一个 Reign 实例。
