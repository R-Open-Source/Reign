# 在 Reign 0.5 中发布一个软件的服务端

软件团队在自己的仓库维护 `server/`、业务消息、迁移和测试。交付物是每个目标平台一份签名的 `.reign` 服务包。管理员第一次批准时，Reign 一并登记服务、操作和公开 OAuth 客户端。后续版本继续在服务中心更新。

**新服务使用[统一接入规范 v3](integration.md)。** 本文补充操作约束、签名打包和发布步骤。v1/v2 必须先完成离线数据迁移，再安装改造后的 v3 包。

## 最小可运行项目

可直接参考 [relay-lab](../examples/relay-lab)。它有两个普通存取操作、一个双向回显操作和一个只转发二进制内容的测试操作。它不实现真实产品的设备配对、内容密钥管理或终端访问。

| 文件 | 职责 |
| --- | --- |
| [service.toml](../examples/relay-lab/service.toml) | 产品归属、版本、数据格式、授权范围、每个 Route 操作的模式和配额 |
| [clients.toml](../examples/relay-lab/clients.toml) | 公开客户端 ID、名称、内置 Route 登录、可选回调地址和设备码、最大权限集合 |
| [src/main.rs](../examples/relay-lab/src/main.rs) | 读取引导信息、处理反向调用、按个人空间分区 |
| [reign-service](../crates/reign-service/src/lib.rs) | 内部 Route 连接、一次性实例身份、双向 TLS、实例注册、健康探测、租约与受管资源 |
| [reign-client](../crates/reign-client/src/lib.rs) | 应用端登录、可信入口发现和 Route 认证 |

在与 Reign 同级的软件仓库中，如果服务程序位于 `server/`，可按以下方式依赖 SDK。

```toml
[dependencies]
anyhow = "1"
reign-service = { path = "../../Reign/crates/reign-service" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

SDK 重新导出 `reign_service::route`，服务端可从这里引用 `Host`、`Open`、`Stream` 和错误码，避免引入多份不兼容的 Route 类型。客户端可使用同一版本的 `reign_client::route`。构建时自动下载目标平台的签名静态库，无需申请私有仓库权限。接入及离线构建步骤见[公开 SDK 说明](route-sdk.md)。

## 清单约束

- 新服务填写 `manifest_version = 3`、`min_reign = "0.5.0-pre.1"`、`kind = "service"`、`route_major = 1`。软件独立选择非零 `api_major`。使用语义化版本填写 `release` 和 `min_reign`，提供可显示的 `name`。
- `app_id` 表示产品，`service_id` 表示它的服务。ID 使用 1 至 64 个小写字母、数字或短横线，首尾不能是短横线。服务名和应用名保留 `core`、`route`、`reign`。操作名用点分隔相同规则的片段，最多 128 字节。
- 当前支持 `isolation = "personal"`，v3 必须使用 `[storage]` 表，可选 `[database]`、`[logging]`、`[audit]` 和 `[config.*]`。数据库引擎只能使用 `postgresql`，持久文件只能使用 `s3`。数据格式 `data_version` 从 1 起。若新版本能从旧格式迁移，用 `migrate_from = [1]` 之类的清单明确声明。迁移逻辑由服务实现。
- `capabilities` 声明 1 至 64 个局部 ID 和用户可读的 label。每个操作引用本服务的完整权限，例如 `relay-lab:read`。每包声明 1 至 32 个公开客户端。其权限只能选用本服务的能力、`profile` 和 `offline_access`。客户端 ID 在停用、卸载及版本更替后继续保留归属。
- 每个服务包含 1 至 128 个操作。编解码可选 `json`、`cbor`、`bytes`。保护策略可选 `transport` 或 `end_to_end`。调用建立预算 `deadline_ms` 为 1 至 60000 毫秒。

| 模式 | 限额与重试 |
| --- | --- |
| `unary` | 分别声明 `request_max` 和 `response_max`，均为 1 B 至 8 MiB。`retry` 取 `safe`、`keyed` 或 `never` |
| `server_stream`、`client_stream`、`bidi` | 需要 `message_max`、`idle_ms`、`lifetime_ms`、`bytes_per_second`，每条消息不超过 8 MiB，使用 `retry = "never"` |

`keyed` 操作要求调用方提交幂等键。由服务把去重记录与业务写入放进同一事务。其他策略拒绝幂等键。断线后不要自动重放未确认写入。端到端内容保护要求产品实现自己的可信设备验证和密文处理。Route 网关只把该类流交给专用的 `CiphertextHandler`，不会为产品生成或保存内容密钥。

## 按操作申请 UDP 来源

从 Reign 0.5.1-pre.2 起，确实需要网络映射的服务可在指定的 `[[operations]]` 中写入 `udp_source = true`，并把 `min_reign` 设置为 `"0.5.1-pre.2"` 或更新版本。该标志默认关闭，只适用于 `mode = "unary"`、`protection = "transport"`、`retry = "never"`。安装预览和已安装操作列表会标明这项权限。权限变更后旧授权失效。

客户端不能设置反向调用上下文。网关校验授权后从当前 QUIC 连接获取它看到的 IP 和 UDP 端口，填入 `CallContext::from_open(open)?.udp_source`。TCP、未申请的操作与旧服务得到 `None`。遇到 UDP 代理或按目标改写端口的 NAT，观察值可能不能直接用于其他目标。不要使用 TCP 端口代替。

服务只可在核对登录、所属会话及产品授权后将结果返回给调用方。不要把来源地址加入日志、审计正文或持久存储。Remote Server 用自己的 `udp.observe` 短调用验证远控会话和双方确认状态，客户端在同一个 UDP 套接字上完成探测和直连。若 UDP 不可用，Remote 会按自身策略切换路径。此功能没有新增公网端口。

## 服务启动与调用

1. Reign 校验包签名、程序平台、摘要、兼容版本和所属产品，直接执行固定入口。容器里没有 shell，也不运行安装脚本。v3 的工作目录是临时目录。仅在 SDK 分配的资源中持久化，禁止依赖管理员环境变量或额外监听端口。
2. 进程只读一次 `Bootstrap::read()`。通过 `bootstrap.database(...)`、`files()`、`cache()`、`config()`、`audit()` 初始化声明的资源。SQL 结构迁移使用 SDK 传入的独立 PostgreSQL 业务库，所有表按个人空间隔离。
3. 运行 `bootstrap.serve(Arc::new(handler)).await`。需要在启动时读取 S3 或转换旧行时使用 `serve_with_init`。服务通过回环 Route 和一次性实例证书完成 `instances.register`，SDK 建立租约、执行初始化、发送 `instances.ready`。首个有效租约、健康探测和 PostgreSQL 版本检查通过才会发布路由。实例每 5 秒续租，15 秒失效。连接断开后退出，交由 Reign 重新启动。
4. 在 `Host::authorize` 核验本产品的操作、模式、保护和权限。用 `CallContext::from_open(open)?` 获取可信上下文。在 `dispatch` 或专用密文处理器中完成资源归属、设备权限、序号和业务约束检查。不要信任载荷内自报的用户或空间 ID。
5. 只将已核验的 `issuer + sub + space_id` 作为用户分区依据。可读取 `client_id`、`app_id`、本次 `scope`、`request_id`、`session_id`、`grant_id`、`generation` 及 `connection_epoch`。这些引用不能作为新凭据使用。软件服务不会收到用户密码、访问令牌或刷新令牌。
6. 处理长任务时监听 `call.cancelled`，在写入前重新检查业务授权和资源版本。网关每 3 秒核验长流权限，单次租约最多 12 秒，受访问令牌期限约束。用户授权撤销会影响对应流。不要记录设备私钥、密钥、令牌、授权码或业务正文。

### 给 Rift、Rime 和 Remote 维护者

将独立服务入口放在 Rift 仓库。选定稳定的 `app_id`、`service_id` 和每个平台的 `client_id` 后，按示例提供两份清单。设备身份、配对状态、连接库和终端中继由 Rift 维护。Reign 登录不自动授予终端访问权限。客户端先通过 `core / 1 / services.list` 确认可用操作，随后直接打开对应 Route 流。服务包签发前分别验证两个 Linux 平台的静态可执行文件。Reign 无需引入 Rift 的源码、客户端依赖或专用端口。

Rime 可把同步元数据放入个人空间的数据库，原书和附件使用持久文件。Remote 的配对与会话授权由产品控制，避免将画面、按键或剪贴板内容写入日志。三者都可以参考[接入分工和验收](integration.md#给三个产品的分工建议)。

## 在发布机打包

运行以下示例需准备 musl 目标和适配的原生交叉编译工具链。也可以直接在相应架构的 Linux musl 构建机上编译。所有命令从 Reign 根目录执行。示例使用本地测试密钥，勿把测试公钥加入生产信任列表。

```sh
cargo build --locked --release -p reign-package --bin reign-pack
./target/release/reign-pack check --dir examples/relay-lab
cargo build --locked --release --target x86_64-unknown-linux-musl -p relay-lab
umask 077
work=$(mktemp -d)
tool=./target/release/reign-pack
"$tool" keygen --key "$work/publisher.pk8" > "$work/publisher.pub"
"$tool" pack --key "$work/publisher.pk8" --dir examples/relay-lab \
  --binary target/x86_64-unknown-linux-musl/release/relay-lab \
  --target linux-amd64 --out "$work/relay-lab-1.0.0-linux-amd64.reign"
```

另一种架构用 `aarch64-unknown-linux-musl` 和 `linux-arm64`。Docker 镜像必须使用静态链接入口。开发环境额外支持对应架构的 macOS 单架构原生包。发布工具会解析可执行文件核对 CPU，拒绝把脚本作为服务入口。不要重复使用版本号分发不同制品。

签名包使用 `REIGNPK1` 标识，内层 ZIP 只允许 `service.toml`、`clients.toml`、`bin/server` 和 `platform` 四个条目。末尾为覆盖标识和归档字节的 Ed25519 签名。先验签再解析归档，不把归档里的路径交给文件系统。整包上限 96 MiB，单份清单最多 64 KiB，解压的程序最多 160 MiB。

### GitHub 自动发现

默认读取 R-Open-Source 组织的公开 Releases。Reign 分别为 Rift、Rime、Remote 绑定了仓库、服务 ID 和发布公钥。产品保持独立发布节奏，预发布版也会参与检查。

1. 仓库名转为小写后应同时等于 `app_id` 和 `service_id`。在产品仓库中上传对应平台的 v3 签名包。标签使用 `v<版本>` 或 `<版本>`，与清单的 `release` 一致。
2. 文件名使用 `<id>-<版本>-<平台>.reign` 或 `<id>-server-<版本>-<平台>.reign`。例如 `rift-0.5.1-linux-amd64.reign`、`remote-server-0.3.0-pre.2-linux-arm64.reign`。同一版本每个平台只上传一个制品。Docker 的两个目标平台为 `linux-amd64` 与 `linux-arm64`。
3. 其他产品使用管理员预先核对并加入 `REIGN_PUBLISHERS` 的密钥。配置额外公钥后，Reign 还会查询组织按名称排序的前 100 个公开仓库，跳过分叉、已归档、已停用的仓库和基础设施项目。每轮最多轮询 8 个额外项目，后续轮次接着检查。随包上传的 `publisher.pub` 供人工核对，不会自动加入信任列表。
4. Reign 从各仓库最近 20 次发布中选取与主机平台匹配的最高语义版本，忽略草稿和未上传完成的附件。通过 GitHub API 定位附件，仅接受指定 GitHub CDN 的 HTTPS 跳转。下载后先比对长度和 SHA-256，再验证发布签名、服务与应用归属、版本、清单、程序类型和 CPU 架构。相同版本换包和版本回退会触发异常。无需发布 `catalog.rgi`。

首位管理员完成初始化后自动检查，此后每次启动及每 6 小时检查。手动检查间隔为 15 分钟。失败时保留 7 天内已验证的缓存，30 分钟后重试。管理员预览时重新验签并检查当前实例的依赖与升级条件，确认后才会安装。已安装的服务在断网期间仍可独立启动。离线方式及 GitHub 专用代理见[部署说明](deployment.md#配置私有地址及软件发布者)。

### 可选发布目录

```sh
"$tool" catalog --key "$work/publisher.pk8" --sequence 1 \
  --expires-at "$(( $(date +%s) + 604800 ))" \
  --out "$work/catalog.rgi" "$work/relay-lab-1.0.0-linux-amd64.reign"
```

目录工具可以接收多个服务包。只将 `catalog.rgi` 和 `.reign` 包放在同一发布路径，禁止发布密钥目录。将部署端的 `REIGN_CATALOG_URL` 配为目录文件的完整 HTTPS 地址。版本序列须递增。Reign 检查目录签名、时效、历史序列、下载长度、包摘要和目标平台。禁止下载跳转和自定义安装命令。没有在线目录时，可在「服务中心」直接导入同样的签名包。

## 后台操作和恢复规则

- **安装**。核对名称、版本、发布者、摘要、授权范围和回调地址，确认后启动。预览只属于创建它的管理员会话，10 分钟后过期。后台任务在执行和提交时复查管理员状态。
- **更新**。可等待活动调用结束，也可以主动断开本服务的调用后立即切换。等待时可以取消。涉及客户端、能力或操作变化时撤销原授权，用户重新确认权限。更新不会自动扩大原授权。
- **失败恢复**。停止旧进程后在候选副本中启动，通过 pg_dump 与 pg_restore 克隆隔离业务库，S3 不可变对象只复制引用。注册和探测成功后才提交活动版本和数据指针。提交失败时尝试恢复旧程序与原数据。中断留下的非活动副本依据数据库记录回收。
- **回滚**。上一个已验证版本与当前版本的清单版本、业务数据格式、PostgreSQL 结构和持久文件声明相同时可回滚。使用当前数据的副本，保留升级后产生的写入。跨数据版本可使用现有程序向前迁移旧恢复点，操作前详读[恢复影响](recovery.md)。
- **停用和卸载**。停用时断开服务并撤销相应授权。先停用，再卸载，默认保留业务数据和发布者归属。重装时必须通过发布者、版本与数据兼容性检查。
- **进程恢复**。异常退出后退避重启，连续 5 次失败暂停自动恢复。持续健康 60 秒后重置失败计数。账号服务继续运行。管理页展示最近 15 条操作，数据库保留最近 1000 条。
