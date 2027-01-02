# Reign 0.5 预发布版的部署与验收

## 私有网络

一个 Compose 项目运行一个 Reign 容器，使用一个独立的 `accounts` 数据卷。不要把同一数据卷同时交给多个 Reign 实例。容器根文件系统只读，主进程以 UID/GID 10001 运行，不使用 Docker socket。原生服务依赖数据卷具备执行权限。账号和日志使用 PostgreSQL。受管服务需要数据库时，由 Reign 在同一专用集群上分配独立业务库。公共文件存储接入一个 S3 私有桶。

| 入口 | 位置 | 使用方式 |
| --- | --- | --- |
| 在线可信目录（可选） | 独立的 `8790/tcp`，可改外部端口 | 通过原生 Route 查询设备密文，默认关闭 |
| Route | Docker 主机的 `8788/udp` 和 `8788/tcp` | 客户端与本机入口通过 QUIC 或 TLS 1.3 加密 TCP 访问，统一端口 |
| 账号和管理页面 | 使用浏览器的设备上，默认 `http://localhost:8780` | 仅监听本机回环。浏览器表单、OAuth 和签名包提交转换成受限的 Route 操作 |
| 内部账号检查 | 容器内 `127.0.0.1:8780` | 容器健康检查使用，Compose 不映射 |
| 服务注册 | 容器内 `127.0.0.1:8789` | 受管进程主动通过双向 TLS 建立内部 Route 连接，Compose 不映射 |

远程部署不需要公网域名。将 Route 端口绑定在计划使用的私有接口，限制到可信网络。不要为浏览器在路由器上转发端口。局域网和外部网络之间需要已有可达路径。只有 TCP 可达时可以显式加 `--tcp`。通过专线的本地端口转发时可加 `--via 127.0.0.1:18788 --tcp`。这只改变拨号位置，证书仍按入口文件中的信任根和服务名验证。

## 首次部署

已有离线包的目录中含 `deploy/compose.yaml`、`deploy/reign.toml` 和 `deploy/plugins/`。源码用户在仓库根目录执行部署命令。空的 `plugins/` 目录需要保留。

### 配套部署

**新建实例**可使用 Docker Compose 插件和随包提供的 `reign-setup`。在仓库根目录或 Linux 发行包的 `deploy/` 执行。以下命令选一条，地址换成部署主机的可达 IP。

```sh
# 在网页初始化时选择内置 RustFS 或外部 S3
./reign-setup --data-dir /srv/reign-data --route-host 192.168.1.50

# 直接启用内置存储并检查读写
./reign-setup --storage builtin --data-dir /srv/reign-data --route-host 192.168.1.50

# 只配套数据库，使用已有的 S3、MinIO 或 RustFS
./reign-setup --storage external --route-host 192.168.1.50
```

默认仅绑定 `127.0.0.1:8788` 的 TCP 和 UDP。使用 `--route-port` 和 `--portal-port` 可分别选择 Route 端口和管理设备的本机端口。脚本写入 `.env` 并启动服务。已有 `.env` 时会直接退出。要先检查配置，追加 `--prepare-only`，确认后执行 `docker compose up -d --wait reign`。此后在原目录直接使用 `docker compose` 即可。

| 模式 | 随项目启动的服务 | 管理员首次登录 |
| --- | --- | --- |
| `choose`，默认 | Reign、PostgreSQL 17、RustFS | 可选择内置或外部存储，也可跳过。选择外部时已部署的 RustFS 保持空闲 |
| `builtin` | Reign、PostgreSQL 17、RustFS | 直接使用配好的内置桶，支持再次检测读写 |
| `external` | Reign、PostgreSQL 17 | 输入已有私有桶的端点、桶名、区域和访问密钥。也可以在部署时设置 `REIGN_S3_*` |

配套服务使用固定摘要的多架构镜像。准备离线环境时，除了 Reign 镜像，还需要预先拉取或导入 `compose.postgres.yaml` 和 `compose.rustfs.yaml` 指定的镜像。保留 `docker/bootstrap/`。部署文件需要能被各容器的运行用户读取。运行完成后，`storage-keys` 和 `storage-init` 显示 `Exited (0)` 属于正常状态。

- PostgreSQL 17 位于独立网络 `pg_private`，首次启动时生成专用非超级用户、数据库和 TLS 证书。服务端只挂载连接 URL 和证书，使用 `verify-full`。数据库管理可执行 `docker compose exec -u postgres database psql -d reign`。自动生成的服务器证书有效期为 5 年，可运行 `docker compose exec -T -u postgres database openssl x509 -in /run/pg-owner/server.crt -noout -dates` 检查日期，须提前续签并更新客户端信任证书。
- RustFS 位于独立网络 `s3_private`。部署脚本选择宿主机数据父目录，默认 `./reign-data`。在其中的 `rustfs/objects` 持久保存对象。仅使用独立且空的 `rustfs/` 子目录，保留 `.reign-instance` 标记。目录与凭据不匹配时初始化任务会中止。管理页无法更改宿主机挂载路径。
- 内置桶名为 `reign-private`，阻止公开访问。初始化任务为 Reign 准备独立的应用账号，仅允许访问指定桶和 `reign/` 下的对象。容器内使用私有网络的 HTTP 连接，关闭 RustFS 控制台。无需公开 5432、9000 或 9001，也无需挂载 Docker socket。客户端仍走 Route。
- 内置 RustFS 是[单机单目录部署](https://docs.rustfs.com/en/installation/container/docker)，请在其他磁盘或设备保留[可恢复的备份](recovery.md#配套存储的备份与恢复)。多个产品共用一个桶，Reign 在账号、服务、数据版本及个人空间之间隔离文件。产品通过 SDK 访问，不需要分别配置 S3。

### 已有实例接入文件存储

保留原数据库、项目名、账号卷、`issuer`、管理入口文件和现有 Compose 覆盖文件。升级 Reign 和 Portal 后，已有管理员可直接从「服务中心 → 公共存储」或「数据与配置 → 公共存储」进入。状态正常的现有 S3 部署可继续使用原配置，无需重新初始化。

1. **使用外部桶**时，在管理页填写已有私有桶和专用凭据。默认要求 HTTPS。如需私有 CA，在部署端挂载证书并设置 `REIGN_S3_CA_FILE`。验证通过后，凭据使用该实例的配置密钥加密保存在 PostgreSQL 中。启用后立即生效。部署端已经指定存储时，管理页显示配置来源并允许检测，不会覆盖部署端凭据。
2. **原实例尚未使用 S3，准备接入内置桶**时，先备份。在原目录补齐 `compose.rustfs.yaml`、`docker/bootstrap/storage-keys.sh` 和 `docker/bootstrap/storage-init.sh`。把 `compose.rustfs.yaml` 追加到原 `COMPOSE_FILE` 列表，设置 `REIGN_DATA_DIR` 为数据父目录。Linux 只使用基础 Compose 时可参考下方示例。已有自定义文件时请保留原来的完整列表。不要再添加一个 PostgreSQL 实例。

```dotenv
COMPOSE_FILE=compose.yaml:compose.rustfs.yaml
REIGN_DATA_DIR=/srv/reign-data
REIGN_STORAGE_MODE=builtin
```

```sh
docker compose config --quiet
docker compose up -d --wait reign
docker compose exec -T reign /reign storage-check
```

3. 进入「服务中心」安装 Rime 等需要文件存储的组件。验证会写入随机测试对象、核对内容并删除。检查失败时请核对地址、区域、凭据、证书和对象读写删除权限。Web 配置首次验证失败不会保存。启用后不可在页面上直接换桶，切换存储需要先迁移已有文件。

### 使用已有 PostgreSQL 和 S3

默认 Compose 仅启动 Reign。PostgreSQL 和 S3 可使用已有基础设施。应用无需分别填写数据库或对象存储凭据。本版支持 PostgreSQL 17 和 18。启动时先检查主版本，其他版本会在数据库写入前被拒绝。下例使用 PostgreSQL 17，Docker 运行镜像包含 PostgreSQL 18 的 `pg_dump`、`pg_restore` 和依赖，不带数据库服务器。原生运行需将支持 Zstandard 的匹配版客户端加入 PATH，建议客户端与服务器使用同一主版本。自备客户端需预先验证备份和恢复。跨版本导入受 PostgreSQL 工具的兼容性限制。[pg_dump 官方说明](https://www.postgresql.org/docs/18/app-pgdump.html)

用集群管理员在专用 PostgreSQL 实例中执行以下 `psql` 命令。选用独立的非超级用户。Reign 要在安装、更新及恢复时创建受限角色和数据库。若托管平台无法授予这些权限，请先调整实例。

```sql
CREATE ROLE reignops LOGIN NOSUPERUSER CREATEDB CREATEROLE;
\password reignops
CREATE DATABASE reign OWNER reignops;
```

- 设置 `REIGN_DATABASE_URL`，支持 `postgresql://用户:密码@主机:端口/库名`。按 URL 规则编码用户名和密码。默认 `sslmode=verify-full`，私有 CA 可通过 `sslrootcert=/run/secrets/pg-ca.crt` 指定容器内只读文件。证书须同时可供主进程、组件和归档工具读取。仅在明确隔离的数据库链路使用 `?sslmode=disable`。
- 使用专用的空账号库，不要使用事务级连接复用代理。Reign 使用 PostgreSQL 会话锁和卷锁，禁止两个实例管理同一个库或卷。首次 `init` 会撤销 PUBLIC 对账号库的访问。每次业务库切换会暂时同时占用两份库空间。主连接池最多 16 个连接，另有锁连接、运维连接与业务连接，按并行服务数预留容量。
- 需要文件存储时预建一个不公开的 S3 兼容桶。Reign 使用路径式访问，按 `reign/<实例>/<服务>/<随机对象 ID>` 分区。只给该部署在桶内写入、读取、检查、删除及分片上传和终止上传的权限。不要让生命周期规则提前删除活跃对象或恢复点引用。可为未完成的分片上传设置到期清理。启用桶版本控制时自行管理非当前版本的保留策略。
- `REIGN_S3_ENDPOINT` 填服务根地址，不能有用户信息、额外路径、查询或片段。默认使用 HTTPS。内网测试使用 HTTP 需显式设置 `REIGN_S3_ALLOW_HTTP=1`。S3 连接仅在宿主与存储之间使用，客户端登录和传输只走 Route。仅使用账号或无持久文件的服务可不设 S3，声明了文件的服务不能回退到本地目录。
- Reign 先在状态卷的工作区暂存输入、压缩、比较大小，再上传。读取时校验后再返回。为并发传输预留原始文件和编码副本的空间。原始大小用于限额，实际存储仅统计当前映射的对象内容，不包含桶内历史版本、暂存区或恢复点。

### 配置私有地址及软件发布者

安装 GitHub 目录里的 Rift、Rime 或 Remote 可直接使用 Reign 内置的分产品公钥。自行发布软件时，在可信的开发机或发布机上生成发布密钥。已有密钥时保留原来的密钥。发布私钥只保存在发布端。

```sh
umask 077
mkdir -p "$HOME/.config/reign"
./target/release/reign-pack keygen --key "$HOME/.config/reign/publisher.pk8" \
  > "$HOME/.config/reign/publisher.pub"
```

在 Docker 主机部署目录创建 `.env`，将示例地址换为本机的私有地址。如需导入本地服务包、接入自建目录或信任其他产品，核对发布者身份后再填写 `publisher.pub` 的完整一行。

```dotenv
REIGN_ROUTE_HOST=192.168.1.50
REIGN_ROUTE_PORT=8788
REIGN_PORT=8780
REIGN_DATABASE_URL='postgresql://reignops:替换为编码后的密码@pg.example.net:5432/reign?sslmode=verify-full'
REIGN_S3_ENDPOINT=https://objects.example.net
REIGN_S3_REGION=us-east-1
REIGN_S3_BUCKET=reign-private
REIGN_S3_ACCESS_KEY='替换为受限访问密钥ID'
REIGN_S3_SECRET_KEY='替换为秘密访问密钥'
# REIGN_PUBLISHERS=替换为发布公钥
```

限制 `.env` 文件的读取权限。环境变量会出现在有权查看容器配置的工具中。生产可用 Compose secrets 或只读挂载，通过对应的 `_FILE` 变量传入数据库 URL 和 S3 配置。值和文件只选一种。文件路径是容器内的路径，UID 10001 需要读取权限。不要把密钥提交到仓库、服务清单或镜像。

| 配置 | 默认值及说明 |
| --- | --- |
| `REIGN_IMAGE` | 仓库 Compose 默认 `ghcr.io/r-open-source/reign:0.5.3-pre.1`，离线包默认 `reign:0.5.3-pre.1` |
| `REIGN_DATABASE_URL` | 必填，或用 `REIGN_DATABASE_URL_FILE`。旧的 `REIGN_DATABASE` 已禁用 |
| `REIGN_STATE_DIR` | 镜像内为 `/data`，持久保存卷标识、配置密钥、签名包、恢复点与工作区。原生运行也可在 `reign.toml` 配置 `state_dir` |
| `REIGN_DATA_DIR` | 宿主机上配套 RustFS 的数据父目录。默认 `./reign-data`。数据库和账号仍使用各自持久卷 |
| `REIGN_STORAGE_MODE` | 配套存储可使用 `choose` 或 `builtin`。运行 `reign-setup --storage external` 会省略 RustFS 覆盖文件 |
| `REIGN_S3_ENDPOINT`、`REIGN_S3_BUCKET` | S3 根地址和预建桶名 |
| `REIGN_S3_CA_FILE` | 可选，挂载到容器的私有 CA PEM 证书文件。仍执行证书链和主机名验证 |
| `REIGN_S3_REGION` | 默认 `us-east-1`，与存储端签名区域保持一致 |
| `REIGN_S3_ACCESS_KEY`、`REIGN_S3_SECRET_KEY`、`REIGN_S3_SESSION_TOKEN` | ID、秘密密钥和可选的临时会话令牌。临时凭据过期前需更换并重建 Reign 容器 |
| `REIGN_SERVICE_STARTUP_SECONDS` | 默认 180 秒，范围 15 至 86400。大型旧数据导入前可提高初始化和探测超时 |
| `REIGN_ROUTE_HOST` | `127.0.0.1`，仅允许宿主机本地连接。跨机器使用时换为私有接口 IP |
| `REIGN_ROUTE_PORT` | `8788`，宿主机的 TCP 与 UDP 端口。设备入口使用相同的端口 |
| `REIGN_PORT` | `8780`，浏览器设备的回环端口。不会发布为 Docker 主机端口 |
| `REIGN_ISSUER` | 默认随 `REIGN_PORT` 生成 `http://localhost:<端口>`。私有入口保持这个格式。首次初始化 Route 身份后账号库绑定此值，变更前需规划账号及空间迁移 |
| `REIGN_PUBLISHERS` | 额外信任的 Ed25519 公钥，多个用英文逗号分隔，最多 16 个。用于离线导入、自建目录及组织内其他产品。移除后，仅依赖该公钥的程序下次启动时将无法通过验证 |
| `REIGN_GITHUB_CATALOG` | 默认开启。设为 `0` 关闭 GitHub 请求。原生部署也可在 `reign.toml` 顶层设置 `github_catalog = false` |
| `REIGN_GITHUB_PROXY` | 可选的 GitHub 专用代理，例如 `http://proxy.example.net:7890`。仅允许 HTTP(S) 主机和端口。容器要能访问这个地址。仅影响公开仓库查询及服务包下载 |
| `REIGN_CATALOG_URL` | 自建签名目录的完整 HTTPS 地址，回环 HTTP 只用于发行测试。配置后优先使用该目录，停止 GitHub 发现，手动点击「检查更新」同步 |
| `REIGN_RUST_IMAGE` | 默认 `rust:1.100.1-alpine3.25` |

**服务中心**在首位管理员创建后或后续启动时自动检查 GitHub，以后每 6 小时检查一次。下载、验签和缓存不会启动服务。管理员在「查看安装」或「更新至」中审核权限并确认后才会切换版本。未配置 S3、最低版本不符等情况会在页面上说明。网络不可用时 30 分钟后重试，最多沿用 7 天内已核验的包。缓存位于状态卷 `managed/github/`，每个服务和平台只保留一个包，每个包最多 96 MiB。

公开目录只需要服务器能向 GitHub 发起 HTTPS 请求。无需 GitHub 令牌、外网入站端口或公开管理页面。客户端登录、应用数据和管理操作仍使用 Route。完全离线运行时设 `REIGN_GITHUB_CATALOG=0`，留空 `REIGN_CATALOG_URL`，通过 `REIGN_PUBLISHERS` 信任本地包。关闭发现后，已批准的服务仍可用原公钥在本机验签并启动。

### 获取镜像

**在线拉取**时在包含 `compose.yaml`、`reign.toml` 和 `plugins/` 的部署目录中执行。仓库的 Compose 已固定 GHCR 版本。使用离线包内的部署文件时，先在 `.env` 写入 `REIGN_IMAGE=ghcr.io/r-open-source/reign:0.5.3-pre.1`。

```sh
docker compose pull reign
docker compose config --images
```

[GHCR 镜像](https://github.com/R-Open-Source/Reign/pkgs/container/reign) 同时支持 `linux/amd64` 和 `linux/arm64`。`0.5.3-pre.1` 与 `v0.5.3-pre.1` 指向同一个多架构索引。只有显式指定 `REIGN_IMAGE=ghcr.io/r-open-source/reign:preview` 才会在拉取时跟随预览版本。需要锁定镜像内容时使用 `ghcr.io/r-open-source/reign@sha256:<多架构索引摘要>`。预发布不更新 `latest`。

**离线导入**。解压对应架构的发行包后，使用包内的 `deploy/compose.yaml`。清除环境中指向其他镜像的 `REIGN_IMAGE` 覆盖项。

```sh
sha256sum -c SHA256SUMS
cd deploy
docker load -i ../reign-0.5.3-pre.1-linux-amd64.tar
# ARM64 主机使用 ../reign-0.5.3-pre.1-linux-arm64.tar
```

### 首次启动

在线和离线部署共用以下命令。迁移已有账号时请改按[离线迁移和恢复说明](recovery.md)操作。

```sh
docker compose config --quiet
docker compose run --rm --no-deps --pull never reign check
docker compose up -d --no-build --pull never --wait
docker compose exec reign /reign health
docker compose ps
```

只有空账号库与全新数据卷第一次一起启动时会开放设置页。按[从另一台设备管理](#从另一台设备管理)生成带 `--management` 的入口文件并启动新版 Portal。在可信的部署终端运行下方命令，将一次性设置码填入 [本机设置页](http://localhost:8780/)。没有默认账号和口令。设置码不得进入日志、二维码或 URL。

```sh
docker compose exec -T reign /reign setup-code
```

1. 设置码有效期为 15 分钟，仅能成功提交一次。再次领取会立即替换旧码。输入管理员账号及两次密码。密码至少 12 个字符，不超过 256 字节。创建成功后进入「设置公共存储」，选择存储并验证，或稍后再配置。
2. 填写客户端实际可达的公网或内网 Route 地址，至少一项。使用端口转发时公网地址要写中转入口。此配置只用于分发链接，不改动监听、目录发布或网络转发。保存后核实地址，再分发[通用码或设备专属码](native-login.md#扫码与粘贴链接)。
3. 配置过 S3 时可运行 `docker compose exec -T reign /reign storage-check` 做独立的写入、回读和删除。在「服务中心」安装所需的签名服务包。

无浏览器部署可在**首次启动之前**使用 `docker compose run --rm --no-deps --pull never reign init admin` 并交互输入密码。已通过网页、命令行或恢复流程初始化的数据库不会重新开放设置页。忘记密码时使用 `docker compose exec reign /reign reset-password 管理员账号`，该账号的已有登录会被注销。更新旧实例时保留账号库、状态卷和管理设备的入口文件，替换服务端与 `reign-portal` 程序后直接登录。请勿删除数据卷以重新初始化。

两种架构的离线镜像均标记为 `reign:0.5.3-pre.1`，同一台主机只导入所需架构。

### 在线可信目录

适用于希望在更换业务域名、端口或叶证书后继续使用同一 `route://id/…` 的设备。目录由本实例提供，使用独立的 Route TCP + TLS 1.3 监听。默认 Compose 不启用。目录不依赖 HTTP 或中心服务，与发布软件包的 `REIGN_CATALOG_URL` 无关。

先选一个**长期可达的目录地址**，例如 `route://dir.example.org:8790`。它对已配对设备可见。建议采用与业务入口分开的稳定域名，必要时用四层 TCP 透传。迁移主机时把目录 DNS 或转发目标也指向同一个已恢复的实例。保留原账号库、密钥、数据卷和 `REIGN_ISSUER`。若旧地址和目录都失联，单靠 ID 无法找到新机器。

在既有部署的 `.env` 中设置以下变量。示例地址请替换为实际可达的域名和宿主机私网地址。目录和业务端口都应限定到需要访问的网络。下例的 `COMPOSE_FILE` 分隔符适用于 Linux 和 macOS。

```dotenv
COMPOSE_FILE=compose.yaml:compose.directory.yaml
REIGN_ROUTE_HOST=192.168.1.50
REIGN_ROUTE_PORT=16888
REIGN_ROUTE_PUBLIC_HOST=edge.example.org
REIGN_DIRECTORY_HOST=192.168.1.50
REIGN_DIRECTORY_PORT=8790
REIGN_ROUTE_DIRECTORY=route://dir.example.org:8790
```

`REIGN_ROUTE_PUBLIC_HOST` 只填主机，IPv6 字面量带方括号。Compose 用它与 `REIGN_ROUTE_PORT` 拼出业务入口。当公网端口与宿主机映射不同，改用完整的 `REIGN_ROUTE_PUBLIC=route://edge.example.org:26888`，它优先于主机设置。原生进程直接设置 `REIGN_ROUTE_PUBLIC`、`REIGN_ROUTE_DIRECTORY` 和 `REIGN_DIRECTORY_BIND`（默认 `127.0.0.1:8790`）。目录的外部地址必须与业务入口分开。

```sh
docker compose config --quiet
docker compose up -d --wait reign
docker compose exec -T reign /reign route-directory status
```

也可以不设置 `COMPOSE_FILE`，在每条命令中用 `docker compose -f compose.yaml -f compose.directory.yaml`。初次部署先按上节初始化，已有实例不要再次执行 `init`。按[设备配对流程](native-login.md#加密地址与永久-id)登记公钥并核验指纹。

**切换入口**时，先使新目标可达。修改上面的业务主机或端口并执行 `docker compose up -d --wait reign`，服务启动后自动更新目录。仅外部映射变化时也可直接发布，无需重启。

```sh
docker compose exec -T reign /reign route-directory publish --address route://new.example.org:27888
docker compose exec -T reign /reign route-directory status
```

`publish` 只更新目录，不负责分配端口、修改 DNS 或启动监听。相同部署配置下重启会保留人工发布的地址，更改部署配置中的实际业务 URI 后以新配置为准。管理员可用 `route-info` 核对实际发布的直连地址，请在可信终端运行。`status` 只显示永久 ID、修订号和登记数。

### 连接自有应用

在服务器上执行 `docker compose exec -T reign /reign route-info --address 192.168.1.50:8788`。将地址和指纹通过可信渠道交给用户。该选项只控制展示地址。用户填写 `route://192.168.1.50:8788` 并核对指纹，之后可以在应用内部登录。命令行可用 `reign-client --server route://192.168.1.50:8788 --verify` 进行同样的检查。详见[客户端流程](native-login.md)。

### 从另一台设备管理

通过现有受信管理通道，在浏览器设备上把入口文件保存到私有目录。以下示例假设 SSH 主机别名为 `home-server`，部署目录为 `/data/reign`。实际地址和目录按自己的环境替换。

```sh
umask 077
mkdir -p "$HOME/.config/reign"
ssh home-server 'cd /data/reign && docker compose exec -T reign /reign portal-create laptop --address 192.168.1.50:8788 --management' \
  > "$HOME/.config/reign/laptop.portal"
chmod 600 "$HOME/.config/reign/laptop.portal"
./target/release/reign-portal --profile "$HOME/.config/reign/laptop.portal"
```

打开 [本机服务中心](http://localhost:8780/admin/services) 登录。每台设备分配独立名称，避免覆盖现有文件。入口文件仅在创建时输出，包含设备密钥和服务端信任根。客户端拒绝其他用户可读的文件。用户密码仍由账号系统校验。去掉 `--management` 可创建只支持账号操作和应用登录的入口。

```sh
docker compose exec reign /reign portal-list
docker compose exec reign /reign portal-revoke laptop
docker compose exec reign /reign reset-password admin
```

入口撤销会停用该入口的后续请求并关闭其连接。已经签发的应用令牌属于独立的 OAuth 授权。设备遗失时还要在「我的账号」中撤销对应应用，必要时重置密码。角色、启用状态或密码变化会清除该用户的会话和授权。

## 备份与升级

- SQLite 实例必须先[离线导出再导入](recovery.md#从-sqlite-离线迁移)。旧组件不会启动。请在保留原卷与离线备份的前提下升级。
- PostgreSQL 实例使用 `backup`、`verify-backup` 和 `restore`。停服且锁定整个实例后，备份覆盖主库、业务库、S3 活跃对象、状态卷里的必要文件和恢复点。仅复制 `/data` 不能恢复整套数据。见[恢复手册](recovery.md)。
- 后续升级核心镜像时保留账号库、状态卷、S3 桶、`issuer`、发布公钥和 Compose 项目名。先备份并停止旧实例，再用同项目名启动新镜像。不要用 `docker compose down -v` 升级。同步更新管理设备上的 `reign-portal`。
- 单个软件在服务中心更新。更新会克隆业务数据库并复制 S3 对象引用，手动备份会另存文件内容。保留空间供部署、数据库克隆和失败回退。详见[原生服务发布](services.md)。

## 从源码构建和测试

Rust 工作区最低版本在根 `Cargo.toml` 中声明。构建只需这一份公开仓库。Cargo 会从 [Route-SDK Releases](https://github.com/R-Open-Source/Route-SDK/releases) 自动下载并校验与目标平台匹配的静态库。断网构建及缓存说明见 [Route SDK](route-sdk.md)。运行镜像无 Cargo、shell、包管理器或 Docker 控制接口。

```sh
rustup target add wasm32-unknown-unknown
./scripts/test.sh
# 选装 Node.js、Playwright 和 Chromium 后运行真实浏览器回归
REIGN_PACK="$PWD/target/release/reign-pack" python3 -B tests/services.py --browser

docker compose -f compose.yaml -f compose.build.yaml build
./scripts/test-image.sh ghcr.io/r-open-source/reign:0.5.3-pre.1
./scripts/package.sh
```

`test.sh` 需要 Python 3.9+、本地 PostgreSQL 服务端和客户端工具（含 `initdb`、`pg_ctl`、`psql`、`pg_dump`、`pg_restore`）。以普通用户运行。它会创建临时账号库并使用真实 Route 连接。服务联调还需预建专用的测试桶，设置 `REIGN_TEST_S3_ENDPOINT`、`REIGN_TEST_S3_BUCKET`、`REIGN_TEST_S3_ACCESS_KEY`、`REIGN_TEST_S3_SECRET_KEY` 和需要的 `REIGN_TEST_S3_REGION` 或 `REIGN_TEST_S3_ALLOW_HTTP`。不要复用生产凭据。浏览器测试同样会创建独立实例，支持 `CHROMIUM_PATH`。镜像测试依赖运行测试的宿主机可执行的 `reign-portal`、`reign-client` 和 `route-check`。可通过 `REIGN_PORTAL`、`REIGN_CLIENT` 和 `REIGN_ROUTE_CHECK` 指定路径。Docker 测试独立创建 PostgreSQL 和 RustFS，需预先准备 `postgres:17` 和 `rustfs/rustfs:latest` 镜像以及支持 SigV4 的 curl。执行完整原生服务回归时，先为对应容器平台编译静态 `relay-lab`，再生成一次性签名样例。

```sh
work=$(mktemp -d)
REIGN_PACK="$PWD/target/release/reign-pack" python3 -B tests/services.py \
  --build-for linux-amd64 --program target/x86_64-unknown-linux-musl/release/relay-lab \
  --releases "$work"
REIGN_TEST_PACKAGES="$work" ./scripts/test-image.sh ghcr.io/r-open-source/reign:0.5.3-pre.1
```

可单独执行 `python3 -B tests/onboarding.py` 检查首次设置、重复提交、普通和设备专属链接、错误密钥及持久化。设置 `REIGN_BROWSER=1` 会额外运行 Playwright 浏览器检查。已安装 Pillow 和 zxing-cpp 时设置 `REIGN_DECODE_QR=1` 可独立解码两类 PNG，校验与复制链接一致。

在 ARM64 目标上把两个架构名换成 `linux-arm64` 和 `aarch64-unknown-linux-musl`。完成后删除这次创建的样例目录。镜像测试使用随机 Compose 项目名和独立卷，会核对端口、权限、OAuth、Route、服务安装、恢复及重建持久性。

`scripts/package.sh` 依赖 Python 3 和支持目标平台的 Buildx 构建器，分别输出两个架构的 Docker 导入包。已有静态主程序时可直接放到 `dist/linux-amd64/reign` 和 `dist/linux-arm64/reign`，执行 `REIGN_SOURCE=prebuilt ./scripts/package.sh`。脚本检查架构、许可证、文件白名单和容器入口，并逐字节比对预构建程序。

### 验证预发布包

维护者可以手动运行 [构建与验证工作流](../.github/workflows/preview-build.yml)。它在两个架构的原生 Linux 构建机上生成静态应用和 Docker 导入包，核对镜像内容，使用隔离的 PostgreSQL 和 S3 环境验证安装与恢复。工作流只上传构建制品，没有发布镜像或修改发行页的权限。

### 发布 GHCR 预览镜像

先在 GitHub 的 Pre-release 草稿中上传两份 Linux `.tar.gz` 和校验表，再发布草稿。只有已发布、标记为 Pre-release 且标签符合 `v主.次.补丁-pre.序号` 的版本才会进入[镜像工作流](../.github/workflows/ghcr.yml)。补发已有版本可在 Actions 的 `Publish Reign preview to GHCR` 选择 `main`，输入已有预发布标签。

工作流校验发行资产的 SHA-256、镜像内文件、架构和版本，复用原始压缩层、配置及两个平台的清单。若已发布的固定标签对应其他摘要，工作流会停止。补发旧版本不会回退 `preview`。首次创建包后检查 GitHub Packages 的可见性，再从未登录的环境验证拉取。

### 生成离线预发布包

在[下载页](https://github.com/R-Open-Source/Reign/releases)中选择服务器架构对应的 `reign-<version>-linux-<arch>.tar.gz`。解压外层压缩包后再用 `docker load` 加载里面的 `.tar` 文件。`bin/` 包含离线导出工具 `migrate-sqlite.py`，以及与该平台匹配的 `reign-portal`、`reign-client` 和 `reign-pack`。Linux 包中的 `POSTGRES-NOTICES` 列出归档工具及来源。Apple 芯片 Mac 的工具包包含本机工具、离线迁移脚本和说明，服务器镜像另行下载。

自行打包时先按照前文生成镜像和 Wasm 模块。将 `preferences.wasm` 放进 `dist/`。为需要的目标编译三个工具后，把它们的目录交给 `scripts/bundle.py`。

```sh
export RUSTFLAGS="--remap-path-prefix=$HOME=/builder --remap-path-prefix=$PWD=/src --remap-path-scope=all"
cargo build --locked --release --target wasm32-unknown-unknown -p preferences
cargo build --locked --release --target x86_64-unknown-linux-musl \
  -p reign-portal -p reign-package -p reign-client --bins
cp target/wasm32-unknown-unknown/release/preferences.wasm dist/
python3 -B scripts/bundle.py linux-amd64 --tools target/x86_64-unknown-linux-musl/release
```

脚本只收录明确列出的程序、默认部署文件、许可证、源码地址与校验清单。不会读取现有数据卷、用户凭据或部署目录中的 `.env`。解压后在交付包根目录运行 `sha256sum -c SHA256SUMS` 核对内容。
