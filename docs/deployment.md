# Reign 0.4 预发布版的部署与验收

## 私有网络

一个 Compose 项目运行一个 Reign 容器，使用一个独立的 `accounts` 数据卷。不要把同一数据卷同时交给多个 Reign 实例。容器根文件系统只读，主进程以 UID/GID 10001 运行，不使用 Docker socket。原生服务依赖数据卷具备执行权限。

| 入口 | 位置 | 使用方式 |
| --- | --- | --- |
| Route | Docker 主机的 `8788/udp` 和 `8788/tcp` | 客户端与本机入口通过 QUIC 或 TLS 1.3 加密 TCP 访问，统一端口 |
| 账号和管理页面 | 使用浏览器的设备上，默认 `http://localhost:8780` | 仅监听本机回环。浏览器表单、OAuth 和签名包提交转换成受限的 Route 操作 |
| 内部账号检查 | 容器内 `127.0.0.1:8780` | 容器健康检查使用，Compose 不映射 |
| 服务注册 | 容器内 `127.0.0.1:8789` | 受管进程主动通过双向 TLS 建立内部 Route 连接，Compose 不映射 |

远程部署不需要公网域名。将 Route 端口绑定在计划使用的私有接口，限制到可信网络。不要为浏览器在路由器上转发端口。局域网和外部网络之间需要已有可达路径。只有 TCP 可达时可以显式加 `--tcp`。通过专线的本地端口转发时可加 `--via 127.0.0.1:18788 --tcp`。这只改变拨号位置，证书仍按入口文件中的信任根和服务名验证。

## 首次部署

已有离线包的目录中含 `deploy/compose.yaml`、`deploy/reign.toml` 和 `deploy/plugins/`。源码用户在仓库根目录执行部署命令。空的 `plugins/` 目录需要保留。

### 配置私有地址及软件发布者

在可信的开发机或发布机上生成发布密钥。已有密钥时保留原来的密钥。发布私钥用于签服务包，和设备凭据、管理员密码都不同。

```sh
umask 077
mkdir -p "$HOME/.config/reign"
./target/release/reign-pack keygen --key "$HOME/.config/reign/publisher.pk8" \
  > "$HOME/.config/reign/publisher.pub"
```

在 Docker 主机部署目录创建 `.env`，将示例地址换为本机的私有地址，将最后一行的值换为 `publisher.pub` 的完整一行。只使用账号服务时可以暂不设置发布者。未经预先信任的原生包无法安装。

```dotenv
REIGN_ROUTE_HOST=192.168.1.50
REIGN_ROUTE_PORT=8788
REIGN_PORT=8780
REIGN_PUBLISHERS=替换为发布公钥
```

| 配置 | 默认值及说明 |
| --- | --- |
| `REIGN_IMAGE` | `reign:0.4.0-pre.1` |
| `REIGN_ROUTE_HOST` | `127.0.0.1`，仅允许宿主机本地连接。跨机器使用时换为私有接口 IP |
| `REIGN_ROUTE_PORT` | `8788`，宿主机的 TCP 与 UDP 端口。设备入口使用相同的端口 |
| `REIGN_PORT` | `8780`，浏览器设备的回环端口。不会发布为 Docker 主机端口 |
| `REIGN_ISSUER` | 默认随 `REIGN_PORT` 生成 `http://localhost:<端口>`。私有入口保持这个格式。首次初始化 Route 身份后账号库绑定此值，变更前需规划账号及空间迁移 |
| `REIGN_PUBLISHERS` | 可信 Ed25519 公钥，多个用英文逗号分隔，最多 16 个。移除公钥后依赖它的程序无法在下次启动时通过验证 |
| `REIGN_CATALOG_URL` | 可选的已签名软件目录地址。外部源要求 HTTPS，回环 HTTP 只用于发行测试。不设置仍可在服务中心导入签名包 |
| `REIGN_RUST_IMAGE` | 默认 `rust:1.100.1-alpine3.25` |

服务包目录是可选的发布渠道。使用离线导入时，家里的 Reign 无需对外请求软件目录。应用数据、账号请求和管理操作到服务器均走 Route。

### 导入和启动

```sh
# 在交付目录中核对文件。macOS 可用 shasum -a 256 -c SHA256SUMS
sha256sum -c SHA256SUMS
cd deploy
docker load -i ../reign-0.4.0-pre.1-linux-amd64.tar
# ARM64 主机使用 ../reign-0.4.0-pre.1-linux-arm64.tar
docker compose config --quiet
docker compose run --rm --no-deps --pull never reign check
docker compose run --rm --no-deps --pull never reign init admin
docker compose up -d --no-build --pull never --wait
docker compose exec reign /reign health
docker compose ps
```

两种镜像均标记为 `reign:0.4.0-pre.1`，同一台主机只导入所需架构。首次初始化请交互输入管理员密码，之后无需再运行 `init`。原生服务安装或更新在网页上完成。

### 从另一台设备连接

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

- 0.4 提供 `backup`、`verify-backup` 和 `restore`。优先阅读[数据、日志和恢复操作手册](recovery.md)。整卷操作与在线服务互斥。恢复需要空卷、相同 issuer 及相应的签名信任配置。还要升级管理设备上的 `reign-portal`，旧入口程序没有新管理页的 Route 操作。
- 停止 Reign 后备份完整的 `/data` 卷、`reign.toml`、`.env` 和可选 `plugins/`。卷包含账号库、信任根私钥、服务快照、制品和业务数据，应按敏感数据保管。另行备份发布私钥。不要用 `docker compose down -v` 升级。
- 0.1.0 升级时保留 Compose 项目名、账号卷和 issuer。首次建立 Route 身份会清除旧会话和旧令牌，用户及 Wasm 存储保留。新版数据库不允许直接降级。恢复旧版时使用升级前的完整备份。
- 新镜像导入后，在同一项目执行 `docker compose up -d --no-build --pull never --wait`。确认 `/reign health`、账号登录和受管服务状态。首次改为私有入口还需签发设备文件。
- 核心镜像更新和单个软件服务的版本切换是两项操作。后者见[接入与发布](services.md)。更新需要候选数据副本、制品和解压空间。SDK 发布的只读文件可共享硬链接，跨文件系统或不支持硬链接时会复制。手动备份和整卷备份独立复制。

## 从源码构建和测试

Rust 工作区最低版本在根 `Cargo.toml` 中声明。构建只需这一份公开仓库。Cargo 会从 [Route-SDK Releases](https://github.com/R-Open-Source/Route-SDK/releases) 自动下载并校验与目标平台匹配的静态库。断网构建及缓存说明见 [Route SDK](route-sdk.md)。运行镜像无 Cargo、shell、包管理器或 Docker 控制接口。

```sh
rustup target add wasm32-unknown-unknown
./scripts/test.sh
# 选装 Node.js、Playwright 和 Chromium 后运行真实浏览器回归
REIGN_PACK="$PWD/target/release/reign-pack" python3 -B tests/services.py --browser

docker compose -f compose.yaml -f compose.build.yaml build
./scripts/test-image.sh reign:0.4.0-pre.1
./scripts/package.sh
```

`test.sh` 使用临时账号库和真实 Route 连接。浏览器测试同样会创建独立实例，支持 `CHROMIUM_PATH`。镜像测试依赖运行测试的宿主机可执行的 `reign-portal` 和 `route-check`。可通过 `REIGN_PORTAL` 和 `REIGN_ROUTE_CHECK` 指定路径。执行完整原生服务回归时，先为对应容器平台编译静态 `relay-lab`，再生成一次性签名样例。

```sh
work=$(mktemp -d)
REIGN_PACK="$PWD/target/release/reign-pack" python3 -B tests/services.py \
  --build-for linux-amd64 --program target/x86_64-unknown-linux-musl/release/relay-lab \
  --releases "$work"
REIGN_TEST_PACKAGES="$work" ./scripts/test-image.sh reign:0.4.0-pre.1
```

在 ARM64 目标上把两个架构名换成 `linux-arm64` 和 `aarch64-unknown-linux-musl`。完成后删除这次创建的样例目录。镜像测试使用随机 Compose 项目名和独立卷，会核对端口、权限、OAuth、Route、服务安装、恢复及重建持久性。

`scripts/package.sh` 依赖 Python 3 和支持目标平台的 Buildx 构建器，分别输出两个架构的 Docker 导入包。已有静态主程序时可直接放到 `dist/linux-amd64/reign` 和 `dist/linux-arm64/reign`，执行 `REIGN_SOURCE=prebuilt ./scripts/package.sh`。脚本检查架构、许可证、文件白名单和容器入口，并逐字节比对预构建程序。

### 生成离线预发布包

在[下载页](https://github.com/R-Open-Source/Reign/releases)中选择服务器架构对应的 `reign-<version>-linux-<arch>.tar.gz`。解压外层压缩包后再用 `docker load` 加载里面的 `.tar` 文件。`bin/` 包含与该平台匹配的 `reign-portal`、`reign-client` 和 `reign-pack`。Apple 芯片 Mac 的工具包只包含本机工具及其许可，服务器镜像另行下载。

自行打包时先按照前文生成镜像和 Wasm 模块。将 `preferences.wasm` 放进 `dist/`。为需要的目标编译三个工具后，把它们的目录交给 `scripts/bundle.py`。

```sh
cargo build --locked --release --target x86_64-unknown-linux-musl \
  -p reign-portal -p reign-package -p reign-client --bins
cp target/wasm32-unknown-unknown/release/preferences.wasm dist/
python3 -B scripts/bundle.py linux-amd64 --tools target/x86_64-unknown-linux-musl/release
```

脚本只收录明确列出的程序、默认部署文件、许可证、源码地址与校验清单。不会读取现有数据卷、用户凭据或部署目录中的 `.env`。解压后在交付包根目录运行 `sha256sum -c SHA256SUMS` 核对内容。
