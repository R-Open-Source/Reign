# Reign

R Open Source 的统一账号与服务端框架。部署一个 Reign 项目，使用配套的 PostgreSQL 17 和私有 RustFS，或接入已有基础设施。在「服务中心」安装、更新和停用各软件的服务端。每个软件仍在自己的仓库发版。安装新组件无需改 Compose、增加业务端口或重启 Reign。

当前为预发布版 [0.5.3-pre.1](https://github.com/R-Open-Source/Reign/releases/tag/v0.5.3-pre.1)，使用 Rust、PostgreSQL、S3 和 Route/1。提供 Linux amd64 和 arm64 镜像构建。原生服务以受管进程运行，小型模块还可使用 Wasm。

## 私有部署

全新的 PostgreSQL 账号库与状态卷会进入[首次设置](docs/deployment.md#首次启动)。部署者领取一次性设置码，在网页创建首位管理员，选择内置 RustFS 或外部 S3，再到「连接客户端」保存公网或内网地址。支持扫码的产品可以[扫描二维码或粘贴整条链接](docs/native-login.md#扫码与粘贴链接)。通用码包含地址和根证书指纹。设备专属码先核对接收设备的公钥，再为该设备加密地址。

本版允许管理员为指定的短调用批准[QUIC 来源信息](docs/services.md#按操作申请-udp-来源)。Remote Server 可据此协助已配对的设备发现自己的 UDP 映射，沿用现有 Route 端口。其他服务默认不接收此信息。

Reign 默认只发布 Route 的 `8788/tcp` 和 `8788/udp`。自有客户端可以输入 `route://主机` 或 `route://主机:端口`，核对根证书指纹后直接登录。需要隐藏连接串中的主机和端口时，可以使用[设备配对](docs/native-login.md#加密地址与永久-id)，导入 `route://enc/v1/…` 并按 `route://id/…` 登录。启用[在线可信目录](docs/deployment.md#在线可信目录)后，只需配对一次。业务域名、端口或叶证书变更后，客户端下次连接时自动更新。管理设备通过 `reign-portal` 访问本机网页。无需公网域名、远程 Web 端口或 HTTPS 反向代理。

```text
桌面端、移动端、CLI ────────── Route ──┐
本机浏览器 ── reign-portal ── Route ──┤ Reign
                                      ├─ PostgreSQL 账号库、日志和审计
                                      ├─ S3 公共存储（私有桶，透明压缩）
                                      ├─ Wasm 模块
                                      └─ 本机双向认证 Route ── 受管服务与独立 PostgreSQL 业务库
```

**从 0.5 系列升级**时请保留原 PostgreSQL、状态卷、账号和授权，同时更新 Reign 和 Portal。已有数据库的实例可[单独增加 RustFS](docs/deployment.md#已有实例接入文件存储)。既有 SQLite 实例请先阅读[离线迁移流程](docs/recovery.md#从-sqlite-离线迁移)。不要用旧卷执行 `init`，v1/v2 服务需按[统一接入规范 v3](docs/integration.md)改造并重新签名。

### 1. 准备镜像和客户端

[GHCR 预发布镜像](https://github.com/R-Open-Source/Reign/pkgs/container/reign) 同时包含 Linux amd64 和 arm64，Docker 自动选择架构。仓库中的 `compose.yaml` 默认固定版本。准备好配置后可直接拉取。

```sh
docker pull ghcr.io/r-open-source/reign:0.5.3-pre.1
# 使用本仓库的 Compose 时也可以直接执行
docker compose pull reign
```

滚动预览使用 `ghcr.io/r-open-source/reign:preview`。升级前请阅读[部署和迁移说明](docs/deployment.md)。预发布不推送 `latest`。本次 `0.5.3-pre.1` 离线包的 Compose 可在 `.env` 设置 `REIGN_IMAGE=ghcr.io/r-open-source/reign:0.5.3-pre.1` 来切换到镜像仓库。

**从源码构建**时只需克隆 Reign。Cargo 和 Docker 会按目标平台自动下载 [Route-SDK v1.0.0-pre.3](https://github.com/R-Open-Source/Route-SDK/releases/tag/v1.0.0-pre.3) 的静态库，验证 Ed25519 签名清单和文件哈希后链接。无需 GitHub 令牌或私有 Route 仓库权限。断网构建见[缓存与离线用法](docs/route-sdk.md)。

```sh
git clone https://github.com/R-Open-Source/Reign.git
cd Reign

# 在 Docker 主机构建当前架构
docker compose -f compose.yaml -f compose.build.yaml build

# 在使用客户端或管理入口的设备构建本机工具
cargo build --release --locked -p reign-portal -p reign-client -p reign-package --bins
```

使用[预发布下载](https://github.com/R-Open-Source/Reign/releases/tag/v0.5.3-pre.1)中的离线包时，解压后进入包含 `compose.yaml`、`reign.toml` 和 `plugins/` 的部署目录，执行 `docker load -i ../reign-0.5.3-pre.1-linux-amd64.tar`，ARM64 主机换用 `arm64`。本机可使用与设备匹配的预编译工具。下文的 `./target/release/` 路径换成工具包的 `./bin/` 即可。

### 2. 启动一个实例

新部署在仓库根目录或 Linux 包的 `deploy/` 运行下方命令。默认 Route 只绑定本机，局域网部署可追加 `--route-host 服务器内网IP`。

```sh
./reign-setup --data-dir /srv/reign-data
```

安装程序一次性准备 PostgreSQL 17、RustFS 私有桶和独立凭据。首次登录后可选择「内置 RustFS」并点击「验证并继续」。已有对象存储的部署可改用 `./reign-setup --storage external`，仅配套数据库，在管理页填写外部 S3 连接。目录与外部数据库的高级用法见[部署说明](docs/deployment.md#配套部署)。

Reign 默认从 GitHub Releases 获取 Rift、Rime 和 Remote 的签名服务包，包含预发布版。管理员在「服务中心」核对版本与权限后批准安装或更新。Rime 需要配置 S3。其他发布者、自建目录和离线导入见[服务包发布规则](docs/services.md#github-自动发现)。完全离线运行时设置 `REIGN_GITHUB_CATALOG=0` 并留空 `REIGN_CATALOG_URL`。

```sh
docker compose exec reign /reign health
umask 077
docker compose exec -T reign /reign portal-create workstation \
  --management --address 127.0.0.1:8788 > workstation.portal
docker compose exec -T reign /reign setup-code
./target/release/reign-portal --profile workstation.portal
```

打开 [本机设置页](http://localhost:8780/)，输入设置码，创建管理员并设置密码。设置码 15 分钟有效，重新领取立即作废旧码。公共存储也可稍后在「服务中心 → 公共存储」中设置。已初始化的实例直接登录，升级后不需要重新设置。

### 3. 直接登录

```sh
# 在部署终端生成包含完整指纹的链接，或在管理页复制链接
REIGN_LINK=$(docker compose exec -T reign /reign route-info --address 127.0.0.1:8788 --format link)

# 在客户端粘贴可信链接、确认权限，再输入账号和密码
./target/release/reign-client --server "$REIGN_LINK" --verify
```

`--verify` 还会刷新令牌、续期连接并撤销本次授权。SDK 示范见[内置 Route 登录](docs/native-login.md)。不需要启动下一节的管理入口。

### 4. 为其他管理设备签发私有入口

每台设备使用独立的入口名和文件。参考[从另一台设备管理](docs/deployment.md#从另一台设备管理)，将示例地址改成目标设备能访问的 Route 地址。升级服务器后请同步更新 Portal 程序，保留原入口文件。

打开 [本机账号中心](http://localhost:8780)，用管理员账号登录。入口文件包含设备凭据，只交给指定设备。普通设备省略 `--management`。含管理权限的入口仍要求管理员账号和表单校验。可在服务器上使用 `portal-list` 列表和 `portal-revoke workstation` 撤销入口。

| 页面 | 能做什么 |
| --- | --- |
| 我的账号 | 按授权查看设备类型、最近来源 IP、活动时间与权限，单独撤销授权、输入设备码、修改密码 |
| 用户管理 | 创建账号、调整角色、停用和恢复用户 |
| 服务中心 | 自动发现 GitHub 发布的兼容服务包，查看安装条件、导入签名包、批准权限、更新、回滚、停用和卸载 |
| 公共存储 | 查看 PostgreSQL 和 TLS 状态，验证并启用内置 RustFS 或外部 S3，检查对象写入、回读和删除 |
| 数据与配置 | 查看 PostgreSQL、S3 压缩前后用量和缓存占用，编辑类型化配置，创建和恢复服务备份 |
| 日志中心 | 按服务、时间、级别和请求 ID 查日志，下载诊断包，调整保留策略 |
| 审计记录 | 核对账号、授权和服务操作，按请求关联业务审计并导出 |
| Wasm 模块 | 查看模块和客户端，重新加载本地模块 |

自动恢复点依赖状态卷和 S3 中仍被引用的对象。升级前请按[备份与恢复手册](docs/recovery.md)创建卷外备份。整卷恢复只写空库和空卷，会撤销旧登录和入口。

### 5. 可选的 OAuth 兼容入口

保持本机入口运行，在另一个终端选择浏览器回调或设备码流程。

```sh
./target/release/reign-client --issuer http://localhost:8780 --verify
./target/release/reign-client --device --verify
```

示例读取用户身份，轮换刷新令牌，然后撤销本次授权。业务请求使用 Route。旧的 HTTP 身份和模块接口已移除。

## 如何接入一个软件

新项目先看[统一接入规范 v3](docs/integration.md)。各产品在自己的仓库中维护业务程序和迁移，声明需要的 PostgreSQL、S3 文件、缓存、配置、日志与业务审计。可先运行 `reign-pack check --dir server` 校验清单，无需签名密钥。

- [原生服务接入与发布](docs/services.md)介绍服务清单、自动登记 OAuth 客户端、签名包、升级和失败恢复。[relay-lab](examples/relay-lab) 是测试用服务，覆盖存储、双向流和不解析内容的二进制转发。
- [客户端授权与 Route 调用](docs/oauth.md)介绍浏览器回调、设备码、权限、令牌轮换和长连接续期。
- [Wasm 模块](docs/modules.md)适用于轻量的用户设置和状态。
- [部署与验收](docs/deployment.md)介绍多架构打包、私有网络、备份、升级和测试。

首版按账号提供个人空间。受信的原生服务共享容器的用户、网络和资源边界，只应批准与 Reign 同等信任的软件。各产品的设备配对、资源授权、内容加密和数据迁移由对应软件实现。Reign 不内置任何产品的服务端。

## 许可

Copyright © 2026 AyasukaRan · [GNU Affero General Public License v3.0](LICENSE) (`AGPL-3.0-only`)。Reign 和公开的 Route SDK 绑定适用 AGPLv3，附 [Route 链接许可](ROUTE-EXCEPTION)。Route 运行库的实现保持私有。分发时请保留[二进制许可](vendor/route-sdk/BINARY-LICENSE)、[第三方声明](vendor/route-sdk/THIRD-PARTY-NOTICES)和[运行库版本](vendor/route-sdk/UPSTREAM)，并按许可提供公开部分对应的完整源码。
