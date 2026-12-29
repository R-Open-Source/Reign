# Reign

R Open Source 的统一账号与服务端框架。部署一个 Reign 容器，在「服务中心」安装、更新和停用各软件的服务端。每个软件仍在自己的仓库发版。安装新版本无需改 Compose、增加业务端口或重启 Reign。

当前为预发布版 [0.4.0-pre.1](https://github.com/R-Open-Source/Reign/releases/tag/v0.4.0-pre.1)，使用 Rust、SQLite 和 Route/1。提供 Linux amd64 和 arm64 镜像构建。原生服务以受管进程运行，小型模块还可使用 Wasm。

## 私有部署

默认只发布 Route 的 `8788/tcp` 和 `8788/udp`。登录页和管理页由设备上的 `reign-portal` 提供本机浏览器入口，无需公网域名、HTTPS 反向代理或远程 Web 端口。登录、授权和管理请求通过受限的 Route 操作抵达 Reign。应用获得令牌后，自己连接 Route 调用服务。

```text
管理员设备                                           私有服务器
浏览器 ── 仅本机 localhost:8780 ── reign-portal ── Route ──┐
桌面应用 / CLI ──────────────── 认证后的 Route ──────────┤ Reign
                                                         ├─ 账号、OAuth、服务中心
                                                         ├─ Wasm 模块
                                                         └─ 回环 Route 双向 TLS ── 受管服务
```

### 1. 准备镜像和客户端

只需克隆 Reign。Cargo 和 Docker 会按目标平台自动下载 [Route-SDK v1.0.0-pre.2](https://github.com/R-Open-Source/Route-SDK/releases/tag/v1.0.0-pre.2) 的静态库，验证 Ed25519 签名清单和文件哈希后链接。无需 GitHub 令牌或私有 Route 仓库权限。断网构建见[缓存与离线用法](docs/route-sdk.md)。

```sh
git clone https://github.com/R-Open-Source/Reign.git
cd Reign

# 在 Docker 主机构建当前架构
docker compose -f compose.yaml -f compose.build.yaml build

# 在使用浏览器的设备构建本机工具
cargo build --release --locked -p reign-portal -p reign-client -p reign-package --bins
```

使用[预发布下载](https://github.com/R-Open-Source/Reign/releases/tag/v0.4.0-pre.1)中的离线包时，解压后进入包含 `compose.yaml`、`reign.toml` 和 `plugins/` 的部署目录，执行 `docker load -i ../reign-0.4.0-pre.1-linux-amd64.tar`，ARM64 主机换用 `arm64`。本机可使用与设备匹配的预编译工具。下文的 `./target/release/` 路径换成工具包的 `./bin/` 即可。

### 2. 启动一个实例

以下命令适合 Docker 和浏览器在同一台机器的场景。分开部署时先按[部署说明](docs/deployment.md)指定局域网地址和首次信任的服务包发布公钥。没有配置发布公钥也可以先使用账号和登录功能。

```sh
docker compose run --rm --no-deps --pull never reign init admin
docker compose up -d --no-build --pull never --wait
docker compose exec reign /reign health
```

初始化只执行一次，按提示输入至少 12 个字符的密码。没有默认密码，也没有公开注册入口。

### 3. 为设备签发私有入口

```sh
umask 077
docker compose exec -T reign /reign portal-create workstation \
  --management --address 127.0.0.1:8788 > workstation.portal
./target/release/reign-portal --profile workstation.portal
```

打开 [本机账号中心](http://localhost:8780)，用管理员账号登录。入口文件包含设备凭据，只交给指定设备。普通设备省略 `--management`。含管理权限的入口仍要求管理员账号和表单校验。可在服务器上使用 `portal-list` 列表和 `portal-revoke workstation` 撤销入口。

| 页面 | 能做什么 |
| --- | --- |
| 我的账号 | 查看和撤销应用授权、输入设备码、修改密码 |
| 用户管理 | 创建账号、调整角色、停用和恢复用户 |
| 服务中心 | 检查签名目录、导入签名包、批准权限、更新、回滚、停用和卸载 |
| 数据与配置 | 查看 SQLite、文件和缓存占用，编辑类型化配置，创建和恢复服务备份 |
| 日志中心 | 按服务、时间、级别和请求 ID 查日志，下载诊断包，调整保留策略 |
| 审计记录 | 核对账号、授权和服务操作，按请求关联业务审计并导出 |
| Wasm 模块 | 查看模块和客户端，重新加载本地模块 |

服务恢复点保存在原卷中。升级前请按[备份与恢复手册](docs/recovery.md)创建卷外备份。整卷恢复只写空卷，会撤销旧登录和入口。

### 4. 验证客户端登录

保持本机入口运行，在另一个终端选择浏览器回调或设备码流程。

```sh
./target/release/reign-client --verify
./target/release/reign-client --device --verify
```

示例读取用户身份，轮换刷新令牌，然后撤销本次授权。业务请求使用 Route。旧的 HTTP 身份和模块接口已移除。

## 如何接入一个软件

新项目先看[统一接入规范 v2](docs/integration.md)。各产品在自己的仓库中维护业务程序和迁移，声明需要的 SQLite、文件、缓存、配置、日志与业务审计。可先运行 `reign-pack check --dir server` 校验清单，无需签名密钥。

- [原生服务接入与发布](docs/services.md)介绍服务清单、自动登记 OAuth 客户端、签名包、升级和失败恢复。[relay-lab](examples/relay-lab) 是测试用服务，覆盖存储、双向流和不解析内容的二进制转发。
- [客户端授权与 Route 调用](docs/oauth.md)介绍浏览器回调、设备码、权限、令牌轮换和长连接续期。
- [Wasm 模块](docs/modules.md)适用于轻量的用户设置和状态。
- [部署与验收](docs/deployment.md)介绍多架构打包、私有网络、备份、升级和测试。

首版按账号提供个人空间。受信的原生服务共享容器的用户、网络和资源边界，只应批准与 Reign 同等信任的软件。各产品的设备配对、资源授权、内容加密和数据迁移由对应软件实现。Reign 不内置任何产品的服务端。

## 许可

Copyright © 2026 AyasukaRan · [GNU Affero General Public License v3.0](LICENSE) (`AGPL-3.0-only`)。Reign 和公开的 Route SDK 绑定适用 AGPLv3，附 [Route 链接许可](ROUTE-EXCEPTION)。Route 运行库的实现保持私有。分发时请保留[二进制许可](vendor/route-sdk/BINARY-LICENSE)、[第三方声明](vendor/route-sdk/THIRD-PARTY-NOTICES)和[运行库版本](vendor/route-sdk/UPSTREAM)，并按许可提供公开部分对应的完整源码。
