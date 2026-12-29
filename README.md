# Reign

R Open Source 的统一账号与服务端框架。部署一个 Reign 容器，在「服务中心」安装、更新和停用各软件的服务端。每个软件仍在自己的仓库发版。安装新版本无需改 Compose、增加业务端口或重启 Reign。

当前版本为 **0.2.0**，使用 Rust、SQLite 和 Route/1。提供 Linux amd64 和 arm64 镜像构建。原生服务以受管进程运行，小型模块还可使用 Wasm。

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

源码构建需要同级目录中的 Route SDK。此仓库只包含 Reign 的实现和接入示例。需具备 [Route 仓库](https://github.com/R-Open-Source/Route)的读取权限。目录应为 `Reign/` 和 `Route/`，或为 Docker 构建单独设置 `ROUTE_SOURCE`。

```sh
# 在 Reign 根目录执行。前两行只在缺少 SDK 时执行
git clone https://github.com/R-Open-Source/Route.git ../Route
git -C ../Route checkout 1b741b30928817d6e08c51dac39c8352db4711c0

# 在 Docker 主机构建当前架构
docker compose -f compose.yaml -f compose.build.yaml build

# 在使用浏览器的设备构建本机工具
cargo build --release --locked -p reign-portal -p reign-client -p reign-package --bins
```

已有离线交付包时，进入包含 `compose.yaml`、`reign.toml` 和 `plugins/` 的部署目录，执行 `docker load -i ../reign-0.2.0-linux-amd64.tar`，ARM64 主机换用 `arm64`。本机工具也可直接使用与设备匹配的预编译版本。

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
| Wasm 模块 | 查看模块和客户端，重新加载本地模块 |

### 4. 验证客户端登录

保持本机入口运行，在另一个终端选择浏览器回调或设备码流程。

```sh
./target/release/reign-client --verify
./target/release/reign-client --device --verify
```

示例读取用户身份，轮换刷新令牌，然后撤销本次授权。业务请求使用 Route。旧的 HTTP 身份和模块接口已移除。

## 如何接入一个软件

- [原生服务接入与发布](docs/services.md)介绍服务清单、自动登记 OAuth 客户端、签名包、升级和失败恢复。[relay-lab](examples/relay-lab) 是测试用服务，覆盖存储、双向流和不解析内容的二进制转发。
- [客户端授权与 Route 调用](docs/oauth.md)介绍浏览器回调、设备码、权限、令牌轮换和长连接续期。
- [Wasm 模块](docs/modules.md)适用于轻量的用户设置和状态。
- [部署与验收](docs/deployment.md)介绍多架构打包、私有网络、备份、升级和测试。

首版按账号提供个人空间。受信的原生服务共享容器的用户、网络和资源边界，只应批准与 Reign 同等信任的软件。各产品的设备配对、资源授权、内容加密和数据迁移由对应软件实现。Reign 不内置任何产品的服务端。

## 许可

Copyright © 2026 AyasukaRan · [GNU Affero General Public License v3.0](LICENSE) (`AGPL-3.0-only`)。第三方组件及独立 SDK 遵循各自许可。
