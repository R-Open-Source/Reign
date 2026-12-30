# 从公开仓库构建 Reign

Reign `0.5.0-pre.1` 使用 [Route-SDK v1.0.0-pre.2](https://github.com/R-Open-Source/Route-SDK/releases/tag/v1.0.0-pre.2)。构建机只需克隆 Reign。服务端、客户端、本机入口和受管服务使用同一套 C ABI v1。公开 Rust 绑定和头文件固定在 [vendor/route-sdk](../vendor/route-sdk)，对应的上游提交和发行地址见 [UPSTREAM](../vendor/route-sdk/UPSTREAM)。私有协议实现以静态库形式链接。

## 首次构建

```sh
git clone https://github.com/R-Open-Source/Reign.git
cd Reign
cargo build --locked --release -p reign
docker compose -f compose.yaml -f compose.build.yaml build
```

以上两条构建命令可以独立使用。Docker 源码构建使用 BuildKit。默认构建器为 Rust 1.100.1 Alpine，运行镜像从 scratch 构建。Linux amd64 和 arm64 容器分别使用 `x86_64-unknown-linux-musl` 和 `aarch64-unknown-linux-musl`。例如，在 Apple 芯片 Mac 上为 Linux amd64 构建时，Cargo 根据 Linux 目标选择库。

Cargo 依据目标三元组从公开预发布下载一个 `route-<target>.gz`，不读取 GitHub 私有凭据。下载失败时会通过 GitHub 官方 API 查询同一预发布中的附件编号并重试。下载域名通常包括 `github.com`、`api.github.com` 和 `release-assets.githubusercontent.com`。编译时先用固定的 Ed25519 公钥检查清单签名、版本和 ABI。压缩文件和解压后的静态库分别与清单中的长度及 SHA-256 比对。无匹配目标或校验失败会终止构建。HTTPS 用于下载构建依赖。运行时 Reign 与客户端之间仍使用 Route，容器启动不需要下载 SDK。

## 离线或受限网络

提前从[此版本的下载页](https://github.com/R-Open-Source/Route-SDK/releases/tag/v1.0.0-pre.2)获取需要的原始 `.gz`。不要解压或改名。也可以从已构建机器的 `$CARGO_HOME/route-sdk` 缓存复制相同文件。

**本机构建**可以指定目标文件目录。Cargo 的第三方依赖也要预先准备好。

```sh
# 联网时预取 Rust 依赖
cargo fetch --locked

# 将所需的 route-<target>.gz 放在下面指定的目录
ROUTE_SDK_DIR="$HOME/route-assets" ROUTE_SDK_OFFLINE=1 \
  cargo build --release --locked --offline -p reign
```

- `ROUTE_SDK_DIR` 只从指定目录读取。缺失、符号链接、长度和校验值不匹配都会报错。
- `ROUTE_SDK_CACHE` 可更改自动缓存的位置。缓存按版本和哈希隔离。缓存文件损坏时，按错误提示仅删除对应文件再重新下载。
- `ROUTE_SDK_OFFLINE=1` 或环境变量 `CARGO_NET_OFFLINE=true` 禁止脚本联网。完全断网时同时使用 Cargo 的 `--offline`。普通 Cargo 依赖与 Route 的二进制缓存分别管理。

**Docker 构建**从 `docker/route-sdk/` 只读挂载已下载的包。该目录忽略二进制文件，构建镜像不包含原始静态库。以 Linux amd64 为例。

```sh
cp "$HOME/route-assets/route-x86_64-unknown-linux-musl.gz" docker/route-sdk/
docker compose -f compose.yaml -f compose.build.yaml build
```

ARM64 使用 `route-aarch64-unknown-linux-musl.gz`。缺少对应文件时会自动联网。若要求整个镜像构建离线，先准备含所需工具链及 Cargo 缓存的构建镜像，指定 `REIGN_RUST_IMAGE`，并预缓存 Dockerfile 固定摘要的 PostgreSQL 归档工具镜像。也可用[预编译主程序打包](deployment.md#从源码构建和测试)。

## 接入应用

[Route 原生登录](native-login.md)由 `reign-client` 提供。PostgreSQL、S3 自动压缩、配置、日志和业务审计由 `reign-service` v0.5.0-pre.1 提供。接入时使用[服务 SDK 与清单 v3](integration.md)。这些能力复用当前的内部连接，不需要升级 Route C ABI，也不要求私有仓库访问权限。

`reign_client::route` 和 `reign_service::route` 已导出配套的公开绑定。应用引用这些类型即可，不需要再添加对私有 SDK 的依赖。已有应用如果同时引入不同来源的 Route，会遇到重复链接或类型不匹配。迁移时去掉单独的旧依赖，例如在使用客户端 SDK 的模块中加入以下声明。

```rust
use reign_client::route;
use route::{Codec, Mode, Open, Protection};
```

需要直接使用 C ABI 时，参阅 [C 接口、对象生命周期与事件](https://github.com/R-Open-Source/Route-SDK/blob/v1.0.0-pre.2/docs/abi.md)。

## 维护者更新版本

应用开发者无需执行此步骤。维护者先核对公开 SDK 的提交、签名公钥、预发布文件和许可，在根 `Cargo.toml` 更新 `route-sdk` 的精确版本，然后同步公开文件。脚本只读上游的已提交文件，不打包本地密钥或二进制文件。

```sh
sdk=/path/to/Route-SDK
commit=$(git -C "$sdk" rev-parse 'v1.0.0-pre.2^{commit}')
python3 -B scripts/sync-route-sdk.py "$sdk" "$commit"
python3 -B scripts/sync-route-sdk.py "$sdk" "$commit" --check
cargo check --workspace
./scripts/test.sh
```

将锁文件、文档和导入的源文件一起审查。分发二进制或修改后提供服务时，请参阅 [AGPLv3](../LICENSE)、[Route 链接许可](../ROUTE-EXCEPTION)、[运行库条款](../vendor/route-sdk/BINARY-LICENSE)和[第三方声明](../vendor/route-sdk/THIRD-PARTY-NOTICES)。
