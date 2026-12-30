# 自有客户端的 Route 原生登录

适用于 Reign 与 reign-client `v0.5.0-pre.2`。Rift、Rime、Remote 可以把登录页直接画在自己的窗口里。登录、刷新、撤销、身份查询和业务调用全程使用 Route。无需浏览器、WebView、Portal、回调端口、HTTPS 地址或公开域名。

## 直连窗口交互

1. 首次输入 **服务器**，例如 `route://192.168.1.50:8788`、`route://home.example` 或 `route://[fd00::50]:8788`。默认端口 8788。禁止用户名、密码、路径、查询串和片段。
2. 显示服务器地址与待核对的 SHA-256 指纹。管理员在可信终端执行 `docker compose exec -T reign /reign route-info --address 192.168.1.50:8788`，通过独立可信渠道交付指纹。第一次配对需要 TCP 可达。探测仅读取公开证书并终止握手。核对前不收集密码，不发送登录请求。禁止将服务器自己报出的指纹原样传给 `verify`。
3. 保存核对过的 `TrustedServer`，再获取应用名称和请求的每一项权限。让用户输入账号、密码并选择「登录并授权」或「取消」。取消、错误指纹、证书变化或超时都要停止当前流程。不要自动切换到 Web 登录。保留产品自己的「暂不登录」和业务开关。
4. 成功后显示账号。只在用户明确开启同步、远控等功能时申请对应权限，不能把登录当成设备授权。需要长期保持会话才申请 `offline_access`。应用退出后不保存密码。
5. 以后直接从受保护的设置加载 `TrustedServer`。地址变更可用 `with_address` 保留原信任根，证书根更换必须重新配对。不要把旧令牌发送给新服务器。多服务器账号至少按信任根指纹、`issuer`、`sub` 和 `client_id` 区分。`issuer` 是稳定的账号来源标识，不用它拼接登录请求。

## 加密地址与永久 ID

适合隐藏分发文件中的主机与端口。客户端持有自己的 X25519 私钥，管理员只接收设备公钥。签发配置中包含受保护的服务名、端口、有效期、配置版本与叶证书约束。永久 ID 只标识入口，账号登录和权限审批仍然必需。此版本使用离线配对文件，不依赖公共目录。更换主机、端口或证书后，重新签发并导入更新的文件，ID 可以沿用。网络中的目标 IP、端口及 DNS 信息仍可能可见。

### 1. 在客户端生成密钥

```sh
umask 077
reign-client --generate-device-key ./reign-device.key
```

通过可信渠道把输出的公钥交给管理员核对。保管好私钥，不能发送给服务端。再次运行不会覆盖已有文件。原生应用可调用 `reign_client::route::address::generate_device_key().await` 并使用操作系统密钥库。

### 2. 在服务端签发

先启动一次当前版本的服务。在可信终端中把 `DEVICE_PUBLIC` 设为上一步的公钥，使用客户端实际可达的直连地址。端口映射到其他端口时填映射后的值。

```sh
umask 077
docker compose exec -T reign /reign route-invite \
  --device-public "$DEVICE_PUBLIC" --address route://edge.example.com:16888 \
  --days 30 > device.route-pairing.json
```

标准输出只写配对 JSON。标准错误显示永久 ID、`Pairing SHA-256` 和到期时间。把配对文件交给该设备，通过另一个可信渠道核对完整的 64 位十六进制配对指纹。该指纹绑定根证书、签发公钥和 ID，与直连的根证书指纹用途不同。不要把未核验的指纹和任意文件一起自动导入。不要将标准错误重定向到配对文件。

### 3. 使用永久 ID 登录

```sh
reign-client --pairing ./device.route-pairing.json \
  --device-key ./reign-device.key --fingerprint "$PAIRING_PIN" --verify
```

省略 `--server` 时从文件取得永久 ID，也可以传入与文件完全匹配的 `route://id/…` 或 `route://enc/v1/…`。不要把完整密文写进公开日志。CLI 在私钥旁原子保存 `.route-mark` 版本记录，并在下一次登录前恢复。不要删除或回退版本记录。移除设备时先撤销账号授权，再清理设备密钥和配对文件。

应用可使用 `NativeClient::paired(file, pin, secret, previous, client_id, uri).await`。返回客户端和 `VersionMark`，必须先把版本及配对文件保存在受保护的存储中，再调用 `begin`。后续连接使用 `connect` 或 `address_config`，不要把解密后的目标转成普通套接字而丢失签名约束。旧的 `route_config` 只对直连开放。

服务端在账号库中保存独立的签发密钥、永久 ID 和公网监听证书。首次启动会自动增加 `route_public_entry` 表，已有账号和根证书保留。监听证书在有效期内跨重启复用。服务名变更或启动时剩余有效期不足一天时会更新证书，随后为设备重新签发配置。配对文件默认 30 天，最长 365 天，不能超过当前叶证书有效期。私有服务使用的独立证书和内部端口维持原有策略。

## 注册与依赖

在产品签名包的 `clients.toml` 为每个平台单独注册。已有客户端保留原 ID。仅使用内置登录时可以省略 `redirect_uris` 和 `device_flow`。

```toml
[[clients]]
id = "rime-desktop"
name = "Rime 桌面端"
native_login = true
scopes = ["profile", "offline_access", "rime:read", "rime:write"]
```

`native_login` 默认关闭。只为受信任的自有应用开启，用户会在该应用内输入密码。公开客户端 ID 不能证明二进制来源。第三方继续使用[外部浏览器授权](oauth.md)，遵循 [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252.html)。本流程是 Reign 自有的 Route 登录接口，OAuth 令牌端点没有密码授予模式。[RFC 9700 §2.4](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.4)

客户端只依赖公开仓库。关闭默认特性后，无需链接浏览器启动器、HTTP 客户端和回调服务器。启用 `browser-oauth` 可显式保留旧的 `ReignClient` 接口。

```toml
[dependencies]
anyhow = "1"
reign-client = { git = "https://github.com/R-Open-Source/Reign.git", tag = "v0.5.0-pre.2", default-features = false }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## UI 与 SDK 对接

配对视图收到 `PairingCandidate` 后可以展示 `fingerprint()`。`verify` 需要管理员提供的完整 64 位十六进制字符串。持久化 `TrustedServer` 时保护完整性，它包含地址、公开根证书与指纹。

```rust
use reign_client::{NativeClient, NativeLogin, TrustedServer};

async fn pair(address: &str, operator_pin: &str) -> anyhow::Result<TrustedServer> {
    NativeClient::discover(address).await?.verify(operator_pin)
}

// 先调用 begin，界面根据 login.consent.name 和 permissions 显示授权项。
async fn begin(server: TrustedServer) -> anyhow::Result<(NativeClient, NativeLogin)> {
    let client = NativeClient::new(server, "rime-desktop")?;
    let login = client.begin(&["profile", "offline_access"]).await?;
    Ok((client, login))
}
```

保留 `NativeLogin` 到本次确认结束。取消时调用 `login.cancel().await?`。确认时把密码所有权交给 SDK，及时清空输入框。两条分支都消耗本次登录对象。错误重试必须重新调用 `begin`。

```rust
use reign_client::{NativeClient, NativeLogin, Profile, Tokens, TokenResponse, route};

async fn approve(client: &NativeClient, login: NativeLogin, username: &str, password: String)
    -> anyhow::Result<(Tokens, Profile, route::Connection)>
{
    let tokens = login.approve(username, password).await?;
    let user = client.profile(&tokens).await?;
    let channel = client.connect(&tokens).await?;
    Ok((tokens, user, channel))
}

async fn renew(client: &NativeClient, tokens: &Tokens) -> anyhow::Result<Tokens> {
    let refresh = tokens.refresh_token().ok_or_else(|| anyhow::anyhow!("需要重新登录"))?;
    client.refresh(refresh.secret()).await
}
```

- 同一授权只允许一个刷新任务。`renew` 返回后先原子更新系统凭据库，再调用 `client.reauthenticate(&channel, &fresh).await?` 为当前连接续期。续期失败可用新令牌重新连接，不重放结果未知的业务写入。
- 刷新后旧访问令牌立即失效。重用旧刷新令牌会撤销整条授权。刷新响应丢失时重新登录，禁止自动重试旧令牌。退出时调用 `client.revoke(&tokens).await?`，关闭连接并清理本地凭据。断网注销要向用户区分本机清除和远端撤销。
- `client.connect` 返回 `reign_client::route::Connection`，用于 `core / 1 / services.list` 和产品调用。默认由 Route 选择加密传输，只有 TCP 可达时使用 `client.tcp_only(true)`。后续业务按[统一接入规范](integration.md)验证个人空间和权限。
- 日志禁止记录密码、完整认证消息、令牌或业务正文。发布应用前使用[联调示例](../crates/reign-client/examples/native-check.rs)覆盖拒绝和重放场景。

## 连接约束

原生认证使用单独的 `reign-login` 连接，入场随机值不授予用户权限。连接最长 180 秒，仅接受 `core / 1` 的六个 JSON 单次调用。每条登录消息最多 8192 字节。认证前不能调用业务、Portal、管理接口或读取用户资料。

| 操作 | 约束 |
| --- | --- |
| `login.begin` | SDK 提交应用 ID、权限与 S256 挑战。服务端核对已启用客户端并返回应用、授权项及有效 120 秒的一次性票据 |
| `login.approve` | 用户确认后在原连接提交票据、账号和密码。通过共享的账号限流和校验后返回有效 30 秒的授权码 |
| `login.exchange` | 在原连接使用授权码和 PKCE 验证串交换令牌，复核账号和客户端状态。失败也消耗本次尝试 |
| `login.cancel` | 放弃当前票据，关闭登录连接 |
| `login.refresh`、`login.revoke` | 分别使用新的登录连接，沿用同一套授权、轮换与撤销记录 |

访问令牌只用于 `reign-access` 连接。客户端使用 SDK 处理握手和凭据，业务服务收不到账号密码或令牌。
