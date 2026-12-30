# 客户端登录协议

自有客户端使用 [Route 原生登录](native-login.md)，输入 `route://主机:端口` 即可启动配对，登录和后续令牌操作无需浏览器。下文说明保留的浏览器和设备码通道。

Reign 提供 OAuth 2.0 授权服务器，支持公开客户端、浏览器回调和设备码。登录后使用不透明访问令牌连接 Route，读取身份及业务数据。没有启用 OpenID Connect、ID Token 或第三方账号联登。

## 浏览器 OAuth 的本机入口

选择浏览器或设备码时，应用和系统浏览器使用本机入口，默认 `http://localhost:8780`。先按[部署说明](deployment.md)准备 `reign-portal` 和独立设备配置。浏览器只与本机回环地址交互。入口将预先声明的账号、OAuth 和管理操作映射到认证后的 Route 调用，私有服务端不需要公开 Web 端口。应用只获得用户授权令牌，不能获得设备入口密钥。

## 注册应用

原生服务通过签名包里的 [clients.toml](../examples/relay-lab/clients.toml) 申请登记，服务就绪后自动生效。每个平台或客户端使用独立 ID。只有独立于受管服务的静态客户端才需写入 `reign.toml` 并重建容器，例如调用 Wasm 的桌面端。

```toml
[[clients]]
id = "reader-desktop"
name = "阅读器桌面端"
redirect_uris = ["http://127.0.0.1/auth/callback", "http://[::1]/auth/callback"]
device_flow = true
scopes = ["profile", "offline_access", "preferences:read", "preferences:write"]
```

回调地址必须与注册值匹配。仅 HTTP 回环 IP 允许选择临时端口，配置中省略端口。HTTPS 回调精确匹配。注册值需要规范化，无用户名、查询串和片段。仅需设备码的客户端可省略 `redirect_uris`。应用 ID 公开可见，因此每次授权都由用户核对应用名称和权限。

| 权限 | 用途 |
| --- | --- |
| `profile` | 读取稳定的用户标识 `sub`、用户名 `username` 和显示名称 `display_name` |
| `offline_access` | 申请刷新令牌，须搭配其他权限 |
| `<服务 ID>:<能力>` | 申请当前软件清单中的某项操作权限，另需通过产品的资源权限校验 |
| `<模块 ID>:read` | 调用模块的 GET 路由 |
| `<模块 ID>:write` | 调用该模块的写路由，模块处理时可以读取已有数据 |

省略 scope 时默认申请 `profile`。实际权限必须同时满足客户端白名单和当前模块目录。读写路由分别检查，若要同时使用请申请两项权限。管理操作只接受具有管理员角色的浏览器会话和 CSRF 校验。

## 桌面端、命令行

显式选择浏览器授权的客户端通过 `ReignClient` 发起请求。下面的代码运行在 Tokio 异步环境中，依赖本仓库的 `reign-client` 和 `open`。

```rust
use reign_client::ReignClient;

let client = ReignClient::new("http://localhost:8780", "reader-desktop")?;
let tokens = client.browser_login(&["profile", "offline_access"], |url| {
    open::that(url)?;
    Ok(())
}).await?;
let me = client.profile(&tokens).await?;
println!("已登录 {}", me.display_name);
```

其他语言可以直接使用协议。所有 OAuth POST 均为 `application/x-www-form-urlencoded`。通过 `GET /.well-known/oauth-authorization-server` 查询端点和支持的流程。

1. 在本机回环 IP 上监听系统分配的临时端口。生成本次独有的随机 state 和 PKCE verifier。verifier 为 43 至 128 位 URL 非保留字符。使用 SHA-256 后无填充 Base64URL 编码得到 challenge。
2. 用系统浏览器打开 `GET /oauth/authorize`，参数为 `response_type=code`、`client_id`、`redirect_uri`、`state`、`scope`、`code_challenge`、`code_challenge_method=S256`。scope 使用空格分隔并对整个查询进行 URL 编码。
3. 浏览器登录并确认授权后访问回调地址。客户端严格校验回调路径和 state。用户拒绝时收到 `error=access_denied`，成功时收到一次性 `code`。用完立即关闭监听。令牌不会出现在回调 URL 中。
4. 在 60 秒内向 `POST /oauth/token` 提交 `grant_type=authorization_code`、`client_id`、`redirect_uri`、`code`、`code_verifier`。回调地址包含临时端口，需与第二步完全一致。

浏览器登录遵循 [RFC 8252 的原生应用流程](https://www.rfc-editor.org/rfc/rfc8252.html)和 [RFC 7636 的 PKCE 机制](https://www.rfc-editor.org/rfc/rfc7636.html)。本机开发建议保持服务地址为 `http://localhost:8780`，回调使用 `127.0.0.1`，避免不同端口共享浏览器 Cookie。

## 无浏览器设备

```sh
curl --fail http://localhost:8780/oauth/device/code \
  --data-urlencode client_id=reign-cli \
  --data-urlencode 'scope=profile offline_access'
```

返回 `device_code`、`user_code`、`verification_uri`、`verification_uri_complete`、`expires_in` 和 `interval`。只展示验证地址和用户码，保密保存 `device_code`。用户在可信设备上登录后，需要核对两边的授权码。私有部署中，如果在另一台设备操作浏览器，两台设备分别运行连接同一 Reign 的本机入口。验证地址指向浏览器所在设备的回环地址。

每隔 `interval` 秒调用 `POST /oauth/token`，提交 `grant_type=urn:ietf:params:oauth:grant-type:device_code`、`client_id`、`device_code`。初始间隔 5 秒，设备码 10 分钟过期。收到 `authorization_pending` 时继续等待，收到 `slow_down` 时本轮及之后的轮询间隔均增加 5 秒，收到 `access_denied` 或 `expired_token` 时停止。参见 [RFC 8628](https://www.rfc-editor.org/rfc/rfc8628.html)。

## 令牌和退出

成功响应包含 `access_token`、`token_type=Bearer`、`expires_in`、`scope`。申请了 `offline_access` 时还有 `refresh_token`。用户身份以 issuer 和 sub 的组合区分，不能用可变的显示名称作为用户主键。

浏览器 OAuth 客户端从同一 issuer 的 `/.well-known/oauth-authorization-server` 读取 `route_major`、`route_endpoint`、`route_server_name` 和 `route_ca_der`。信任根为无填充 Base64URL 编码的 DER 证书。本机入口还会返回 `route_dial_address` 和 `route_tcp_only`，用于选择真实私网地址或本机专线端口。地址覆盖只允许在 localhost 入口使用，并保持证书校验。应用与 Reign 直接建立 Route/1，凭据类型为 `reign-access`，证明为访问令牌的原始字节。不要把刷新令牌用于 `reign-access` 或业务调用。原生客户端只在独立登录连接使用刷新和撤销操作。

| Route 操作 | 请求 | 作用 |
| --- | --- | --- |
| `core / 1 / identity.get` | `{}` | 需要 `profile`，返回 issuer、sub、username 和 display_name |
| `core / 1 / services.list` | `{}` | 返回已就绪、属于当前客户端且有授权的服务、接口主版本、代次和操作名 |
| `core / 1 / spaces.list` | `{"service_id":"relay-lab"}` | 返回当前账号可见的个人空间 |
| `core / 1 / session.close` | `{}` | 只关闭此 Route 连接，保留 OAuth 授权 |

以上操作均为 `unary / json / transport`。下面的代码沿用登录得到的 client 和 tokens，继续在同一条连接上刷新认证。

```rust
use reign_client::{TokenResponse, route::{Open, Mode, Codec, Protection}};

let conn = client.connect(&tokens).await?;
let op = Open::new("core", 1, "services.list", Mode::Unary, Codec::Json,
                   Protection::Transport, 5000);
let body = conn.unary(op, "{}").await?;
let services: serde_json::Value = serde_json::from_slice(&body)?;
let refresh = tokens.refresh_token().expect("已获 offline_access");
let fresh = client.refresh(refresh.secret()).await?;
// 先把新令牌安全地替换到应用凭据库，再对当前连接重新认证
client.reauthenticate(&conn, &fresh).await?;
conn.close();
```

同一连接只接受同一 issuer、用户、客户端和授权的续期。重新认证不能切换用户或扩大 scope。会话关闭和令牌撤销分别处理。

- 访问令牌有效期最长 15 分钟，浏览器会话有效期 12 小时。刷新授权从首次签发起最多 30 天。
- 刷新时向 `POST /oauth/token` 提交 `grant_type=refresh_token`、`client_id`、`refresh_token`。省略 scope，或保留原权限集合。新令牌签发后，旧访问令牌和旧刷新令牌立即失效。
- 每个授权只允许一个刷新操作。客户端应串行刷新、原子替换系统凭据库中的令牌。重用旧刷新令牌会撤销同一授权产生的全部令牌。若网络中断导致刷新结果不确定，应重新登录。参见 [RFC 9700 的刷新令牌保护建议](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14)。
- 退出时调用 `POST /oauth/revoke`，传入 `client_id` 和当前有效的 `token`，随后删除本机凭据。用户也能在「我的账号」里单独撤销授权。网页退出只清除当前网页会话。
- Route 首次认证失败通常为 `UNAUTHENTICATED`。操作权限不足返回 `FORBIDDEN`，需要重新申请相应权限。运行中的调用可能收到 `REVOKED` 或连接关闭。处理结果不明确时先读取业务状态，避免重复写入。
