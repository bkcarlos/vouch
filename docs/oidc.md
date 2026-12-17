# OpenID Connect (OIDC) Provider 接入指南

Vouch 是标准 **OpenID Connect 1.0 Provider (IdP)**，可直接为任意支持 OIDC 的应用（如 Grafana、GitLab、Gitea、OpenWebUI、ArgoCD、Outline、MinIO、自研应用等）提供统一单点登录与角色权限注入，同时内置兼容 MCP OAuth 2.1 的管理工具端点。

---

## 1. 标准端点一览

假设 `VOUCH_PUBLIC_URL=https://auth.yourdomain.com`：

| 端点 | URL | 说明 |
| --- | --- | --- |
| Discovery | `GET /.well-known/openid-configuration` / `/.well-known/oauth-authorization-server` | OpenID Connect Discovery 1.0 / RFC 8414 元数据 |
| JWKS | `GET /.well-known/jwks.json` | RS256 公钥集（RFC 7517） |
| Protected Resource | `GET /.well-known/oauth-protected-resource` / `GET /oauth/resource-metadata/{code}` | RFC 9728 元数据（内置 `vouch-mcp` 与已注册外部 MCP 资源服务器模板） |
| Dynamic Registration | `POST /oauth/register` | RFC 7591 动态客户端注册（公开 PKCE 客户端，供 MCP 客户端使用） |
| Authorization | `GET/POST /oauth/authorize` | 授权码流程入口，支持 `nonce`、`state`、`resource`（RFC 8707）、`prompt`（`none`/`login`/`consent`/`select_account`）、`max_age`、`id_token_hint`、`login_hint`、PKCE `S256`；授权响应携带 RFC 9207 `iss` 参数 |
| Token | `POST /oauth/token` | `authorization_code` 与 `refresh_token`（单次轮换、支持 `scope` 收窄与 RFC 8707 `resource` 校验），支持 `client_secret_basic` / `client_secret_post` / `none`（PKCE） |
| UserInfo | `GET/POST /oauth/userinfo` | Bearer Access Token（需含 `openid` scope）获取标准用户声明 |
| Revocation | `POST /oauth/revoke` | RFC 7009 令牌吊销（需客户端认证；吊销 Refresh Token 会连带吊销同一授权下的 Access Token） |
| End Session | `GET/POST /oauth/logout` | RP-Initiated Logout 1.0（`id_token_hint`、`client_id`、`post_logout_redirect_uri`、`state`） |

### 协议行为要点

- **PKCE**：仅支持 `S256`，提供 `code_challenge` 时必须显式传 `code_challenge_method=S256`；授权请求未带 `code_challenge` 时，令牌请求携带 `code_verifier` 会被拒绝（防 PKCE 降级）。
- **客户端认证**：机密客户端支持 `client_secret_basic` 与 `client_secret_post`，但同一请求中不允许同时使用两种方式（RFC 6749 §2.3）。
- **授权码 / Refresh Token 重放防护**：授权码被重复兑换、或已轮换的 Refresh Token 被再次使用时，Vouch 会吊销该授权下签发的全部令牌（RFC 6749 §4.1.2、RFC 9700 §4.14）。并发刷新同一 Refresh Token 也会触发该保护，客户端需串行刷新。
- **Access Token 格式**：RS256 JWT，头部 `typ: at+jwt`（RFC 9068），不可被当作 ID Token 使用。当请求携带 RFC 8707 `resource` 时，`aud` 严格绑定为目标规范 Resource URI（未注册或跨应用 `resource` 返回 `invalid_target`），并包含 `app_code`、`app_role`、`roles`、`groups` 与用户身份声明供外部资源服务器无状态验签鉴权。
- **不支持的参数**：`request` / `request_uri` / `registration` 会按 OIDC Core 返回 `request_not_supported` / `request_uri_not_supported` / `registration_not_supported`；Discovery 中显式声明 `request_parameter_supported=false`、`request_uri_parameter_supported=false`、`claims_parameter_supported=false`。
- **登出确认**：携带有效 `id_token_hint`（且属于当前登录用户）时直接登出；否则展示登出确认页，防止第三方页面通过 GET 链接强制登出（Logout CSRF）。`client_id` 与 `id_token_hint` 同时出现时必须一致。仅当提供 `id_token_hint` 或 `client_id`，且 `post_logout_redirect_uri` 与注册值完全匹配时才会回跳。
- **Issuer**：`VOUCH_PUBLIC_URL` 必须为 `https`（`localhost` / 回环地址除外），内网 HTTP 部署需显式设置 `VOUCH_ALLOW_INSECURE_PUBLIC_URL=true`。

---

## 2. 签名密钥管理（RS256）

- **默认零配置持久化**：首次启动时，Vouch 自动生成 2048-bit RSA 密钥对并持久化到 PostgreSQL `oidc_signing_keys` 表，多副本部署天然共享同一套 JWKS。
- **可选外部密钥注入**：如需自行管理私钥，可配置以下环境变量之一（优先于数据库密钥签发）：
  - `VOUCH_OIDC_SIGNING_KEY_FILE=/path/to/oidc-rsa-private.pem`（推荐）
  - `VOUCH_OIDC_SIGNING_KEY_PEM="-----BEGIN PRIVATE KEY-----\n..."`
- **密钥轮换**：在「应用配置 → OIDC 接入端点 → 签名密钥」中点击「轮换签名密钥」（或 `POST /api/admin/oidc-keys/rotate`）生成新的主密钥；旧密钥继续保留在 JWKS 中以验证已签发令牌，待旧令牌全部过期（默认 ID/Access Token 1 小时）后再「停用」（`DELETE /api/admin/oidc-keys/{kid}`）。使用外部密钥文件时需通过替换配置轮换。
- **私钥静态加密**：配置 `VOUCH_OIDC_KEY_ENCRYPTION_KEY`（推荐 `openssl rand -base64 32` 生成）后，数据库中的私钥以 AES-256-GCM 加密存储，已有明文私钥会在启动时自动加密。**丢失该密钥将无法解密已存储的签名私钥**。

---

## 3. Scope 与 Claims 映射

| Scope | 输出 Claims（ID Token / UserInfo） | 说明 |
| --- | --- | --- |
| `openid` | `iss`, `sub`, `aud`, `exp`, `iat`, `auth_time`, `nonce`, `at_hash` | `sub` 为用户不可变 UUID |
| `profile` | `preferred_username`, `name`, `updated_at` | 用户名与显示名；若客户端绑定了 Vouch 应用，同时注入 `app_code`、`app_role` |
| `email` | `email`, `email_verified` | 用户配置了邮箱时输出；Vouch 不做邮箱验证，`email_verified` 默认为 `false`，仅当管理员确认邮箱可信时设置 `VOUCH_OIDC_EMAIL_VERIFIED=true` |
| `roles` / `groups` | `roles`, `groups`, `app_code`, `app_role` | `roles` 与 `groups` 为用户的全局 Vouch 角色列表（如 `["super_admin", "dev"]`），兼容 Grafana / ArgoCD / OpenWebUI |
| `offline_access` | 签发可轮换 `refresh_token` | 需同时在客户端启用 `refresh_token` 授权模式 |

---

## 4. 与 Vouch 应用、门户与权限体系统一融合

在 Vouch 中，**「应用配置」(`/admin/apps`)** 统一管理所有业务应用的 OIDC 接入、访问策略与门户展示：

- 统一使用 `access_mode`（`restricted` / `authenticated` / `public`）、`default_role`、角色继承（`user_roles -> role_app_grants`）与用户直授（`user_app_grants`）控制访问权限。
- 统一在应用门户（`/portal`）展示用户有权访问的应用入口（`home_url`）。
- 无权访问该应用的用户在授权及 Refresh Token 续期时会被拒绝；授权通过后，ID Token、Access Token 与 `/oauth/userinfo` 自动注入 `app_code` 与用户在该应用内的实际角色 `app_role`。
- **跳过授权确认页（`skip_consent`）**：对内部可信应用（如 Grafana、GitLab）建议开启，已登录用户访问 `/oauth/authorize` 时服务端直接 302 回调应用，实现无感 SSO。

---

## 5. 常见应用配置示例

### Grafana (`grafana.ini`)

```ini
[auth.generic_oauth]
enabled = true
name = Vouch
allow_sign_up = true
client_id = grafana
client_secret = vcs_xxxxxxxx
scopes = openid profile email roles
auth_url = https://auth.yourdomain.com/oauth/authorize
token_url = https://auth.yourdomain.com/oauth/token
api_url = https://auth.yourdomain.com/oauth/userinfo
signout_redirect_url = https://auth.yourdomain.com/oauth/logout?client_id=grafana&post_logout_redirect_uri=https%3A%2F%2Fgrafana.yourdomain.com%2F
role_attribute_path = app_role == 'admin' && 'Admin' || app_role == 'editor' && 'Editor' || 'Viewer'
```

### OpenWebUI（环境变量）

```env
ENABLE_OAUTH_SIGNUP=true
OAUTH_PROVIDER_NAME=Vouch
OPENID_PROVIDER_URL=https://auth.yourdomain.com/.well-known/openid-configuration
OAUTH_CLIENT_ID=openwebui
OAUTH_CLIENT_SECRET=vcs_xxxxxxxx
OAUTH_SCOPES=openid profile email roles
OAUTH_ROLES_CLAIM=roles
OAUTH_ADMIN_ROLES=super_admin
```

---

## 6. 管理接口（Super Admin）

OIDC 配置直接作为应用（App）的 `oidc` 子字段，通过现有应用管理 API 统一维护：

- `GET /api/admin/oidc-info`：获取当前 OIDC 端点信息与活跃签名密钥摘要
- `POST /api/admin/oidc-keys/rotate`：生成新的主签名密钥
- `DELETE /api/admin/oidc-keys/{kid}`：停用（从 JWKS 移除）非主签名密钥
- `GET /api/admin/apps`：列出全部应用（已开启 OIDC 的应用包含 `oidc` 字段）
- `POST /api/admin/apps` / `PUT /api/admin/apps/{id}`：通过 `oidc` 字段启用、更新或关闭应用的 OIDC 接入（首次生成机密客户端密钥时在 `oidc_client_secret` 一次性返回）
- `POST /api/admin/apps/{id}/oidc/rotate-secret`：轮换应用的 OIDC `client_secret`（一次性返回新密钥）
- `DELETE /api/admin/apps/{id}`：删除应用并级联清理其 OIDC 客户端与令牌
