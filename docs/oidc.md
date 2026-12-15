# OpenID Connect (OIDC) Provider 接入指南

Vouch 内置标准 **OpenID Connect 1.0 Provider (IdP)** 能力，除网关 Forward Auth 外，可直接为支持 OIDC 的第三方应用（如 Grafana、GitLab、Gitea、OpenWebUI、ArgoCD、Outline、MinIO、自研应用等）提供统一单点登录与权限角色注入，同时完全兼容既有的 MCP OAuth 2.1 接入。

---

## 1. 标准端点一览

假设 `VOUCH_PUBLIC_URL=https://auth.yourdomain.com`：

| 端点 | URL | 说明 |
| --- | --- | --- |
| Discovery | `GET /.well-known/openid-configuration` | OpenID Connect Discovery 1.0 元数据 |
| JWKS | `GET /.well-known/jwks.json` | RS256 公钥集（RFC 7517） |
| Authorization | `GET /oauth/authorize` | 授权码流程入口，支持 `nonce`、`state`、`prompt`（`none`/`login`/`consent`）、`max_age`、PKCE `S256` |
| Token | `POST /oauth/token` | `authorization_code` 与 `refresh_token`（单次轮换），支持 `client_secret_basic` / `client_secret_post` / `none`（PKCE） |
| UserInfo | `GET/POST /oauth/userinfo` | Bearer Access Token 获取标准用户声明 |
| Revocation | `POST /oauth/revoke` | RFC 7009 令牌吊销（Access Token / Refresh Token） |
| End Session | `GET/POST /oauth/logout` | RP-Initiated Logout 1.0（`id_token_hint`、`post_logout_redirect_uri`、`state`） |

---

## 2. 签名密钥管理（RS256）

- **默认零配置持久化**：首次启动时，Vouch 自动生成 2048-bit RSA 密钥对并持久化到 PostgreSQL `oidc_signing_keys` 表，多副本部署天然共享同一套 JWKS。
- **可选外部密钥注入**：如需自行管理私钥，可配置以下环境变量之一（优先于数据库密钥签发）：
  - `VOUCH_OIDC_SIGNING_KEY_FILE=/path/to/oidc-rsa-private.pem`（推荐）
  - `VOUCH_OIDC_SIGNING_KEY_PEM="-----BEGIN PRIVATE KEY-----\n..."`

---

## 3. Scope 与 Claims 映射

| Scope | 输出 Claims（ID Token / UserInfo） | 说明 |
| --- | --- | --- |
| `openid` | `iss`, `sub`, `aud`, `exp`, `iat`, `auth_time`, `nonce`, `at_hash` | `sub` 为用户不可变 UUID |
| `profile` | `preferred_username`, `name`, `updated_at` | 用户名与显示名；若客户端绑定了 Vouch 应用，同时注入 `app_code`、`app_role` |
| `email` | `email`, `email_verified` | 用户配置了邮箱时输出 |
| `roles` / `groups` | `roles`, `groups`, `app_code`, `app_role` | `roles` 与 `groups` 为用户的全局 Vouch 角色列表（如 `["super_admin", "dev"]`），兼容 Grafana / ArgoCD / OpenWebUI |
| `offline_access` | 签发可轮换 `refresh_token` | 需同时在客户端启用 `refresh_token` 授权模式 |

---

## 4. 与 Vouch 应用、门户与权限体系统一融合

在 Vouch 中，**「应用配置」(`/admin/apps`)** 统一管理所有业务系统，不再区分两套应用模型。创建或编辑任意应用时，可按需开启一种或同时开启两种接入方式：

- **Forward Auth（网关正向鉴权）**：配置 `match_host` + `match_path_prefix`，由 Caddy / Nginx 拦截请求并透传可信 `X-User-*` 头。
- **OIDC（标准 OpenID Connect SSO）**：勾选启用 OIDC 登录，配置 `redirect_uris`、认证方式与 Scopes，纯 OIDC 应用无需填写 `match_host`。

两者**完全共用同一套基础信息与权限体系**：
- 共用 `access_mode`（`restricted` / `authenticated` / `public`）、`default_role`、角色继承（`user_roles -> role_app_grants`）与用户直授（`user_app_grants`）。
- 共用应用门户（`/portal`）展示与入口跳转（`home_url`）。
- 启用 OIDC 后，无权访问该应用的用户在授权及 Refresh Token 续期时会被拒绝；授权通过后，ID Token、Access Token 与 `/oauth/userinfo` 自动注入 `app_code` 与用户在该应用内的实际角色 `app_role`。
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
signout_redirect_url = https://auth.yourdomain.com/oauth/logout?post_logout_redirect_uri=https%3A%2F%2Fgrafana.yourdomain.com%2F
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
- `GET /api/admin/apps`：列出全部应用（已开启 OIDC 的应用包含 `oidc` 字段）
- `POST /api/admin/apps` / `PUT /api/admin/apps/{id}`：通过 `oidc` 字段启用、更新或关闭应用的 OIDC 接入（首次生成机密客户端密钥时在 `oidc_client_secret` 一次性返回）
- `POST /api/admin/apps/{id}/oidc/rotate-secret`：轮换应用的 OIDC `client_secret`（一次性返回新密钥）
- `DELETE /api/admin/apps/{id}`：删除应用并级联清理其 OIDC 客户端与令牌
