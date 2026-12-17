---
name: vouch-integration
description: >-
  Guide for integrating external web applications, APIs, SPAs, external MCP Resource Servers,
  and third-party tools (Grafana, GitLab, OpenWebUI, ArgoCD, oauth2-proxy, custom apps, MCP servers)
  with Vouch (Unified Authentication & Authorization Center) using standard OpenID Connect 1.0 (OIDC)
  and OAuth 2.1 (RFC 9728 Protected Resource Metadata, RFC 7591 DCR, RFC 8707 Resource Indicators,
  RFC 9068 at+jwt JWT Access Tokens): Discovery, JWKS (RS256), Authorization Code + PKCE / client_secret,
  ID Token / Access Token / UserInfo claims (roles, groups, app_code, app_role), app registration,
  access control, RP-Initiated Logout, and troubleshooting.
  Use this skill whenever the user wants to connect, onboard, or protect an application or external MCP
  server with Vouch, configure OIDC SSO or MCP OAuth 2.1 for Vouch, read Vouch user identity/roles from
  ID Token, at+jwt Access Token, or UserInfo, handle logout/refresh flows, or troubleshoot Vouch integration.
---

# Vouch 应用接入指南（OpenID Connect 1.0）

Vouch 是标准的 **OpenID Connect 1.0 Provider (IdP)**，通过通用 OIDC 协议为第三方应用（Grafana、GitLab、OpenWebUI、ArgoCD、Gitea、Nextcloud 等）和自研 Web / SPA / API 应用提供统一单点登录、用户身份与精细化应用角色授权。

> 若目标应用本身没有任何登录功能（例如纯静态站点或内部小工具），推荐在应用前挂接标准的 **`oauth2-proxy`** 对接 Vouch 的 OIDC 端点（详见 [references/app-configs.md](./references/app-configs.md)）。

核心链路：
`浏览器 → 目标应用 → 302 跳转 Vouch /oauth/authorize → 登录与权限校验 → 回调携带 code → 应用后端/SPA 调 /oauth/token 换取 RS256 ID Token & Access Token → 验签 (JWKS) 或查 /oauth/userinfo`

---

## Vouch 标准 OIDC 端点一览

假设 Vouch 对外地址为 `<VOUCH_PUBLIC_URL>`（例如 `https://auth.example.com`）：

| 能力 | 端点 | 说明 |
| --- | --- | --- |
| Discovery 元数据 | `GET /.well-known/openid-configuration` / `/.well-known/oauth-authorization-server` | 绝大多数 OIDC / MCP 客户端只需填此地址或 Issuer URL（显式声明不支持 `request`/`request_uri`/`claims` 参数，支持 RFC 9207 `iss`） |
| 公钥集（JWKS） | `GET /.well-known/jwks.json` | `RS256` 公钥集（支持多把活跃密钥平滑轮换），用于验证 `id_token`（`typ: JWT`）与 `access_token`（`typ: at+jwt`） |
| 受保护资源元数据 | `GET /oauth/resource-metadata/{app_code}` | RFC 9728 元数据模板（外部 MCP 服务可自行托管或直接反代此端点） |
| 动态客户端注册 | `POST /oauth/register` | RFC 7591 DCR（公开 PKCE 客户端 `none`，供 Antigravity / Claude Code / Cursor 等 MCP 客户端自动注册） |
| 授权端点 | `GET/POST /oauth/authorize` | 支持 `code`、`state`、`nonce`、`resource`（RFC 8707）、PKCE `S256`、`prompt`（`none`/`login`/`consent`/`select_account`）、`max_age`、`id_token_hint`、`login_hint`；回调携带 RFC 9207 `iss` 参数 |
| 令牌端点 | `POST /oauth/token` | 支持 `authorization_code` 与 `refresh_token`（单次轮换、支持 `scope` 收窄、RFC 8707 `resource` 校验与重用检测）；机密客户端支持 `client_secret_basic` / `client_secret_post`（不可混用），公开客户端为 `none`（PKCE） |
| 用户信息端点 | `GET/POST /oauth/userinfo` | 携带包含 `openid` scope 的 `Authorization: Bearer <access_token>` 获取实时 Claims（缺少 `openid` 返回 `403 insufficient_scope`） |
| 令牌吊销 | `POST /oauth/revoke` | RFC 7009，需客户端认证（公开客户端需 `client_id`）；吊销 Refresh Token 会连带吊销同一授权下的全部 Access Token |
| 单点登出 | `GET/POST /oauth/logout` | RP-Initiated Logout 1.0，支持 `id_token_hint`、`client_id`、`post_logout_redirect_uri`、`state` |

---

## 接入前需确认的信息

在修改配置或编写代码前，先向用户明确以下信息（上下文已有则直接复用）：

1. **Vouch Issuer URL**：`VOUCH_PUBLIC_URL`（如 `https://auth.example.com`，必须与 Discovery 返回的 `issuer` 严格一致，无末尾斜杠）。
2. **目标应用类型**：
   - 开源/第三方软件（Grafana、GitLab、OpenWebUI、ArgoCD、Gitea 等）
   - 自研服务端 Web 应用（Go / Node.js / Python / Java，推荐机密客户端 `client_secret_basic`）
   - 纯前端 SPA 或桌面/原生应用（推荐公开客户端 `none` + 强制 PKCE `S256`）
   - 外部独立 MCP 资源服务器（RFC 9728 + RFC 7591 DCR + RFC 8707 `resource` + RFC 9068 `at+jwt`，如 `https://agent.example.com/mcp`）
   - 无内置登录功能的内部工具（通过 `oauth2-proxy` 代理对接 OIDC）
3. **应用标识与回调地址**：
   - 应用 `code`（`[a-zA-Z0-9._-]{2,64}`，默认同时作为 OIDC `client_id`）与名称
   - 精确的回调地址 `redirect_uris`（支持 `https://`、`http://localhost`、`http://127.0.0.1` 或原生自定义 Scheme，不支持非本机明文 `http://`）
   - 可选的登出回调地址 `post_logout_redirect_uris` 与门户入口 `home_url`
4. **访问策略与角色要求**：`restricted`（默认，仅授权用户/角色可登）、`authenticated`（全员已登录可登）或 `public`；是否开启 `skip_consent`（内部可信应用推荐开启，实现无感 SSO）。

---

## 标准接入步骤

### 第 1 步：在 Vouch 注册应用并启用 OIDC

#### 方式 A：通过 Vouch MCP 工具自动化注册（已连接 `vouch` MCP 且具备 `admin` 角色）
1. 调用 `list_apps` 检查 `code` 是否冲突。
2. 向用户确认参数后，调用 `create_app`（直接传入 `redirect_uris` 即可自动启用 OIDC；如需修改已有应用则调用 `update_app`）。
3. **立刻保存返回值中的 `oidc_client_secret`**（机密客户端密钥仅在创建或轮换时明文返回一次）。
4. 若 `access_mode` 为 `restricted` 或需分配特定应用角色，调用 `grant_app_access`（或通过角色管理 `set_role_apps`）授权。

#### 方式 B：通过管理后台或 Admin API 注册
- **管理后台**：登录 `<VOUCH_PUBLIC_URL>/admin/apps` → 「注册应用」→ 勾选「OIDC 单点登录配置」并填写回调地址 → 保存后在弹窗中复制 `Client ID` 与一次性 `Client Secret`；也可在页面顶部点击「OIDC 接入端点」一键复制各端点 URL。
- **Admin API**：`POST /api/admin/apps`（传 `oidc: { enabled: true, redirect_uris: [...] }`）、轮换密钥 `POST /api/admin/apps/{id}/oidc/rotate-secret`、授权 `PUT /api/admin/grants`。

#### 关键配置说明
| 配置项 | 说明 |
| --- | --- |
| `client_id` | 默认复用应用 `code`（如 `grafana`），创建后锁定 |
| `token_endpoint_auth_method` | 服务端应用选 `client_secret_basic`（默认）或 `client_secret_post`（机密客户端兼容 Basic 与 POST Body 提交 Secret，但不允许同一请求同时使用两种方式）；纯前端 SPA / 移动端选 `none`（自动强制 PKCE `S256`） |
| `access_mode` | `restricted`（仅授权用户或超管可登录，无权限者在 `/oauth/authorize` 与刷新令牌时均会被拒绝）；`authenticated`（任意活跃用户可登，注入 `default_role`）；`public`（公开访问） |
| `allowed_scopes` | 默认启用 `openid`、`profile`、`email`、`roles`、`groups`、`offline_access` |
| `skip_consent` | 内部可信应用建议设为 `true`：已登录用户访问 `/oauth/authorize` 时服务端直接 302 回调，无授权确认页闪烁 |

---

### 第 2 步：配置目标应用 OIDC 客户端

- **第三方开源软件与 `oauth2-proxy` 模板**（Grafana、GitLab、OpenWebUI、ArgoCD、Gitea、`oauth2-proxy`）：见 [references/app-configs.md](./references/app-configs.md)。
- **自研应用代码接入示例**（Go、Node.js / NextAuth、Python FastAPI、纯前端 SPA `oidc-client-ts` PKCE）：见 [references/backend-examples.md](./references/backend-examples.md)。

无论哪种接入方式，必须遵循以下 **5 条安全红线**：
1. **严格校验 `state`、`nonce` 与回调 `iss`**：登录发起前生成高熵随机 `state` 与 `nonce` 存入受保护会话/Cookie，回调时逐一比对；支持 RFC 9207 的客户端应同时校验回调查询参数中的 `iss == <VOUCH_PUBLIC_URL>`（防 Mix-Up 攻击）。
2. **使用 JWKS 验签并区分令牌类型**：验签 `id_token` 必须校验 `RS256` 签名、`iss == <VOUCH_PUBLIC_URL>`、`aud == <client_id>`、`exp` 未过期；独立 API 后端验签 `access_token` 时，须校验 JWT 头部 `typ == "at+jwt"`（RFC 9068），防止 ID Token 与 Access Token 混用。
3. **Public / SPA 客户端强制显式 PKCE `S256`**：绝不在浏览器前端代码、移动端或公开仓库中硬编码 `client_secret`；发送 `code_challenge` 时必须显式传入 `code_challenge_method=S256`（Vouch 不支持 `plain` 或省略该参数）。
4. **Refresh Token 轮换与串行刷新**：Vouch 的 Refresh Token 为**单次有效旋转令牌**，每次调用 `/oauth/token`（`grant_type=refresh_token`）都会签发新的 `refresh_token` 并作废旧令牌，业务端必须持久化新令牌并**加锁串行刷新**——授权码重放或已轮换的旧 Refresh Token 被再次使用（包括并发重复刷新）都会触发安全保护，立即吊销该授权下的全部 Access Token 与 Refresh Token。
5. **敏感状态实时校验**：若业务系统需要感知用户在 Vouch 中被禁用或权限被撤销，除了短 `access_token` TTL 外，可按需调用 `/oauth/userinfo`（Vouch 会实时校验令牌吊销状态、用户活跃状态及最新应用角色）。

---

### 第 3 步：Claims 契约与角色/登出规范

#### 3.1 Scope 与 Claims 映射

| Scope | 输出 Claims（ID Token & `/oauth/userinfo`） | 业务侧使用规范 |
| --- | --- | --- |
| `openid` | `iss`, `sub`, `aud`, `exp`, `iat`, `auth_time`, `nonce`, `at_hash`, `acr`, `amr` | **`sub` 为用户不可变 UUID，推荐作为业务库用户主键/外键**（改用户名或邮箱也不变）；ID Token 附带 `acr: "1"` 与 `amr: ["pwd"]` |
| `profile` | `preferred_username`, `name`, `updated_at`（外加 `app_code`, `app_role`） | `preferred_username` 为 ASCII 用户名，`name` 为展示名（无需任何 URL 解码） |
| `email` | `email`, `email_verified` | 仅当用户在 Vouch 中配置了邮箱时输出；`email_verified` 默认 `false`（运维设置 `VOUCH_OIDC_EMAIL_VERIFIED=true` 后为 `true`），不要仅凭邮箱自动关联已有账号 |
| `roles` / `groups` | `roles`, `groups`, `app_code`, `app_role` | `roles` 与 `groups` 均为用户的 Vouch 全局角色代码数组（如 `["super_admin", "dev"]`）；`app_role` 为该用户在当前应用内生效的单一最高权限角色（如 `admin` / `editor` / `user`） |
| `offline_access` | 签发可轮换 `refresh_token` | 需在请求 `scope` 中包含 `offline_access` 且应用启用了 `refresh_token` |

#### 3.2 单点登出（RP-Initiated Logout）
业务系统退出登录时，先清理自身本地会话，再将浏览器整页跳转至 Vouch 的 `end_session_endpoint`：
```text
<VOUCH_PUBLIC_URL>/oauth/logout?id_token_hint=<id_token>&post_logout_redirect_uri=<encoded_uri>&state=<optional_state>
```
- `post_logout_redirect_uri` 必须在 Vouch 该应用的「登出回调地址」列表中精确匹配，否则 Vouch 会安全回退至 `/login`（防 Open Redirect）。
- **强烈建议携带 `id_token_hint`**：带有效 `id_token_hint` 时 Vouch 直接登出并回跳；仅带 `client_id`（或都不带）时，Vouch 会先展示「确认退出」页面（防 Logout CSRF）。`client_id` 与 `id_token_hint` 同时出现时必须一致。
- 若无需退出整个 Vouch 会话，仅需撤销客户端令牌，可在后端调用 `POST <VOUCH_PUBLIC_URL>/oauth/revoke`（携带 `token` 与客户端凭证；公开客户端携带 `client_id`）。吊销 `refresh_token` 时会连带吊销同一授权下签发的全部 `access_token`。
- 支持 `GET` 与 `POST` 两种方式访问 `/oauth/logout`（跨站 POST 会自动 303 归一化为顶层 GET，确保 `SameSite=Lax` 会话 Cookie 生效）。

#### 3.3 外部独立 MCP 资源服务器接入（RFC 9728 + 7591 + 8707 + 9068）

对于外部独立 MCP 服务（如 `https://agent.example.com/mcp`），无需配置静态 `client_id` / `client_secret`：
1. **在 Vouch 注册资源应用**：通过后台「应用配置」或 `create_app` / `update_app` 设置 `resource_uri`（如 `https://agent.example.com/mcp`）、可选 `resource_scopes`（留空默认 `openid profile email roles groups offline_access`）、`resource_skip_consent: true`（无感授权）与 `access_mode: "restricted"`，并通过 `grant_app_access` 或角色分配权限。
2. **外部 MCP 服务返回 RFC 9728 发现信息**：
   - 未认证请求返回 `401` + `WWW-Authenticate: Bearer resource_metadata="https://agent.example.com/.well-known/oauth-protected-resource"`；
   - `GET /.well-known/oauth-protected-resource`（及可选 `/.well-known/oauth-protected-resource/mcp`）返回 `resource`、`authorization_servers: ["<VOUCH_PUBLIC_URL>"]`、`bearer_methods_supported: ["header"]`、`scopes_supported`（也可直接反代至 `<VOUCH_PUBLIC_URL>/oauth/resource-metadata/<app_code>`）。
3. **外部 MCP 服务校验 RFC 9068 `at+jwt` Access Token**：
   - 通过 `<VOUCH_PUBLIC_URL>/.well-known/jwks.json` 验证 `RS256` 签名；
   - 强制校验 Header `typ == "at+jwt"`、`iss == <VOUCH_PUBLIC_URL>`、`aud == <resource_uri>`、`exp` 未过期；
   - 直接读取 Token 中的 `sub`、`preferred_username`、`name`、`roles`、`groups`、`app_code`、`app_role`、`scope` 执行细粒度 RBAC 鉴权与审计。

---

## 第 4 步：上线前验证清单

完成接入后，按以下用例逐一验证：

1. **Discovery 与 JWKS 可达性**：
   ```bash
   curl -fsS https://auth.example.com/.well-known/openid-configuration | jq '{issuer, authorization_endpoint, token_endpoint, userinfo_endpoint, jwks_uri, end_session_endpoint}'
   curl -fsS https://auth.example.com/.well-known/jwks.json | jq '.keys[] | {kid, kty, alg, use}'
   ```
   预期：`issuer` 与 `VOUCH_PUBLIC_URL` 完全一致，JWKS 返回至少一把 `RS256` 公钥。

2. **完整登录与 Claims 校验**：
   - 使用已授权账号触发 OIDC 登录，确认正常回调并建立业务会话。
   - 检查解析出的 `id_token` 或 `/oauth/userinfo` 响应包含预期的 `sub`、`preferred_username`、`name`、`email`、`roles`、`app_code`、`app_role`。

3. **权限边界测试（`restricted` 应用必测）**：
   - 使用**未授权**的普通账号登录 → 预期在 Vouch 授权页看到无访问权限提示（若 `prompt=none` 则直接回调 `error=access_denied`），无法进入目标应用。
   - 在 Vouch 禁用该用户后调用 `/oauth/userinfo` 或使用 `refresh_token` → 预期立即返回 `401 invalid_token` / `400 invalid_grant`。

4. **登出流程测试**：
   - 在业务系统点击退出 → 浏览器经 `/oauth/logout` 清除 Vouch 会话并跳回已注册的 `post_logout_redirect_uri`（或 `/login`）。

---

## 常见故障排查

| 现象 | 原因 | 解决方法 |
| --- | --- | --- |
| 授权页报错 `redirect_uri does not match registered client` | 应用发送的 `redirect_uri` 与 Vouch 中配置的不完全一致（协议、端口、末尾斜杠或路径差异） | 在 Vouch `/admin/apps` 中核对并补充精确一致的回调地址 |
| `/oauth/token` 返回 `invalid_client` | `client_id` 不存在、应用已停用，或机密客户端缺少/填错 `client_secret` | 核对应用是否启用、`Client ID` 是否正确；如遗失密钥，在 `/admin/apps` 点击「轮换密钥」并同步更新业务配置 |
| `/oauth/token` 返回 `multiple client authentication methods are not allowed` | 同一请求同时在 HTTP Basic 头和 POST Body 中提交了 `client_secret` | 仅保留其中一种认证方式（推荐 `client_secret_basic`） |
| `/oauth/token` 返回 `PKCE verification failed` / `missing code_challenge` / `code_challenge_method must be S256` | 公开客户端或「强制 PKCE」应用未发 `code_challenge`，或未显式传 `code_challenge_method=S256`，或授权未带 challenge 换票却带了 `code_verifier` | 开启客户端 SDK 的显式 PKCE `S256`，确保授权与换票两侧 PKCE 参数一致 |
| 刷新令牌突然触发整组失效（`invalid_grant` 且 `/oauth/userinfo` 返回 `401`） | 发生了授权码重放，或客户端并发/重复使用了已轮换的旧 `refresh_token`，触发了 RFC 9700 重用吊销保护 | 在客户端刷新逻辑上加单飞锁（singleflight）保证串行刷新，并在每次刷新后原子持久化新的 `refresh_token` |
| `/oauth/userinfo` 返回 `403 insufficient_scope` | Access Token 的 `scope` 中不包含 `openid` | 在授权请求的 `scope` 中包含 `openid` |
| 第三方应用拒绝登录或提示邮箱未验证（如 `oauth2-proxy` / GitLab） | Vouch 无邮箱验证流程，`email_verified` 默认为 `false` | 优先以 `sub` 绑定账号；若第三方应用强校验 `email_verified`，在确认管理员录入邮箱可信后设置 `VOUCH_OIDC_EMAIL_VERIFIED=true`（或在 `oauth2-proxy` 中启用 `--insecure-oidc-allow-unverified-email=true`） |
| 登录后未拿到 `refresh_token` | 请求的 `scope` 未包含 `offline_access`，或应用未勾选「允许 Refresh Token」 | 在客户端请求的 `scope` 中加入 `offline_access`，并确认 Vouch 应用已勾选「允许 Refresh Token」 |
| Claims 中没有 `email` / `roles` / `app_role` | 客户端请求的 `scope` 缺少 `email` / `roles`（或 `groups`），或用户未设置邮箱 | 将客户端 `scope` 设为 `openid profile email roles`（或 `groups`），并在用户管理中补充邮箱 |
| 退出登录后出现「退出 Vouch 登录？」确认页 | 登出请求未携带有效的 `id_token_hint`（例如仅传 `client_id`），触发了 RP-Initiated Logout 防 CSRF 确认 | 属于安全预期；若希望一键无感登出并回跳，请在登出 URL 中携带当前用户的 `id_token_hint` |
| 退出登录后没有跳回业务应用而是停在 `/login` | `post_logout_redirect_uri` 未在 Vouch 应用中注册、未传 `id_token_hint` / `client_id`，或两者指向的客户端不一致 | 在应用的「登出回调地址」中添加精确 URL，确保 `id_token_hint` 与 `client_id`（若同时传）匹配同一应用 |
| 本地开发提示 `unsupported redirect_uri` | 使用了非本机的明文 `http://` 地址（如 `http://192.168.1.10:3000/callback`） | 生产必须使用 `https://`；本地开发请使用 `http://localhost:<port>/...` 或 `http://127.0.0.1:<port>/...` |
