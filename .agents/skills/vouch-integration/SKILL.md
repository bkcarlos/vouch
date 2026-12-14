---
name: vouch-integration
description: >-
  Guide for integrating external web applications, APIs, and services with Vouch
  (Unified Authentication & Authorization Center) using Forward Auth (Caddy/Nginx),
  trusted X-User-* identity headers, app registration, access control, and verification.
  Use this skill whenever the user wants to connect, onboard, or protect an application
  with Vouch, configure Caddy/Nginx forward_auth/auth_request for Vouch, read Vouch user
  identity headers in a backend/frontend app, handle 401/403/logout flows, or troubleshoot
  Vouch authentication integration.
---

# Vouch 应用接入指南（Forward Auth）

Vouch 采用 **网关层正向鉴权（Forward Auth）** 为业务系统提供统一登录、会话管理与应用级角色授权。业务系统**无需接入任何认证 SDK，也不需要对接 OIDC/OAuth**（Vouch 内置的 OAuth 2.1 仅用于 `/mcp` 接入，不用于业务 Web 应用 SSO）。

核心链路：
`浏览器 → 统一网关 (Caddy / Nginx) → GET /api/auth/verify → Vouch 校验会话与权限 → 网关剥离伪造头并注入可信 X-User-* 头 → 业务系统`

---

## 接入前需确认的信息

在动手修改配置或代码前，先向用户明确以下信息（若代码库或上下文已有，直接复用）：

1. **Vouch 实例地址**：对外地址（`VOUCH_PUBLIC_URL`，如 `https://auth.example.com`）与内网地址（如 `127.0.0.1:8080`）。
2. **接入网关类型**：`Caddy`（推荐，`forward_auth`）或 `Nginx`（`auth_request`）。
3. **域名与路由模式**：
   - **子域名模式（推荐）**：`app1.example.com`（需与 Vouch 共享主域，且 Vouch 配置 `VOUCH_COOKIE_DOMAIN=.example.com`）。
   - **路径前缀模式**：`example.com/app1`（与 Vouch 同域，Vouch 的 `VOUCH_COOKIE_DOMAIN` 留空）。
4. **目标应用信息**：应用标识 `code`（`[a-zA-Z0-9._-]{2,64}`）、名称、后端监听地址/端口、访问策略（`restricted` / `authenticated` / `public`）、是否需要按角色区分权限（如 `admin` / `editor` / `user` / `viewer`）。
5. **应用技术栈与特殊路径**：前端是否 SPA（异步 `fetch`/XHR 接口需正确处理 `401`）、是否存在需要公开访问的 Webhook/健康检查子路径。

---

## 标准接入步骤

### 第 1 步：在 Vouch 注册应用并配置权限

Vouch 采用 **Fail-Closed（默认拒绝）** 策略：未在 Vouch 注册或未启用的域名/路径，已登录用户会被返回 `403`（`X-Vouch-Reason: app_not_registered`）。

#### 方式 A：通过 Vouch MCP 工具自动化注册（若当前环境已连接 `vouch` MCP 且具备 `admin` 角色）
1. 先调用 `list_apps` 检查 `code` 以及 `match_host` + `match_path_prefix` 是否冲突。
2. 向用户确认配置参数后，调用 `create_app` 创建应用。
3. 若 `access_mode` 为 `restricted` 或需要给特定用户分配角色，调用 `grant_app_access` 授权。

#### 方式 B：通过管理后台或 Admin API 注册
- 管理后台：登录 `<VOUCH_PUBLIC_URL>/admin` → 应用管理 → 新增应用；再在权限授权中为用户分配角色。
- Admin API：`POST /api/admin/apps` 与 `PUT /api/admin/grants`（需超级管理员会话，同源调用）。

#### 关键字段与匹配规则
| 字段 | 规则与说明 |
| --- | --- |
| `code` | 唯一标识，匹配 `^[a-zA-Z0-9._-]{2,64}$`，会通过 `X-Vouch-App` 头透传给下游 |
| `match_host` | 精确域名（小写，匹配时自动剥离端口）或通配 `*`；**精确域名优先级高于 `*`** |
| `match_path_prefix` | 必须以 `/` 开头，默认 `/`；采用**边界安全的最长前缀匹配**（`/app1` 匹配 `/app1`、`/app1/`、`/app1/foo`，不误匹配 `/app10`） |
| `access_mode` | `restricted`（默认，仅显式授权用户或超管可访问）；`authenticated`（任意已登录用户可访问，未单独授权时透传 `default_role`）；`public`（允许匿名访问，匿名时 `X-User-*` 为空，已登录时仍注入真实身份头） |
| `default_role` | `authenticated`/`public` 模式下未单独授权用户的默认角色，默认 `user` |
| `home_url` | 显示在 `<VOUCH_PUBLIC_URL>/portal` 应用门户的跳转链接 |

> **混合公开路径技巧**：如果整个应用需要登录（如 `app1.example.com` + `/` 设为 `restricted`），但 `/api/webhooks` 或 `/health` 需免登录放行，可额外注册一条更长路径前缀的应用（`match_host: app1.example.com`, `match_path_prefix: /api/webhooks`, `access_mode: public`, `show_in_portal: false`），最长前缀匹配会自动生效。

> **Cookie 与回跳白名单检查**：
> - 子域名模式：确认 Vouch 环境变量 `VOUCH_COOKIE_DOMAIN=.example.com`；已启用应用的 `match_host` 会自动加入登录回跳白名单，但仍建议配置 `VOUCH_ALLOWED_REDIRECT_DOMAINS=.example.com`。
> - 多机部署：确认 Vouch 的 `VOUCH_TRUSTED_PROXIES` 包含网关内网 IP/CIDR（默认仅 `127.0.0.1/32,::1/128`），否则 `/api/auth/verify` 返回 `403 UNTRUSTED_PROXY`。

---

### 第 2 步：配置网关 Forward Auth

详细生产配置模板见 [references/gateway-templates.md](./references/gateway-templates.md)（包含 Caddy 子域名/路径模式、Nginx `auth_request`、SPA/API 401 处理与 WebSocket）。

无论使用 Caddy 还是 Nginx，必须满足以下 **4 条安全红线**：
1. **剥离客户端伪造头**：转发给下游前必须删除或强制覆写以下 6 个头：
   `X-User-Id`、`X-User-Name`、`X-User-Display-Name`、`X-User-Email`、`X-User-Role`、`X-Vouch-App`。
2. **禁止公网访问 `/api/auth/verify`**：在 Vouch 自身站点配置中拦截 `/api/auth/verify` 返回 `404`。
3. **业务服务网络隔离**：下游应用只监听 `127.0.0.1` 或仅允许网关内网网段访问，严禁公网直连绕过网关。
4. **路径模式顺序**：使用 `match_path_prefix` 时，Forward Auth 必须在剥离路径前缀**之前**执行，确保 Vouch 收到的 `X-Forwarded-Uri` 带有原始前缀。

> **Caddy 特别说明**：`forward_auth` 应指向 `/api/auth/verify?on_401=redirect&on_403=redirect`。Vouch 会自动识别请求类型——浏览器页面导航（`GET`/`HEAD` 且非 XHR/非纯 JSON `Accept`）返回 `302` 跳转至登录页或 `/forbidden`；AJAX/JSON API 请求仍返回 `401`/`403` JSON。

---

### 第 3 步：下游业务系统接入身份与权限

各语言中间件及前端拦截器完整示例见 [references/backend-examples.md](./references/backend-examples.md)。

#### 3.1 可信请求头契约

| 请求头 | 示例值 | 业务侧使用规范 |
| --- | --- | --- |
| `X-User-Id` | `550e8400-e29b-41d4-a716-446655440000` | 用户全局唯一 UUID，**推荐作为业务库用户主键/外键**（即使改用户名或邮箱也不变） |
| `X-User-Name` | `alice` | ASCII 用户名（`[a-zA-Z0-9._-]{2,64}`） |
| `X-User-Display-Name` | `Alice+Zhang` / `%E5%BC%A0%E4%B8%89` | **经 `url.QueryEscape` 编码**（空格为 `+`，中文为百分号编码）；读取时必须按 Query Unescape 解码（Go: `url.QueryUnescape`；JS: `decodeURIComponent(v.replace(/\+/g, ' '))`；Python: `urllib.parse.unquote_plus`） |
| `X-User-Email` | `alice@example.com` | 用户邮箱，可能为空字符串 |
| `X-User-Role` | `admin` / `editor` / `user` / `viewer` | 当前用户在本应用内的生效角色（超管未单独授权时默认为 `admin`，由 `VOUCH_SUPER_ADMIN_ROLE` 决定） |
| `X-Vouch-App` | `app1` | 匹配到的 Vouch 应用 `code` |

- **判断登录态**：在 `public` 模式下，匿名请求放行但 `X-User-Id` 为空字符串，后端应以 `X-User-Id != ""` 判断是否已登录。
- **防御性校验**：受保护接口即使在网关之后，也应检查 `X-User-Id` 非空（否则返回 `401`），避免网关误配置导致匿名穿透。

#### 3.2 前端 SPA 的 401/403 与登出处理
- **API 请求头**：前端调用业务 API 时显式携带 `Accept: application/json`，确保会话过期时收到 `401` JSON 而非 `302` HTML。
- **401 自动跳登录**：在全局 HTTP 拦截器捕获 `401` 后执行整页跳转：
  ```js
  window.location.href = `${VOUCH_PUBLIC_URL}/login?redirect=${encodeURIComponent(window.location.href)}`;
  ```
- **登出与账号设置**：Vouch 的 `POST /api/auth/logout` 启用了同源 CSRF 校验（`RequireSameOrigin`），**跨子域的业务前端不要直接 `fetch` 调用该接口**。请将业务页面上的「账号管理 / 切换应用 / 退出登录」按钮直接链接至 `<VOUCH_PUBLIC_URL>/portal` 或 `<VOUCH_PUBLIC_URL>/profile`。

#### 3.3 本地开发联调
- **方式 1（推荐）**：后端认证中间件支持仅在 `APP_ENV=dev`（且显式开启开关如 `VOUCH_DEV_MOCK=true`）时读取环境变量模拟 `X-User-*` 头，生产环境强制禁止启用。
- **方式 2**：本地运行 Caddy + Vouch（`VOUCH_COOKIE_SECURE=false`、`VOUCH_COOKIE_DOMAIN=`）完整联调。

---

## 第 4 步：上线前验证清单

完成接入后，按以下用例逐一验证（替换域名为实际地址）：

1. **未登录页面访问**：
   ```bash
   curl -i -H "Accept: text/html" https://app1.example.com/
   ```
   预期：`302 Found`，`Location` 指向 `https://auth.example.com/login?redirect=...`。

2. **未登录 API 访问**：
   ```bash
   curl -i -H "Accept: application/json" https://app1.example.com/api/me
   ```
   预期：`401 Unauthorized`（而非 `302`）。

3. **防请求头伪造测试（必测）**：
   ```bash
   curl -i -H "Accept: application/json" \
     -H "X-User-Id: 00000000-0000-0000-0000-000000000001" \
     -H "X-User-Name: fakeadmin" \
     -H "X-User-Role: admin" \
     https://app1.example.com/api/me
   ```
   预期：受保护应用仍返回 `401`；若是 `public` 应用，下游收到的 `X-User-*` 必须为空，不能出现 `fakeadmin`。

4. **内部 Verify 端点隔离测试**：
   ```bash
   curl -i https://auth.example.com/api/auth/verify
   ```
   预期：`404 Not Found`（网关拦截生效）。

5. **权限与身份端到端测试**：
   - 未授权普通用户登录访问 `restricted` 应用 → 预期 `403` 或跳转 `/forbidden?app=<code>`。
   - 授权用户登录后访问 → 预期 `200 OK`，业务系统正确识别 `X-User-Id`、解码后的中文 `X-User-Display-Name` 及对应的 `X-User-Role`。
   - 业务服务端口公网不可直连（如直接访问服务器 IP + 业务端口被防火墙拒绝或未监听公网网卡）。

---

## 常见故障排查

| 现象 | 原因 | 解决方法 |
| --- | --- | --- |
| 网关日志显示 verify 返回 `403 UNTRUSTED_PROXY` | 网关出口 IP 不在 `VOUCH_TRUSTED_PROXIES` 中 | 将网关内网 IP/CIDR（或 Docker 网段）加入 `VOUCH_TRUSTED_PROXIES` 并重启 Vouch |
| 已登录却总是跳回登录页（死循环） | 浏览器未向业务域名携带 `vouch_session` Cookie | 子域名模式检查 `VOUCH_COOKIE_DOMAIN=.example.com`；本地 HTTP 调试检查 `VOUCH_COOKIE_SECURE=false` |
| 登录后跳到 `/portal` 而不是回到业务页 | `redirect` URL 未通过 Open Redirect 白名单校验 | 检查目标应用是否已启用且 `match_host` 正确，或将主域加入 `VOUCH_ALLOWED_REDIRECT_DOMAINS`；生产环境下回跳 URL 必须为 `https` |
| 已登录访问返回 `403`（`app_not_registered`） | Vouch 中未注册匹配该 Host/Path 的启用应用，或路径前缀在鉴权前被网关剥离 | 检查 `match_host`、`match_path_prefix`、`enabled=true`；确认网关先鉴权再 `strip_prefix` |
| 中文显示名乱码或空格变成 `+` | 未对 `X-User-Display-Name` 做 Query Unescape 解码 | 使用 `url.QueryUnescape`（Go）/ `unquote_plus`（Python）/ `decodeURIComponent(s.replace(/\+/g, ' '))`（JS） |
| 修改应用配置后几秒内未生效 | 多副本部署时其他节点存在最长 10 秒应用缓存（单副本修改会立即失效缓存） | 等待最多 10 秒或确认调用的是同一 Vouch 实例 |
