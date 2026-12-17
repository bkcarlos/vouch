# MCP 能力与 OAuth 2.1 认证指南

Vouch 原生内置 **MCP（Model Context Protocol）Server**，完全移除通用静态密钥，所有远程 MCP 访问均绑定真实 Vouch 用户，并通过内置应用 **`vouch-mcp`** 实行三级权限控制（`auditor` / `operator` / `admin`）。

---

## 1. 标准 MCP OAuth 2.1 + PKCE 登录（推荐）

Antigravity、Claude、Cursor 等现代 MCP 客户端**无需手动配置任何 Token**，仅填写 URL 即可触发原生登录授权流程：

```json
{
  "mcpServers": {
    "vouch": {
      "url": "https://auth.yourdomain.com/mcp"
    }
  }
}
```

### 完整协议链路
1. 客户端连接 `https://auth.yourdomain.com/mcp` 收到 `401` 与 `WWW-Authenticate: Bearer resource_metadata="https://auth.yourdomain.com/.well-known/oauth-protected-resource"`。
2. 客户端自动发现 `/.well-known/oauth-protected-resource` 与 `/.well-known/oauth-authorization-server`，并通过 `POST /oauth/register`（RFC 7591 动态客户端注册）获取 `client_id`。
3. 浏览器打开 `https://auth.yourdomain.com/oauth/authorize`：未登录则跳往 Vouch 登录页，登录后展示授权确认页（可选择本次连接的角色上限：`auditor` / `operator` / `admin`，不得超过账号本身被授予的 `vouch-mcp` 角色）。
4. 客户端携带 PKCE `code_verifier`（S256）向 `POST /oauth/token` 换取 24 小时 `access_token`（`vmcp_...`）与 30 天自动轮换 `refresh_token`（`vmr_...`）。
5. 每次 MCP 调用均实时校验用户状态与最新 `vouch-mcp` 授权，并在审计日志中精确记录真实用户名；也可随时在 `https://auth.yourdomain.com/profile` 一键吊销已授权 Token。

---

## 2. 无头脚本 / API 登录换 Token（可选）

对于不支持浏览器 OAuth 的无头脚本或定时巡检 Agent，可使用账密直换个人 Token（同样受 `vouch-mcp` 权限与登录限流保护）：

```bash
curl -sS -X POST https://auth.yourdomain.com/api/auth/mcp-token \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"你的密码","name":"cron-agent","role":"auditor","ttl_hours":168}'
```

吊销当前 Token：
```bash
curl -sS -X DELETE https://auth.yourdomain.com/api/auth/mcp-token \
  -H "Authorization: Bearer vmcp_..."
```

---

## 3. 权限分级（内置应用 `vouch-mcp`）

| 角色（`role`） | 工具数 | 能力边界 |
| --- | --- | --- |
| `auditor`（或 `viewer`） | 9 | 只读异常分析、审计与 OIDC 端点查询（`analyze_security_anomalies`、`list_audit_logs`、`list_active_sessions`、`list_users`、`get_user_detail`、`list_apps`、`list_grants`、`list_roles`、`get_oidc_info`） |
| `operator` | 15 | `auditor` + 应急止损与业务授权（`kick_user_sessions`、`revoke_session`、`update_user` 非超管、`grant_app_access`、`revoke_app_access` 非 `vouch-mcp`、`set_user_roles` 非系统角色） |
| `admin` | 26 | 完整管理能力（含创建/删除用户、重置密码、创建/更新/删除应用与 OIDC 完整配置、轮换应用 Client Secret、轮换/停用 OIDC 签名密钥、创建/更新/删除角色、调整 `vouch-mcp` 与 `super_admin` 授权） |

> 超级管理员默认拥有 `admin` 级 MCP 权限；普通用户需在后台「权限授权」中显式授予 `vouch-mcp` 角色。若服务端配置 `VOUCH_MCP_READONLY=true`，全局所有 MCP 连接将强制封顶为 `auditor`。

---

## 4. 外部独立 MCP 资源服务器接入（RFC 9728 + 7591 + 8707 + 9068）

除了内置的 `vouch-mcp` 管理服务外，Vouch 还可作为标准 **OAuth 2.1 / OIDC 1.0 Authorization Server**，为任意外部独立 MCP 资源服务器（例如 `https://agent.yourdomain.com/mcp`、`https://tools.yourdomain.com/mcp`）提供无感登录与基于 Vouch 应用/角色的细粒度 RBAC 鉴权。

### 完整协议链路
1. 客户端（Antigravity / Claude Code / Cursor）请求外部 MCP 地址（如 `https://agent.yourdomain.com/mcp`），收到 `401 Unauthorized` 与 `WWW-Authenticate: Bearer resource_metadata="https://agent.yourdomain.com/.well-known/oauth-protected-resource"`。
2. 客户端读取外部 MCP 服务的 RFC 9728 元数据，发现 `"authorization_servers": ["https://auth.yourdomain.com"]` 与 `"resource": "https://agent.yourdomain.com/mcp"`。
3. 客户端读取 Vouch 的 `/.well-known/oauth-authorization-server`（或 `/.well-known/openid-configuration`），并通过 `POST /oauth/register`（RFC 7591 DCR）自动注册公开 PKCE 客户端（`client_id: vcli_...`）。
4. 浏览器打开 `https://auth.yourdomain.com/oauth/authorize?...&resource=https://agent.yourdomain.com/mcp&code_challenge=...&code_challenge_method=S256`：
   - Vouch 按 `resource` 精确匹配已注册的外部应用（未注册或已停用返回 RFC 8707 `invalid_target`）；
   - 按该应用的 `access_mode`（`restricted` / `authenticated` / `public`）、直授（`user_app_grants`）、角色继承（`role_app_grants`）与 `super_admin` 实时校验权限；
   - 若已开启 `resource_skip_consent`（默认开启）且浏览器已登录 Vouch，服务端直接 302 回调，实现零点击无感授权。
5. 客户端携带 PKCE `code_verifier` 与 `resource` 向 `POST /oauth/token` 换取：
   - **RFC 9068 RS256 `at+jwt` Access Token**（`aud` 严格绑定为 `https://agent.yourdomain.com/mcp`，内嵌 `sub`、`preferred_username`、`name`、`email`、`roles`、`groups`、`app_code`、`app_role`、`scope`）；
   - **单次轮换 `refresh_token`**（`vrt_...`，绑定 `resource`，刷新时重新校验用户状态与最新 `app_role`，重用即吊销整组授权）；
   - 若请求包含 `openid` scope，同时返回标准 `id_token` 并支持调用 `/oauth/userinfo`。

### 接入步骤

1. **在 Vouch 注册外部 MCP 应用**：
   - **管理后台**：进入「应用配置 → 注册应用」，填写 `code`（如 `agent`）、`name`、`access_mode`（推荐 `restricted`），勾选「外部 MCP / OAuth 2.1 资源服务器」，填写规范 `resource_uri`（如 `https://agent.yourdomain.com/mcp`）；不需要 Web OIDC 登录时可取消勾选「OIDC 单点登录配置」。
   - **或通过 Vouch MCP**：调用 `create_app`（或 `update_app`）传入 `resource_uri: "https://agent.yourdomain.com/mcp"`、`resource_skip_consent: true`（可选 `resource_scopes`），再通过 `grant_app_access` 或角色授权分配各用户在该 MCP 服务内的角色（`app_role`）。
2. **在外部 MCP 服务暴露 RFC 9728 元数据与 401 响应头**：
   - 未认证请求返回 `401` 与：
     ```http
     WWW-Authenticate: Bearer realm="agent", resource_metadata="https://agent.yourdomain.com/.well-known/oauth-protected-resource"
     ```
   - 在 `GET /.well-known/oauth-protected-resource`（以及可选 `/.well-known/oauth-protected-resource/mcp`）返回 RFC 9728 JSON（也可由网关直接反代至 Vouch 提供的 `GET https://auth.yourdomain.com/oauth/resource-metadata/<app_code>`）：
     ```json
     {
       "resource": "https://agent.yourdomain.com/mcp",
       "authorization_servers": ["https://auth.yourdomain.com"],
       "bearer_methods_supported": ["header"],
       "scopes_supported": ["openid", "profile", "email", "roles"],
       "resource_name": "Agent MCP"
     }
     ```
3. **在外部 MCP 服务本地验签 `at+jwt` 并执行 RBAC**：
   - 拉取并缓存 `https://auth.yourdomain.com/.well-known/jwks.json`（遇未知 `kid` 时刷新一次以支持密钥轮换）；
   - 严格校验：签名算法 `RS256`、JWT Header `typ == "at+jwt"`、`iss == "https://auth.yourdomain.com"`、`aud == "https://agent.yourdomain.com/mcp"`、`exp` 未过期；
   - 读取 `sub`（不可变用户 UUID）、`preferred_username`、`app_code`、`app_role`、`roles` / `groups` 与 `scope` 执行工具级细粒度鉴权与审计。
4. **客户端直接配置 URL**：
   ```json
   {
     "mcpServers": {
       "agent": {
         "url": "https://agent.yourdomain.com/mcp"
       }
     }
   }
   ```
