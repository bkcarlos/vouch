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
