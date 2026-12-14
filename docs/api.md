# API 接口规范

本文档定义 Vouch 的所有 HTTP 接口，分为四类：
1. **Forward Auth 网关鉴权接口**（内部调用）
2. **认证与自服务接口**（登录、登出、个人门户、会话管理）
3. **管理员控制台接口**（仅超级管理员可访问）
4. **健康检查接口**

---

## 1. 通用约定

- **编码与格式**：除 `/api/auth/verify`（无响应体或极简响应体）外，所有接口请求与响应均采用 `application/json; charset=utf-8`。
- **认证方式**：通过 `HttpOnly` Cookie（默认名 `vouch_session`）传递会话凭据。
- **统一响应结构**：
  - 成功响应：
    ```json
    {
      "data": { ... }
    }
    ```
  - 列表分页响应：
    ```json
    {
      "data": [ ... ],
      "pagination": {
        "page": 1,
        "page_size": 20,
        "total": 125
      }
    }
    ```
  - 错误响应：
    ```json
    {
      "error": {
        "code": "INVALID_CREDENTIALS",
        "message": "用户名或密码错误"
      }
    }
    ```
- **常见错误码**：

| HTTP 状态码 | `error.code` | 说明 |
| --- | --- | --- |
| 400 | `BAD_REQUEST` / `VALIDATION_ERROR` | 参数缺失或格式非法 |
| 401 | `UNAUTHORIZED` / `INVALID_CREDENTIALS` | 未登录、Session 失效或账密错误 |
| 403 | `FORBIDDEN` / `USER_DISABLED` | 权限不足或账号已禁用 |
| 404 | `NOT_FOUND` | 资源不存在 |
| 409 | `CONFLICT` | 唯一键冲突（如用户名、应用 Code 或匹配规则重复） |
| 429 | `RATE_LIMITED` | 请求过于频繁（如登录防爆破触发） |
| 500 | `INTERNAL_ERROR` | 服务端内部错误 |

---

## 2. Forward Auth 网关鉴权接口

### `GET /api/auth/verify`

供 Nginx `auth_request` 或 Caddy `forward_auth` 发起内部子请求调用。

#### 可选查询参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `on_401` | `status` | `status`（默认，适配 Nginx `auth_request`）：未登录返回 `401`；`redirect`（适配 Caddy `forward_auth`）：若请求为页面访问（非 AJAX/JSON）则直接返回 `302` 跳转至登录页，AJAX/JSON 请求仍返回 `401` |
| `on_403` | `status` | `status`（默认）：无权限返回 `403`；`redirect`：页面请求直接跳转至 `/forbidden?app=<code>` |

#### 请求头（由网关透传）

| Header | 必填 | 说明 |
| --- | --- | --- |
| `Cookie` | 否 | 包含 `vouch_session=<token>` |
| `X-Forwarded-Host` | 是 | 用户原始访问域名（如 `app1.yourdomain.com`） |
| `X-Forwarded-Uri` | 是 | 用户原始访问路径及查询串（如 `/dashboard?tab=1`） |
| `X-Forwarded-Proto` | 否 | 原始协议（`https` / `http`） |
| `X-Forwarded-Method` | 否 | 原始 HTTP 方法（如 `GET` / `POST`） |

#### 响应状态与头

1. **校验通过 — `200 OK`**
   返回以下可信身份头供网关注入到下游请求（响应体为空）：
   - `X-User-Id`: 用户 UUID（如 `550e8400-e29b-41d4-a716-446655440000`）
   - `X-User-Name`: 用户名 ASCII（如 `alice`）
   - `X-User-Display-Name`: URL 编码后的显示名（可选）
   - `X-User-Email`: 用户邮箱（若有）
   - `X-User-Role`: 用户在目标应用中的角色（如 `admin`、`user`、`viewer`）
   - `X-Vouch-App`: 匹配到的应用 `code`（如 `app1`）

   > 若目标应用配置为 `access_mode = public` 且当前用户未登录，仍返回 `200 OK`，但所有 `X-User-*` 均置为空值（防止下游误读）。

2. **未登录 / 会话失效 / 账号已禁用 — `401 Unauthorized`**
   - 响应体为空或极简错误 JSON；
   - 可选附加 `X-Vouch-Reason: unauthenticated | session_expired | user_disabled` 便于排错；
   - 网关收到 `401` 后将浏览器重定向至 `https://auth.yourdomain.com/login?redirect=<encoded_original_url>`。

3. **已登录但无权访问 — `403 Forbidden`**
   - 附加响应头 `X-Vouch-App: <app_code>`（若应用未注册则为 `unknown`）；
   - 网关收到 `403` 后返回无权限提示页或重定向至 `https://auth.yourdomain.com/forbidden?app=<app_code>`。

---

## 3. 认证与用户自服务接口

### 3.1 `POST /api/auth/login`（登录）
- **权限**：公开（受 IP + 用户名限流保护）
- **请求体**：
  ```json
  {
    "username": "alice",
    "password": "StrongPassword123!",
    "redirect": "https://app1.yourdomain.com/dashboard"
  }
  ```
- **成功响应（`200 OK`）**：
  - 写入 `Set-Cookie: vouch_session=<token>; Path=/; Domain=.yourdomain.com; HttpOnly; Secure; SameSite=Lax; Max-Age=604800`
  - 返回 JSON：
    ```json
    {
      "data": {
        "user": {
          "id": "550e8400-e29b-41d4-a716-446655440000",
          "username": "alice",
          "display_name": "Alice Zhang",
          "email": "alice@yourdomain.com",
          "is_super_admin": false
        },
        "redirect_url": "https://app1.yourdomain.com/dashboard"
      }
    }
    ```
  > 服务端会对 `redirect` 做严格白名单校验，非法或为空时 `redirect_url` 回退为 `/portal`。

### 3.2 `POST /api/auth/logout`（登出）
- **权限**：已登录
- **行为**：吊销当前 Session 记录，并通过 `Set-Cookie`（`Max-Age=-1`）清除浏览器 Cookie。
- **成功响应**：`204 No Content`

### 3.3 `GET /api/auth/me`（获取当前登录用户）
- **权限**：已登录
- **成功响应（`200 OK`）**：返回当前用户基本信息（同登录响应中的 `user` 对象）。

### 3.4 `PUT /api/auth/password`（修改本人密码）
- **权限**：已登录
- **请求体**：
  ```json
  {
    "current_password": "OldPassword123!",
    "new_password": "NewStrongPassword456!"
  }
  ```
- **行为**：校验原密码、更新哈希，并自动吊销该用户的其他所有在线 Session（保留当前会话）。
- **成功响应**：`204 No Content`

### 3.5 `GET /api/auth/apps`（获取本人可访问应用列表）
- **权限**：已登录
- **说明**：用于个人应用门户（`/portal`），返回所有 `enabled = true`、`show_in_portal = true` 且当前用户有权限访问的应用及其角色。
- **成功响应（`200 OK`）**：
  ```json
  {
    "data": [
      {
        "id": "...",
        "code": "app1",
        "name": "数据看板",
        "description": "内部运营数据监控系统",
        "home_url": "https://app1.yourdomain.com",
        "icon_url": "",
        "role": "admin"
      }
    ]
  }
  ```

### 3.6 个人在线会话管理
- `GET /api/auth/sessions`：列出当前用户所有活跃 Session（标记 `is_current: true/false`，含 `ip_address`、`user_agent`、`created_at`、`last_active_at`、`expires_at`）。
- `DELETE /api/auth/sessions/{id}`：踢出本人的指定会话。

---

## 4. 管理员控制台接口（`/api/admin/*`）

> 所有 `/api/admin/*` 接口均要求当前会话用户为有效状态且 `is_super_admin = true`，否则返回 `401` / `403`。所有变更操作均自动写入 `audit_logs`。

### 4.1 用户管理
| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/admin/users?q=&status=&page=1&page_size=20` | 分页搜索用户列表 |
| `POST /api/admin/users` | 创建用户（`username`、`password`、`display_name`、`email`、`is_super_admin`） |
| `GET /api/admin/users/{id}` | 获取用户详情及已授权应用 |
| `PUT /api/admin/users/{id}` | 更新用户信息、启停状态（禁用时立即吊销全部 Session）、超管标记（禁止撤销最后一个超管） |
| `POST /api/admin/users/{id}/reset-password` | 管理员重置用户密码（同时吊销该用户所有在线 Session） |
| `DELETE /api/admin/users/{id}` | 删除用户（禁止删除自身） |

### 4.2 应用管理
| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/admin/apps` | 获取所有受保护应用列表 |
| `POST /api/admin/apps` | 新增应用（`code`、`name`、`match_host`、`match_path_prefix`、`access_mode`、`default_role`、`home_url`、`show_in_portal`、`enabled`） |
| `PUT /api/admin/apps/{id}` | 更新应用配置（更新后立即失效应用匹配缓存） |
| `DELETE /api/admin/apps/{id}` | 删除应用及其关联授权 |

### 4.3 应用权限（Grant）管理
| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/admin/grants?user_id=&app_id=` | 查询用户-应用权限映射 |
| `PUT /api/admin/grants` | 幂等授予或更新权限（`{ "user_id": "...", "app_id": "...", "role": "admin" }`） |
| `DELETE /api/admin/grants/{id}` | 撤销指定权限 |

### 4.4 全局在线会话管理
| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/admin/sessions?user_id=&page=1&page_size=20` | 查询全站活跃 Session |
| `DELETE /api/admin/sessions/{id}` | 强制踢出单个会话 |
| `DELETE /api/admin/users/{id}/sessions` | 强制踢出指定用户的全部会话 |

### 4.5 审计日志查询
| 方法与路径 | 说明 |
| --- | --- |
| `GET /api/admin/audit-logs?actor_id=&action=&from=&to=&page=1&page_size=50` | 分页查询审计日志 |

---

## 5. 健康检查接口

| 方法与路径 | 说明 |
| --- | --- |
| `GET /healthz` | 进程存活探针（Liveness），固定返回 `200 OK` |
| `GET /readyz` | 就绪探针（Readiness），执行 PostgreSQL `Ping`，正常返回 `200 OK`，异常返回 `503 Service Unavailable` |
