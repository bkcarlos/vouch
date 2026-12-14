# 架构与安全设计

本文档详细说明 Vouch 的整体架构、Forward Auth 鉴权链路、路由与 Cookie 策略、安全设计要点，以及从单机到多机的演进方案。

## 1. 系统架构概览

系统由三大核心组件构成：

1. **统一入口网关（Caddy / Nginx）**
   - 承担公网/内网统一入口、HTTPS 终结、反向代理转发。
   - 对受保护的业务系统启用 Forward Auth（Nginx `auth_request` / Caddy `forward_auth`）。
   - 严格维护**可信边界**：清除客户端携带的伪造 `X-User-*` 头，并将 Vouch 返回的可信身份头透传给上游业务服务。
2. **Vouch 认证中心（Go 单二进制 + Embed Vue 3）**
   - 同时提供：
     - 面向网关的内部鉴权端点（`GET /api/auth/verify`）
     - 面向浏览器的认证 API 与后台管理 API（`/api/auth/*`、`/api/admin/*`）
     - 内嵌的 Vue 3 单页应用（登录页、应用导航页、无权限页、管理控制台）
   - 无状态运行（会话数据持久化在 PostgreSQL 中），便于多副本水平扩展。
3. **PostgreSQL 15+**
   - 存储用户账号、应用配置、用户-应用权限映射、活跃 Session 及审计日志。
   - 前期免去 Redis 运维成本；通过合理索引（Token Hash 主键/唯一索引）单次 Session 校验耗时在亚毫秒至数毫秒级。

---

## 2. 标准鉴权请求链路

```mermaid
sequenceDiagram
    autonumber
    actor Browser as 浏览器
    participant GW as 网关 (Caddy / Nginx)
    participant Vouch as Vouch 认证中心
    participant PG as PostgreSQL
    participant App as 业务系统 (app1)

    Browser->>GW: GET https://app1.yourdomain.com/dashboard<br/>Cookie: vouch_session=<token>
    GW->>Vouch: GET /api/auth/verify<br/>Cookie: vouch_session=<token><br/>X-Forwarded-Host: app1.yourdomain.com<br/>X-Forwarded-Uri: /dashboard<br/>X-Forwarded-Proto: https<br/>X-Forwarded-Method: GET
    Vouch->>PG: 1. 按 sha256(token) 查询有效 Session 及 User<br/>2. 匹配目标 App 及用户在该 App 的 Grant 权限

    alt 未登录 / Session 过期或已吊销 / 用户已禁用
        Vouch-->>GW: 401 Unauthorized
        GW-->>Browser: 302 Found<br/>Location: https://auth.yourdomain.com/login?redirect=https%3A%2F%2Fapp1.yourdomain.com%2Fdashboard
    else 已登录但无权访问目标 App
        Vouch-->>GW: 403 Forbidden<br/>X-Vouch-App: app1
        GW-->>Browser: 403 页面或重定向至 https://auth.yourdomain.com/forbidden?app=app1
    else 校验通过
        Vouch-->>GW: 200 OK<br/>X-User-Id: <uuid><br/>X-User-Name: <username><br/>X-User-Display-Name: <url-encoded><br/>X-User-Role: <role>
        Note over GW: 清除客户端原始 X-User-* 请求头<br/>写入 Vouch 返回的可信 X-User-* 头
        GW->>App: 转发原始请求 + 可信 X-User-* 头
        App-->>GW: 业务响应
        GW-->>Browser: 返回业务响应
    end
```

### 2.1 浏览器请求 vs API/XHR 请求的 401 处理

并非所有受保护请求都适合直接返回 `302` 重定向：
- **页面导航请求**（如浏览器直接打开页面，`Accept` 包含 `text/html`）：网关在收到 `401` 时返回 `302` 跳转登录页。
- **前端异步接口请求（AJAX / Fetch / JSON API）**：若返回 `302` 跳转到登录页 HTML，可能导致前端跨域或解析错误。建议在网关层或业务层约定：
  - 方案 A（推荐，最简单）：网关对所有 `/api/` 或 `Accept: application/json` 请求遇到 `401` 直接透传 `401 JSON`，由前端拦截器触发 `window.location.href = 'https://auth.yourdomain.com/login?redirect=' + encodeURIComponent(location.href)`。
  - 方案 B：对于同域下的传统 Web 应用，统一由网关做 `302` 跳转即可。

---

## 3. 部署路由模式与 Cookie 策略

Vouch 同时支持以下两种业务系统暴露模式：

| 维度 | 模式 A：子域名模式（推荐） | 模式 B：路径前缀模式 |
| --- | --- | --- |
| 访问示例 | `auth.yourdomain.com`<br/>`app1.yourdomain.com`<br/>`app2.yourdomain.com` | `yourdomain.com/auth`<br/>`yourdomain.com/app1`<br/>`yourdomain.com/app2` |
| Cookie `Domain` | `.yourdomain.com` | 留空（Host-only Cookie，绑定 `yourdomain.com`） |
| Cookie `Path` | `/` | `/` |
| 优点 | 各业务系统根路径独立，静态资源/路由无前缀冲突 | 仅需单个域名与单张证书，内网 IP 或无泛域名场景友好 |
| 注意事项 | 所有子系统必须共享同一顶级主域 | 业务系统需支持子路径挂载（`base path`）或网关剥离前缀 |

### 3.1 应用匹配规则（App Matching）

Vouch 在 `/api/auth/verify` 收到 `X-Forwarded-Host` 和 `X-Forwarded-Uri` 后，按如下优先级匹配目标应用：

1. **精确 Host + 最长 Path 前缀匹配**：先筛选 `enabled = true` 且满足 `match_host`（支持精确域名，如 `app1.yourdomain.com`，或通配 `*`）的应用；
2. 若同一 Host 下配置了多个路径前缀（如 `/app1`、`/app1/admin`），采用**边界安全的最长前缀匹配**（要求路径完全等于前缀，或紧跟 `/` / `?`，避免 `/app10` 误匹配 `/app1`）；
3. **未匹配到任何已注册应用时的默认策略（Fail-Closed）**：
   - 生产默认采用 **安全关闭（Default Deny）**：返回 `403 Forbidden`，避免遗漏配置导致未授权暴露；
   - 可在应用配置中显式标记 `access_mode`：
     - `restricted`（默认）：仅授权用户或超级管理员可访问；
     - `authenticated`：任意已登录用户均可访问（透传默认角色 `user`，若单独配置了权限则以单独角色为准）；
     - `public`：允许匿名访问（已登录时仍可选择注入用户信息，未登录直接放行 `200 OK` 且不注入身份头）。

---

## 4. 安全设计要点

### 4.1 防止请求头伪造（Header Spoofing）

Forward Auth 架构最核心的安全边界在网关与业务系统之间：

1. **网关强制覆盖/清除**：网关转发给业务系统前，必须显式清除或覆盖所有 `X-User-*` 头（`X-User-Id`、`X-User-Name`、`X-User-Display-Name`、`X-User-Role`、`X-User-Email`），绝不允许客户端自带的同名头直通下游。
2. **网络隔离**：业务系统服务仅监听 `127.0.0.1`（单机）或仅对网关所在内网 IP 开放端口（多机），禁止外部绕过网关直接访问业务系统端口。
3. **非 ASCII 字符处理**：HTTP Header 仅保证安全传输 ASCII 字符。`X-User-Name` 限制为 ASCII 用户名（如字母、数字、下划线、短横线）；中文展示名如放入 `X-User-Display-Name` 需进行 URL 编码（percent-encoding）或由下游按 `X-User-Id` 查询。

### 4.2 Session 与 Cookie 安全

- **不透明随机 Token**：登录成功后生成 32 字节（256-bit）`crypto/rand` 高熵随机串，Base64URL 编码后写入 Cookie（默认名称 `vouch_session`）。
- **数据库仅存哈希**：PostgreSQL `sessions` 表仅保存 `SHA-256(token)`，不存明文 Token，即使数据库只读泄露也无法直接劫持在线会话。
- **Cookie 属性**：
  - `HttpOnly = true`（防 XSS 窃取）
  - `Secure = true`（生产强制 HTTPS；仅本地开发 `DEV_INSECURE_COOKIE=true` 时允许 HTTP）
  - `SameSite = Lax`（兼顾跨子域 GET 跳转回传与基础 CSRF 防护）
- **会话生命周期与滑动续期**：
  - 绝对过期时间（`expires_at`，默认 7 天）+ 可选空闲超时（`idle_timeout`，默认 24 小时）。
  - 为避免每次静态资源请求都写数据库，`last_active_at` 与滑动续期采用**节流更新**（仅当距上次更新时间超过 5 分钟时异步/低频更新 DB）。
- **登录防固定（Session Fixation）**：每次登录必定创建全新 Session，修改密码或禁用用户时立刻吊销该用户的历史 Session（修改密码时可保留当前会话）。

### 4.3 密码存储与防爆破

- **密码哈希**：采用 `Argon2id`（推荐参数：`time=2, memory=64MB, threads=4, keyLen=32`，每用户独立 16 字节随机盐），以标准 PHC 格式存储。
- **防枚举与常量时间校验**：登录失败统一返回“用户名或密码错误”；用户不存在时执行一次等效耗时的 dummy hash 校验，防止时序探测用户名是否存在。
- **登录限流**：在内存中基于令牌桶/滑动窗口按 `IP` 与 `IP + username` 双维度限流（例如同一账号连续失败 5 次触发短期锁定或冷却），防止撞库与暴力破解。

### 4.4 Open Redirect 防护

登录成功后需要根据 `?redirect=<url>` 跳回原业务系统，必须严格校验目标地址，禁止跳转到外部恶意域名：
- 仅允许跳转到：
  1. 相对路径（以单 `/` 开头且不以 `//` 开头）；
  2. 配置白名单域名（`ALLOWED_REDIRECT_DOMAINS`，如 `.yourdomain.com`）下的 `http`/`https` URL（生产仅允许 `https`）；
  3. 已注册且启用的应用对应域名。
- 校验失败时丢弃 `redirect` 参数，安全回退至 `/portal`。

### 4.5 CSRF 防护

- 针对 Vouch 自身的写操作接口（`/api/auth/logout`、`/api/auth/password`、`/api/admin/*`）：
  - 利用 Cookie `SameSite=Lax` + 校验 `Origin` / `Referer` 与认证中心自身域名一致；
  - 所有变更接口仅接受 `application/json` 请求体，或配合双提交 Token（`X-CSRF-Token`），防止表单跨站提交。

### 4.6 `/api/auth/verify` 接口访问控制

- `/api/auth/verify` 仅应被网关内部调用。
- 建议：
  - 网关侧在公网路由中屏蔽外部直接访问 `auth.yourdomain.com/api/auth/verify`；
  - 或在 Vouch 内部监听独立的内部端口（如 `:8081` 专供网关内网调用，`:8080` 对外提供登录页与管理 API），或通过 `TRUSTED_PROXIES` 限制调用来源 IP。

---

## 5. 部署演进路线

```mermaid
flowchart TB
    subgraph S1["阶段一：单机多端口（起步）"]
        GW1[本机 Caddy / Nginx<br/>:80 / :443]
        V1[Vouch 单二进制<br/>127.0.0.1:8080]
        PG1[(本机 PostgreSQL<br/>127.0.0.1:5432)]
        A1[App1 :3001 / App2 :3002]
        GW1 --> V1 --> PG1
        GW1 --> A1
    end

    subgraph S2["阶段二：多机内网部署（扩展）"]
        GW2[网关节点 Caddy / Nginx]
        V2[Vouch 节点 1..N<br/>无状态]
        PG2[(独立 PostgreSQL<br/>主从 / 托管库)]
        A2[业务节点 A / B / C<br/>内网通信]
        GW2 --> V2 --> PG2
        GW2 --> A2
    end

    S1 -- "仅修改网关上游地址与 PG DSN<br/>业务代码零改动" --> S2
```

- **阶段一（单机多端口）**：网关、Vouch、PostgreSQL 和业务服务运行在同一台服务器，通过 `127.0.0.1` 通信，延迟最低（< 1ms），维护成本接近于零。
- **阶段二（多机内网部署）**：将网关、Vouch、PostgreSQL 与各业务系统拆分至不同主机/容器，只需调整网关的 `forward_auth` 上游地址、业务上游地址与 Vouch 的数据库连接串；内网建议走私有 VPC 或 WireGuard/mTLS。
- **阶段三（高并发优化，按需）**：
  - 在 Vouch 内引入轻量的本地短 TTL 缓存（如 5~15 秒）缓存 `apps` 路由规则与只读权限结果（管理端变更时失效）；
  - 若单库 Session 查询成为瓶颈（通常需要极高 QPS 才会触及），由于仓储层通过接口抽象，可无缝切换 Session 存储至 Redis，上层无感。
