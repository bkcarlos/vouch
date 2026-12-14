# 网关集成与部署指南

本文档提供 **Caddy** 与 **Nginx** 接入 Vouch 的生产级配置模板、下游业务系统读取身份头的规范，以及环境变量和部署方式。

---

## 1. Caddy 集成（推荐，最简洁）

Caddy 2 原生内置 `forward_auth` 指令，自动传递 `X-Forwarded-Host`、`X-Forwarded-Uri`、`X-Forwarded-Proto`、`X-Forwarded-Method` 与 `Cookie`，且自带自动 HTTPS。

> **为什么在 Caddy 中传入 `on_401=redirect&on_403=redirect`？**  
> Caddy 的 `forward_auth` 会将认证中心返回的非 `2xx` 响应直接返回给浏览器。开启该参数后，Vouch 会对浏览器页面请求返回 `302` 跳往登录页或 `/forbidden`，而对 `Accept: application/json` 等异步接口请求保持返回 `401`/`403` JSON。

### 1.1 子域名模式（`Caddyfile` 示例）

```caddyfile
# 复用片段：清理伪造头 + Forward Auth 校验
(vouch_protect) {
	# 1. 强制剥离客户端可能伪造的身份头
	request_header -X-User-Id
	request_header -X-User-Name
	request_header -X-User-Display-Name
	request_header -X-User-Email
	request_header -X-User-Role
	request_header -X-Vouch-App

	# 2. 向 Vouch 发起正向鉴权并复制可信身份头
	forward_auth 127.0.0.1:8080 {
		uri /api/auth/verify?on_401=redirect&on_403=redirect
		copy_headers X-User-Id X-User-Name X-User-Display-Name X-User-Email X-User-Role X-Vouch-App
	}
}

# 统一认证中心入口
auth.yourdomain.com {
	# 禁止公网直接探测内部 verify 端点
	@verify path /api/auth/verify
	respond @verify 404

	reverse_proxy 127.0.0.1:8080
}

# 受保护业务系统 1
app1.yourdomain.com {
	import vouch_protect
	reverse_proxy 127.0.0.1:3001
}

# 受保护业务系统 2
app2.yourdomain.com {
	import vouch_protect
	reverse_proxy 127.0.0.1:3002
}
```

### 1.2 路径前缀模式（单域名示例）

```caddyfile
yourdomain.com {
	# 认证中心（如挂载在根路径 /login /portal /api/auth 等）
	@auth path /login* /forbidden* /portal* /profile* /admin* /assets* /api/auth/* /api/admin/*
	handle @auth {
		@verify path /api/auth/verify
		respond @verify 404
		reverse_proxy 127.0.0.1:8080
	}

	# 业务系统 1：yourdomain.com/app1
	handle /app1* {
		import vouch_protect
		reverse_proxy 127.0.0.1:3001
	}

	# 业务系统 2：yourdomain.com/app2
	handle /app2* {
		import vouch_protect
		reverse_proxy 127.0.0.1:3002
	}
}
```

---

## 2. Nginx 集成（`auth_request`）

Nginx 的 `auth_request` 要求鉴权端点严格返回 `2xx`（放行）、`401`（未登录）或 `403`（无权限），再由 `error_page` 处理跳转或提示页。

### 2.1 认证中心站点（`auth.yourdomain.com`）

```nginx
upstream vouch_backend {
    server 127.0.0.1:8080;
    keepalive 16;
}

server {
    listen 443 ssl http2;
    server_name auth.yourdomain.com;

    ssl_certificate     /etc/nginx/certs/yourdomain.com.crt;
    ssl_certificate_key /etc/nginx/certs/yourdomain.com.key;

    # 禁止外部直接访问内部鉴权端点
    location = /api/auth/verify {
        return 404;
    }

    location / {
        proxy_pass http://vouch_backend;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

### 2.2 公共鉴权片段（`/etc/nginx/snippets/vouch-auth.conf`）

```nginx
# 内部鉴权子请求（仅 Nginx 内部调用）
location = /_vouch_verify {
    internal;
    proxy_pass http://vouch_backend/api/auth/verify;
    proxy_http_version 1.1;
    proxy_set_header Connection "";

    # 不转发原始请求体，提升性能并避免 POST/上传阻塞
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";

    # 透传原始请求信息与 Cookie
    proxy_set_header X-Forwarded-Host   $http_host;
    proxy_set_header X-Forwarded-Uri    $request_uri;
    proxy_set_header X-Forwarded-Proto  $scheme;
    proxy_set_header X-Forwarded-Method $request_method;
    proxy_set_header X-Real-IP          $remote_addr;
    proxy_set_header X-Forwarded-For    $proxy_add_x_forwarded_for;
    proxy_set_header Cookie             $http_cookie;
}

# 401 处理：重定向至统一登录页并附带原地址
location @vouch_login {
    return 302 https://auth.yourdomain.com/login?redirect=$scheme://$http_host$request_uri;
}

# 403 处理：跳转至统一无权限提示页
location @vouch_forbidden {
    return 302 https://auth.yourdomain.com/forbidden?app=$vouch_app;
}
```

> **URL 编码提示**：若业务系统路径可能包含多个查询参数（如 `?a=1&b=2`），建议在登录跳转时确保完整保留。在 OpenResty / NJS 环境下可用 `ngx.escape_uri` 编码；在标准 Nginx 中，`auth.yourdomain.com` 的 `/login` 页也可以通过约定 `redirect` 始终为最后一个参数，或在 Nginx 中使用 `set_escape_uri`（`set-misc-nginx-module`）处理。

### 2.3 受保护业务系统站点（`app1.yourdomain.com`）

```nginx
server {
    listen 443 ssl http2;
    server_name app1.yourdomain.com;

    ssl_certificate     /etc/nginx/certs/yourdomain.com.crt;
    ssl_certificate_key /etc/nginx/certs/yourdomain.com.key;

    include /etc/nginx/snippets/vouch-auth.conf;

    location / {
        auth_request /_vouch_verify;

        # 读取 Vouch 返回的可信身份头（同时覆盖任何客户端同名伪造头）
        auth_request_set $vouch_user_id           $upstream_http_x_user_id;
        auth_request_set $vouch_user_name         $upstream_http_x_user_name;
        auth_request_set $vouch_user_display_name $upstream_http_x_user_display_name;
        auth_request_set $vouch_user_email        $upstream_http_x_user_email;
        auth_request_set $vouch_user_role         $upstream_http_x_user_role;
        auth_request_set $vouch_app               $upstream_http_x_vouch_app;

        error_page 401 = @vouch_login;
        error_page 403 = @vouch_forbidden;

        # 显式覆写身份头，彻底消除客户端伪造风险（空值时 Nginx 自动移除该头）
        proxy_set_header X-User-Id           $vouch_user_id;
        proxy_set_header X-User-Name         $vouch_user_name;
        proxy_set_header X-User-Display-Name $vouch_user_display_name;
        proxy_set_header X-User-Email        $vouch_user_email;
        proxy_set_header X-User-Role         $vouch_user_role;
        proxy_set_header X-Vouch-App         $vouch_app;

        proxy_set_header Host                $http_host;
        proxy_set_header X-Real-IP           $remote_addr;
        proxy_set_header X-Forwarded-For     $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto   $scheme;

        # 如业务系统不需要感知 Vouch Cookie，可保持透传或按需过滤
        proxy_pass http://127.0.0.1:3001;
    }
}
```

---

## 3. 下游业务系统接入规范

业务系统无需引入任何认证 SDK，只需读取网关注入的请求头即可获取当前用户身份：

| 请求头 | 示例值 | 说明 |
| --- | --- | --- |
| `X-User-Id` | `550e8400-e29b-41d4-a716-446655440000` | 用户全局唯一 UUID，推荐作为业务表外键/归属人 ID |
| `X-User-Name` | `alice` | ASCII 用户名 |
| `X-User-Display-Name` | `Alice%20Zhang` | URL 编码后的显示名（读取时需 `url.QueryUnescape`） |
| `X-User-Email` | `alice@yourdomain.com` | 用户邮箱（可能为空） |
| `X-User-Role` | `admin` / `user` / `viewer` | 当前用户在本应用内的角色 |

**安全前提**：
1. 业务服务端口**禁止直接暴露到公网**，仅允许网关所在本机或内网网段访问。
2. 如业务服务需要主动退出登录，引导用户访问或 POST 至 `https://auth.yourdomain.com/portal` 或调用登出入口即可。

---

## 4. 配置项说明（环境变量）

| 变量名 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `VOUCH_LISTEN_ADDR` | 否 | `127.0.0.1:8080` | HTTP 监听地址 |
| `VOUCH_DATABASE_URL` | **是** | — | PostgreSQL 连接串，如 `postgres://vouch:secret@127.0.0.1:5432/vouch?sslmode=disable` |
| `VOUCH_PUBLIC_URL` | **是** | — | 认证中心对外访问地址，如 `https://auth.yourdomain.com` |
| `VOUCH_COOKIE_NAME` | 否 | `vouch_session` | Session Cookie 名称 |
| `VOUCH_COOKIE_DOMAIN` | 否 | `""` | 子域名模式填 `.yourdomain.com`；单域名路径模式留空 |
| `VOUCH_COOKIE_SECURE` | 否 | `true` | 生产必须为 `true`；仅本地 HTTP 开发可设为 `false` |
| `VOUCH_SESSION_TTL` | 否 | `168h`（7天） | 会话有效期 |
| `VOUCH_SESSION_SLIDING` | 否 | `true` | 是否开启滑动续期（距上次活跃 > 5 分钟时触发） |
| `VOUCH_ALLOWED_REDIRECT_DOMAINS` | 否 | — | 允许回跳的域名白名单，逗号分隔，如 `.yourdomain.com` |
| `VOUCH_TRUSTED_PROXIES` | 否 | `127.0.0.1/32,::1/128` | 允许信任 `X-Forwarded-*` 及调用 `/api/auth/verify` 的网关网段 |
| `VOUCH_AUTO_MIGRATE` | 否 | `true` | 启动时是否自动执行内置 SQL 迁移 |
| `VOUCH_INIT_ADMIN_USER` | 否 | `admin` | 首次启动（用户表为空）时初始化的超级管理员用户名 |
| `VOUCH_INIT_ADMIN_PASSWORD` | 否 | 随机生成并打印日志 | 首次启动初始化密码（建议首次登录后修改并移除该环境变量） |
| `VOUCH_LOG_LEVEL` | 否 | `info` | 日志级别：`debug` / `info` / `warn` / `error` |

---

## 5. 部署方式示例

### 5.1 单二进制 + systemd（推荐单机部署）

```ini
# /etc/systemd/system/vouch.service
[Unit]
Description=Vouch Unified Auth Center
After=network.target postgresql.service

[Service]
Type=simple
User=vouch
Group=vouch
EnvironmentFile=/etc/vouch/vouch.env
ExecStart=/usr/local/bin/vouch
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true

[Install]
WantedBy=multi-user.target
```

### 5.2 Docker Compose（适合容器化与本地联调）

```yaml
services:
  postgres:
    image: postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: vouch
      POSTGRES_USER: vouch
      POSTGRES_PASSWORD: change-me-strong-password
    volumes:
      - pgdata:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U vouch"]
      interval: 5s
      timeout: 3s
      retries: 10

  vouch:
    build: .
    restart: unless-stopped
    depends_on:
      postgres:
        condition: service_healthy
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      VOUCH_LISTEN_ADDR: "0.0.0.0:8080"
      VOUCH_DATABASE_URL: "postgres://vouch:change-me-strong-password@postgres:5432/vouch?sslmode=disable"
      VOUCH_PUBLIC_URL: "https://auth.yourdomain.com"
      VOUCH_COOKIE_DOMAIN: ".yourdomain.com"
      VOUCH_ALLOWED_REDIRECT_DOMAINS: ".yourdomain.com"

volumes:
  pgdata:
```
