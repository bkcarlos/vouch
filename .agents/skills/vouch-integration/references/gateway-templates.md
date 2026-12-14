# Vouch 网关配置模板（Caddy & Nginx）

本文档提供生产级 Caddy 与 Nginx 集成模板，涵盖子域名模式、路径前缀模式、SPA/API 401 处理与 WebSocket 透传。将示例中的 `yourdomain.com`、`127.0.0.1:8080`（Vouch）及 `127.0.0.1:3001`（业务系统）替换为实际值。

---

## 1. Caddy 2（推荐）

Caddy 2 原生支持 `forward_auth`，自动透传 `Cookie`、`X-Forwarded-Host`、`X-Forwarded-Uri`、`X-Forwarded-Proto`、`X-Forwarded-Method`。

### 1.1 子域名模式（推荐）

```caddyfile
# 公共保护片段：剥离伪造头 + Forward Auth 鉴权 + 注入可信头
(vouch_protect) {
	request_header -X-User-Id
	request_header -X-User-Name
	request_header -X-User-Display-Name
	request_header -X-User-Email
	request_header -X-User-Role
	request_header -X-Vouch-App

	forward_auth 127.0.0.1:8080 {
		uri /api/auth/verify?on_401=redirect&on_403=redirect
		copy_headers X-User-Id X-User-Name X-User-Display-Name X-User-Email X-User-Role X-Vouch-App
	}
}

# Vouch 认证中心
auth.yourdomain.com {
	# 禁止外部直接访问内部鉴权端点
	@verify path /api/auth/verify
	respond @verify 404

	reverse_proxy 127.0.0.1:8080
}

# 受保护业务系统 1（自动兼容 WebSocket 握手鉴权）
app1.yourdomain.com {
	import vouch_protect
	reverse_proxy 127.0.0.1:3001
}
```

> **为什么 Caddy 用 `on_401=redirect&on_403=redirect`？**
> Caddy `forward_auth` 会将非 `2xx` 响应原样返给客户端。加上这两个参数后，Vouch 对浏览器页面请求返回 `302` 跳转，而对 `Accept: application/json`、`X-Requested-With: XMLHttpRequest` 或非 `GET`/`HEAD` 的 API 请求依然返回 `401`/`403` JSON。

### 1.2 路径前缀模式（单域名）

适用场景：仅有一个域名或内网 IP，无泛域名证书。Vouch 环境变量 `VOUCH_COOKIE_DOMAIN` 应留空。

```caddyfile
yourdomain.com {
	# Vouch 认证中心路径
	@auth path /login* /forbidden* /portal* /profile* /admin* /oauth/* /.well-known/* /assets/* /api/auth/* /api/admin/* /api/oauth/* /mcp
	handle @auth {
		@verify path /api/auth/verify
		respond @verify 404
		reverse_proxy 127.0.0.1:8080
	}

	# 业务系统 1：保留前缀转发（业务系统配置了 base path = /app1）
	handle /app1* {
		import vouch_protect
		reverse_proxy 127.0.0.1:3001
	}

	# 业务系统 2：需要先鉴权，再剥离 /app2 前缀转发
	# 注意：Vouch 中 match_path_prefix 仍填 /app2，因为 forward_auth 发生在 uri strip_prefix 之前
	handle /app2* {
		import vouch_protect
		uri strip_prefix /app2
		reverse_proxy 127.0.0.1:3002
	}
}
```

> **重要**：不要用 `handle_path /app2*` 直接包裹 `import vouch_protect`，因为 `handle_path` 会在 `forward_auth` 之前剥离前缀，导致 Vouch 收到的 `X-Forwarded-Uri` 丢失 `/app2` 而匹配失败。务必用 `handle /app2*` + 先 `import vouch_protect` + 后 `uri strip_prefix /app2`。

---

## 2. Nginx（`auth_request`）

Nginx 的 `auth_request` 要求鉴权端点返回 `2xx` / `401` / `403` 状态码，**不要**加 `on_401=redirect` 参数。

### 2.1 Vouch 认证中心站点（`auth.yourdomain.com`）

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

    # 禁止公网访问内部鉴权端点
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
location = /_vouch_verify {
    internal;
    proxy_pass http://vouch_backend/api/auth/verify;
    proxy_http_version 1.1;
    proxy_set_header Connection "";

    # 不转发原始请求体，防止 POST/文件上传阻塞
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";

    # 透传原始请求上下文与 Cookie
    proxy_set_header X-Forwarded-Host   $http_host;
    proxy_set_header X-Forwarded-Uri    $request_uri;
    proxy_set_header X-Forwarded-Proto  $scheme;
    proxy_set_header X-Forwarded-Method $request_method;
    proxy_set_header X-Real-IP          $remote_addr;
    proxy_set_header X-Forwarded-For    $proxy_add_x_forwarded_for;
    proxy_set_header Cookie             $http_cookie;
}

location @vouch_login {
    return 302 https://auth.yourdomain.com/login?redirect=$scheme://$http_host$request_uri;
}

location @vouch_forbidden {
    return 302 https://auth.yourdomain.com/forbidden?app=$vouch_app;
}
```

### 2.3 受保护业务系统站点（区分页面路由与 API 路由 + WebSocket）

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl http2;
    server_name app1.yourdomain.com;

    ssl_certificate     /etc/nginx/certs/yourdomain.com.crt;
    ssl_certificate_key /etc/nginx/certs/yourdomain.com.key;

    include /etc/nginx/snippets/vouch-auth.conf;

    # 1. API 路由：未登录/无权限直接返回 401/403，不 302 跳转（适配 SPA fetch/axios）
    location /api/ {
        auth_request /_vouch_verify;

        auth_request_set $vouch_user_id           $upstream_http_x_user_id;
        auth_request_set $vouch_user_name         $upstream_http_x_user_name;
        auth_request_set $vouch_user_display_name $upstream_http_x_user_display_name;
        auth_request_set $vouch_user_email        $upstream_http_x_user_email;
        auth_request_set $vouch_user_role         $upstream_http_x_user_role;
        auth_request_set $vouch_app               $upstream_http_x_vouch_app;

        # 显式覆写，彻底清除客户端伪造头（空值时 Nginx 自动移除该头）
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

        proxy_pass http://127.0.0.1:3001;
    }

    # 2. 页面路由与 WebSocket：未登录 302 跳转登录页，无权限跳转 /forbidden
    location / {
        auth_request /_vouch_verify;

        auth_request_set $vouch_user_id           $upstream_http_x_user_id;
        auth_request_set $vouch_user_name         $upstream_http_x_user_name;
        auth_request_set $vouch_user_display_name $upstream_http_x_user_display_name;
        auth_request_set $vouch_user_email        $upstream_http_x_user_email;
        auth_request_set $vouch_user_role         $upstream_http_x_user_role;
        auth_request_set $vouch_app               $upstream_http_x_vouch_app;

        error_page 401 = @vouch_login;
        error_page 403 = @vouch_forbidden;

        proxy_set_header X-User-Id           $vouch_user_id;
        proxy_set_header X-User-Name         $vouch_user_name;
        proxy_set_header X-User-Display-Name $vouch_user_display_name;
        proxy_set_header X-User-Email        $vouch_user_email;
        proxy_set_header X-User-Role         $vouch_user_role;
        proxy_set_header X-Vouch-App         $vouch_app;

        proxy_http_version 1.1;
        proxy_set_header Upgrade             $http_upgrade;
        proxy_set_header Connection          $connection_upgrade;
        proxy_set_header Host                $http_host;
        proxy_set_header X-Real-IP           $remote_addr;
        proxy_set_header X-Forwarded-For     $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto   $scheme;

        proxy_pass http://127.0.0.1:3001;
    }
}
```

> **提示**：若原始页面 URL 含有多个查询参数（`?a=1&b=2`），在标准 Nginx 中 `$request_uri` 未经 URL 编码可能会截断后续参数；如需严格保留多参数回跳，建议使用 Caddy，或在 Nginx/OpenResty 中使用 `set_escape_uri` / `ngx.escape_uri` 对回跳地址编码。
