# 下游业务系统接入代码示例

所有示例均遵循 Vouch 请求头契约：
- 以 `X-User-Id`（UUID）作为业务系统内稳定的用户标识；
- 对 `X-User-Display-Name` 执行 **Query Unescape** 解码（Vouch 服务端使用 Go `url.QueryEscape` 编码，空格为 `+`，非 ASCII 字符为 `%XX`）；
- 防御性校验受保护路由必须存在 `X-User-Id`；
- 本地无网关开发时可通过显式开关注入 Mock 身份（生产环境绝不可开启）。

---

## 1. Go（`net/http` / `chi` / `gin` 通用提取逻辑）

```go
package vouchauth

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"strings"
)

type User struct {
	ID          string
	Username    string
	DisplayName string
	Email       string
	Role        string
	AppCode     string
}

type ctxKey struct{}

func UserFromContext(ctx context.Context) (*User, bool) {
	u, ok := ctx.Value(ctxKey{}).(*User)
	return u, ok && u != nil
}

// ExtractUser reads Vouch-injected identity headers from the request.
func ExtractUser(r *http.Request) *User {
	id := strings.TrimSpace(r.Header.Get("X-User-Id"))
	if id == "" {
		// Optional local dev fallback (never set VOUCH_DEV_MOCK=true in production)
		if os.Getenv("VOUCH_DEV_MOCK") == "true" {
			return &User{
				ID:          envOr("VOUCH_DEV_USER_ID", "00000000-0000-0000-0000-000000000001"),
				Username:    envOr("VOUCH_DEV_USER_NAME", "dev"),
				DisplayName: envOr("VOUCH_DEV_DISPLAY_NAME", "Local Dev"),
				Email:       envOr("VOUCH_DEV_EMAIL", "dev@localhost"),
				Role:        envOr("VOUCH_DEV_ROLE", "admin"),
				AppCode:     envOr("VOUCH_DEV_APP", "dev-app"),
			}
		}
		return nil
	}

	rawDisplay := r.Header.Get("X-User-Display-Name")
	displayName, err := url.QueryUnescape(rawDisplay)
	if err != nil || displayName == "" {
		displayName = rawDisplay
	}
	username := strings.TrimSpace(r.Header.Get("X-User-Name"))
	if displayName == "" {
		displayName = username
	}

	return &User{
		ID:          id,
		Username:    username,
		DisplayName: displayName,
		Email:       strings.TrimSpace(r.Header.Get("X-User-Email")),
		Role:        strings.TrimSpace(r.Header.Get("X-User-Role")),
		AppCode:     strings.TrimSpace(r.Header.Get("X-Vouch-App")),
	}
}

func RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := ExtractUser(r)
		if u == nil {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, u)))
	})
}

func RequireRole(allowed ...string) func(http.Handler) http.Handler {
	set := make(map[string]struct{}, len(allowed))
	for _, r := range allowed {
		set[strings.ToLower(r)] = struct{}{}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u, ok := UserFromContext(r.Context())
			if !ok {
				http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
				return
			}
			if _, pass := set[strings.ToLower(u.Role)]; !pass {
				http.Error(w, `{"error":"forbidden"}`, http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}
```

---

## 2. Node.js / TypeScript（Express / Fastify / Next.js Route Handler）

```ts
export interface VouchUser {
  id: string;
  username: string;
  displayName: string;
  email: string;
  role: string;
  appCode: string;
}

function decodeQueryValue(raw: string | undefined): string {
  if (!raw) return "";
  try {
    // Vouch encodes X-User-Display-Name with Go url.QueryEscape (spaces -> '+')
    return decodeURIComponent(raw.replace(/\+/g, " "));
  } catch {
    return raw;
  }
}

export function extractVouchUser(
  getHeader: (name: string) => string | string[] | null | undefined,
): VouchUser | null {
  const first = (name: string): string => {
    const v = getHeader(name);
    if (Array.isArray(v)) return (v[0] ?? "").trim();
    return (v ?? "").trim();
  };

  const id = first("x-user-id");
  if (!id) {
    if (process.env.NODE_ENV === "development" && process.env.VOUCH_DEV_MOCK === "true") {
      return {
        id: process.env.VOUCH_DEV_USER_ID || "00000000-0000-0000-0000-000000000001",
        username: process.env.VOUCH_DEV_USER_NAME || "dev",
        displayName: process.env.VOUCH_DEV_DISPLAY_NAME || "Local Dev",
        email: process.env.VOUCH_DEV_EMAIL || "dev@localhost",
        role: process.env.VOUCH_DEV_ROLE || "admin",
        appCode: process.env.VOUCH_DEV_APP || "dev-app",
      };
    }
    return null;
  }

  const username = first("x-user-name");
  const displayName = decodeQueryValue(first("x-user-display-name")) || username;

  return {
    id,
    username,
    displayName,
    email: first("x-user-email"),
    role: first("x-user-role") || "user",
    appCode: first("x-vouch-app"),
  };
}
```

Express 中间件用法：
```ts
import type { Request, Response, NextFunction } from "express";

export function requireVouchAuth(req: Request, res: Response, next: NextFunction) {
  const user = extractVouchUser((name) => req.headers[name]);
  if (!user) {
    return res.status(401).json({ error: "unauthorized" });
  }
  (req as Request & { user: VouchUser }).user = user;
  next();
}
```

Next.js App Router（`headers()`）用法：
```ts
import { headers } from "next/headers";

export async function getCurrentUser() {
  const h = await headers();
  return extractVouchUser((name) => h.get(name));
}
```

---

## 3. Python（FastAPI）

```python
import os
from dataclasses import dataclass
from urllib.parse import unquote_plus
from fastapi import Depends, HTTPException, Request, status


@dataclass(frozen=True)
class VouchUser:
    id: str
    username: str
    display_name: str
    email: str
    role: str
    app_code: str


def get_optional_user(request: Request) -> VouchUser | None:
    user_id = request.headers.get("x-user-id", "").strip()
    if not user_id:
        if os.getenv("VOUCH_DEV_MOCK") == "true":
            return VouchUser(
                id=os.getenv("VOUCH_DEV_USER_ID", "00000000-0000-0000-0000-000000000001"),
                username=os.getenv("VOUCH_DEV_USER_NAME", "dev"),
                display_name=os.getenv("VOUCH_DEV_DISPLAY_NAME", "Local Dev"),
                email=os.getenv("VOUCH_DEV_EMAIL", "dev@localhost"),
                role=os.getenv("VOUCH_DEV_ROLE", "admin"),
                app_code=os.getenv("VOUCH_DEV_APP", "dev-app"),
            )
        return None

    username = request.headers.get("x-user-name", "").strip()
    raw_display = request.headers.get("x-user-display-name", "")
    display_name = unquote_plus(raw_display).strip() or username

    return VouchUser(
        id=user_id,
        username=username,
        display_name=display_name,
        email=request.headers.get("x-user-email", "").strip(),
        role=request.headers.get("x-user-role", "user").strip() or "user",
        app_code=request.headers.get("x-vouch-app", "").strip(),
    )


def require_user(user: VouchUser | None = Depends(get_optional_user)) -> VouchUser:
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="unauthorized")
    return user


def require_roles(*allowed_roles: str):
    allowed = {r.lower() for r in allowed_roles}

    def dependency(user: VouchUser = Depends(require_user)) -> VouchUser:
        if user.role.lower() not in allowed:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="forbidden")
        return user

    return dependency
```

---

## 4. 前端 SPA 拦截器与导航（TypeScript）

1. **业务后端提供 `/api/me`**：把后端从 `X-User-*` 解析出的当前用户信息返回给前端展示（前端无法直接读取 `HttpOnly` 的 `vouch_session` Cookie，也无法直接读取请求头）。
2. **统一 `fetch` 包装处理会话过期**：

```ts
const VOUCH_PUBLIC_URL = import.meta.env.VITE_VOUCH_PUBLIC_URL || "https://auth.yourdomain.com";

export async function apiFetch<T>(input: RequestInfo | URL, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  // 显式要求 JSON，确保 Vouch/网关对异步接口返回 401/403 而非 302 HTML
  if (!headers.has("Accept")) {
    headers.set("Accept", "application/json");
  }

  const res = await fetch(input, { ...init, headers, credentials: "same-origin" });

  if (res.status === 401) {
    const redirect = encodeURIComponent(window.location.href);
    window.location.href = `${VOUCH_PUBLIC_URL}/login?redirect=${redirect}`;
    throw new Error("Session expired, redirecting to Vouch login");
  }

  if (!res.ok) {
    throw new Error(`API error: ${res.status}`);
  }
  return res.json() as Promise<T>;
}

// 跳转到 Vouch 应用门户 / 个人中心（用于切换应用、修改密码、退出登录）
export function openVouchPortal() {
  window.location.href = `${VOUCH_PUBLIC_URL}/portal`;
}
```
