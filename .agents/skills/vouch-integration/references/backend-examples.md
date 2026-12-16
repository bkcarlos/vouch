# 自研业务系统 OIDC 接入代码示例

所有示例均对接 Vouch 标准 OpenID Connect 1.0 端点：
- 通过 Discovery（`<VOUCH_PUBLIC_URL>/.well-known/openid-configuration`）自动获取授权、令牌、JWKS 与 UserInfo 端点；
- 使用 `RS256` JWKS 校验 `id_token` 签名与 `iss` / `aud` / `exp` / `nonce`；
- 以不可变的 `sub`（UUID）作为业务系统内用户主键，并读取 `preferred_username`、`name`、`email`、`roles`、`app_role`。

---

## 1. Go（`coreos/go-oidc/v3` + `golang.org/x/oauth2`）

```go
package vouchoidc

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type Claims struct {
	Sub               string   `json:"sub"`
	PreferredUsername string   `json:"preferred_username"`
	Name              string   `json:"name"`
	Email             string   `json:"email"`
	EmailVerified     bool     `json:"email_verified"`
	Roles             []string `json:"roles"`
	AppCode           string   `json:"app_code"`
	AppRole           string   `json:"app_role"`
	Nonce             string   `json:"nonce"`
}

type Client struct {
	IssuerURL    string
	Provider     *oidc.Provider
	Verifier     *oidc.IDTokenVerifier
	OAuth2Config oauth2.Config
}

func New(ctx context.Context, issuerURL, clientID, clientSecret, redirectURL string) (*Client, error) {
	provider, err := oidc.NewProvider(ctx, issuerURL)
	if err != nil {
		return nil, fmt.Errorf("discover Vouch OIDC: %w", err)
	}
	return &Client{
		IssuerURL: issuerURL,
		Provider:  provider,
		Verifier:  provider.Verifier(&oidc.Config{ClientID: clientID}),
		OAuth2Config: oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  redirectURL,
			Endpoint:     provider.Endpoint(),
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email", "roles"},
		},
	}, nil
}

// AuthURL 生成带 state、nonce 与 PKCE S256 的授权跳转地址。
// 调用方须将 state、nonce、verifier 存入 HttpOnly/SameSite=Lax 短期 Cookie 或服务端 Session。
func (c *Client) AuthURL() (authURL, state, nonce, verifier string) {
	state = randomURLToken(24)
	nonce = randomURLToken(24)
	verifier = oauth2.GenerateVerifier()
	authURL = c.OAuth2Config.AuthCodeURL(
		state,
		oidc.Nonce(nonce),
		oauth2.S256ChallengeOption(verifier),
	)
	return authURL, state, nonce, verifier
}

// ExchangeAndVerify 处理 OIDC 回调：可选校验 RFC 9207 iss，换取 Token 并验签 ID Token。
func (c *Client) ExchangeAndVerify(ctx context.Context, callbackIss, code, verifier, expectedNonce string) (*Claims, string, error) {
	if callbackIss != "" && callbackIss != c.IssuerURL {
		return nil, "", fmt.Errorf("issuer mismatch in authorization response")
	}
	tok, err := c.OAuth2Config.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return nil, "", fmt.Errorf("exchange code: %w", err)
	}
	rawIDToken, ok := tok.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return nil, "", fmt.Errorf("missing id_token in token response")
	}
	idToken, err := c.Verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, "", fmt.Errorf("verify id_token: %w", err)
	}
	var claims Claims
	if err := idToken.Claims(&claims); err != nil {
		return nil, "", fmt.Errorf("parse id_token claims: %w", err)
	}
	if expectedNonce != "" && claims.Nonce != expectedNonce {
		return nil, "", fmt.Errorf("nonce mismatch")
	}
	return &claims, rawIDToken, nil
}

// LogoutURL 构造标准 RP-Initiated Logout 跳转链接。
// 优先传 id_token_hint（可免确认直跳）；若无 id_token_hint 则传 client_id（展示确认页后再回跳）。
func (c *Client) LogoutURL(idTokenHint, postLogoutRedirectURI string) string {
	q := url.Values{}
	if idTokenHint != "" {
		q.Set("id_token_hint", idTokenHint)
	} else {
		q.Set("client_id", c.OAuth2Config.ClientID)
	}
	if postLogoutRedirectURI != "" {
		q.Set("post_logout_redirect_uri", postLogoutRedirectURI)
	}
	return c.IssuerURL + "/oauth/logout?" + q.Encode()
}

func randomURLToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

var _ http.Handler
```

---

## 2. Node.js / TypeScript

### 2.1 Auth.js / NextAuth.js（Next.js / SvelteKit / Express）

```ts
import type { OIDCConfig } from "@auth/core/providers";

interface VouchProfile {
  sub: string;
  preferred_username: string;
  name?: string;
  email?: string;
  roles?: string[];
  app_code?: string;
  app_role?: string;
}

export function VouchProvider(): OIDCConfig<VouchProfile> {
  return {
    id: "vouch",
    name: "Vouch",
    type: "oidc",
    issuer: process.env.VOUCH_ISSUER_URL, // e.g. https://auth.example.com
    clientId: process.env.VOUCH_CLIENT_ID!,
    clientSecret: process.env.VOUCH_CLIENT_SECRET!,
    authorization: {
      params: { scope: "openid profile email roles" },
    },
    profile(profile) {
      return {
        id: profile.sub,
        name: profile.name || profile.preferred_username,
        email: profile.email || null,
        username: profile.preferred_username,
        roles: profile.roles ?? [],
        appRole: profile.app_role ?? "user",
      };
    },
  };
}
```

### 2.2 后端校验 Vouch Bearer Access Token（JWT + JWKS，使用 `jose`）

当 SPA 或外部服务携带 Vouch 签发的 OIDC `access_token` 访问你的独立后端 API 时，可直接用 JWKS 验签（无需每次请求都查 Vouch）：

```ts
import { createRemoteJWKSet, jwtVerify } from "jose";

const VOUCH_ISSUER = process.env.VOUCH_ISSUER_URL!; // https://auth.example.com
const VOUCH_CLIENT_ID = process.env.VOUCH_CLIENT_ID!;
const jwks = createRemoteJWKSet(new URL(`${VOUCH_ISSUER}/.well-known/jwks.json`));

export async function verifyVouchAccessToken(token: string) {
  const { payload } = await jwtVerify(token, jwks, {
    issuer: VOUCH_ISSUER,
    audience: VOUCH_CLIENT_ID,
    algorithms: ["RS256"],
    typ: "at+jwt", // RFC 9068：拒绝把 ID Token（typ: JWT）当 Access Token 使用
  });
  return {
    id: String(payload.sub),
    username: String(payload.preferred_username || ""),
    roles: Array.isArray(payload.roles) ? (payload.roles as string[]) : [],
    appRole: String(payload.app_role || ""),
    scope: String(payload.scope || ""),
  };
}
```

---

## 3. Python（FastAPI + `authlib`）

```python
import os
from urllib.parse import urlencode
from authlib.integrations.starlette_client import OAuth
from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse
from starlette.middleware.sessions import SessionMiddleware

app = FastAPI()
app.add_middleware(SessionMiddleware, secret_key=os.environ["APP_SESSION_SECRET"])

VOUCH_ISSUER = os.environ["VOUCH_ISSUER_URL"].rstrip("/")  # https://auth.example.com

oauth = OAuth()
oauth.register(
    name="vouch",
    server_metadata_url=f"{VOUCH_ISSUER}/.well-known/openid-configuration",
    client_id=os.environ["VOUCH_CLIENT_ID"],
    client_secret=os.environ["VOUCH_CLIENT_SECRET"],
    client_kwargs={
        "scope": "openid profile email roles",
        "code_challenge_method": "S256",
    },
)


@app.get("/auth/login")
async def login(request: Request):
    redirect_uri = request.url_for("auth_callback")
    return await oauth.vouch.authorize_redirect(request, redirect_uri)


@app.get("/auth/callback", name="auth_callback")
async def auth_callback(request: Request):
    token = await oauth.vouch.authorize_access_token(request)
    claims = token["userinfo"]  # authlib 自动通过 JWKS 验签 id_token
    request.session["user"] = {
        "id": claims["sub"],
        "username": claims.get("preferred_username", ""),
        "name": claims.get("name", ""),
        "email": claims.get("email", ""),
        "roles": claims.get("roles", []),
        "app_role": claims.get("app_role", "user"),
    }
    request.session["id_token"] = token.get("id_token", "")
    return RedirectResponse("/")


@app.get("/auth/logout")
async def logout(request: Request):
    id_token = request.session.pop("id_token", "")
    request.session.clear()
    params = {"post_logout_redirect_uri": str(request.base_url)}
    if id_token:
        params["id_token_hint"] = id_token
    else:
        params["client_id"] = os.environ["VOUCH_CLIENT_ID"]
    return RedirectResponse(f"{VOUCH_ISSUER}/oauth/logout?{urlencode(params)}")
```

---

## 4. 纯前端 SPA（`oidc-client-ts` + Public PKCE `S256`）

适用于无后端的纯单页应用：在 Vouch `/admin/apps` 中将「Token 端点认证方式」设为 **`none`（公开客户端，强制 PKCE）**，无需 `client_secret`。

```ts
import { UserManager, WebStorageStateStore } from "oidc-client-ts";

export const userManager = new UserManager({
  authority: import.meta.env.VITE_VOUCH_ISSUER_URL, // https://auth.example.com
  client_id: import.meta.env.VITE_VOUCH_CLIENT_ID,
  redirect_uri: `${window.location.origin}/auth/callback`,
  post_logout_redirect_uri: `${window.location.origin}/`,
  response_type: "code",
  scope: "openid profile email roles",
  userStore: new WebStorageStateStore({ store: window.sessionStorage }),
});

// 发起登录
export function login() {
  return userManager.signinRedirect();
}

// 回调页（/auth/callback）处理
export async function handleCallback() {
  const user = await userManager.signinRedirectCallback();
  return user.profile; // { sub, preferred_username, name, email, roles, app_role }
}

// 单点登出（oidc-client-ts 会自动附带 id_token_hint，实现免确认回跳）
// 注意：若启用了 offline_access 静默刷新，请勿并发触发多个 signinSilent()，避免旋转 refresh_token 触发重用吊销。
export function logout() {
  return userManager.signoutRedirect();
}
```
