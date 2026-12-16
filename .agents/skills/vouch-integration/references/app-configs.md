# 第三方应用与 oauth2-proxy 接入模板（OIDC）

将以下模板中的 `https://auth.example.com`、应用域名、`client_id` 与 `client_secret` 替换为实际值。所有应用均在 Vouch `/admin/apps` 中创建并启用 OIDC 即可。

---

## 1. Grafana（`grafana.ini`）

在 Vouch `/admin/apps` 中创建应用 `grafana`，回调地址填 `https://grafana.example.com/login/generic_oauth`，登出回调填 `https://grafana.example.com/`，建议勾选「跳过授权确认页」。

```ini
[auth.generic_oauth]
enabled = true
name = Vouch
allow_sign_up = true
client_id = grafana
client_secret = vcs_xxxxxxxxxxxxxxxx
scopes = openid profile email roles
auth_url = https://auth.example.com/oauth/authorize
token_url = https://auth.example.com/oauth/token
api_url = https://auth.example.com/oauth/userinfo
login_attribute_path = preferred_username
name_attribute_path = name
email_attribute_path = email
role_attribute_path = app_role == 'admin' && 'Admin' || app_role == 'editor' && 'Editor' || 'Viewer'
allow_assign_grafana_admin = true
signout_redirect_url = https://auth.example.com/oauth/logout?client_id=grafana&post_logout_redirect_uri=https%3A%2F%2Fgrafana.example.com%2F
```

> 说明：Grafana Generic OAuth 登出不会自动附带 `id_token_hint`，因此退出时 Vouch 会先展示一次「确认退出」页（防 Logout CSRF），用户确认后即回跳 Grafana。

---

## 2. OpenWebUI（环境变量 / Docker Compose）

回调地址：`https://chat.example.com/oauth/oidc/callback`

```env
ENABLE_OAUTH_SIGNUP=true
# 仅在确认 Vouch 邮箱均由管理员可信维护时再开启按邮箱合并（Vouch 的 email_verified 默认为 false）
OAUTH_MERGE_ACCOUNTS_BY_EMAIL=false
OAUTH_PROVIDER_NAME=Vouch
OPENID_PROVIDER_URL=https://auth.example.com/.well-known/openid-configuration
OAUTH_CLIENT_ID=openwebui
OAUTH_CLIENT_SECRET=vcs_xxxxxxxxxxxxxxxx
OAUTH_SCOPES=openid profile email roles
OAUTH_USERNAME_CLAIM=preferred_username
OAUTH_EMAIL_CLAIM=email
OAUTH_ROLES_CLAIM=roles
OAUTH_ADMIN_ROLES=super_admin
```

---

## 3. GitLab（`gitlab.rb` OmniAuth OIDC）

回调地址：`https://git.example.com/users/auth/openid_connect/callback`

```ruby
gitlab_rails['omniauth_enabled'] = true
gitlab_rails['omniauth_allow_single_sign_on'] = ['openid_connect']
gitlab_rails['omniauth_block_auto_created_users'] = false
gitlab_rails['omniauth_providers'] = [
  {
    name: 'openid_connect',
    label: 'Vouch',
    args: {
      name: 'openid_connect',
      scope: %w[openid profile email roles],
      response_type: 'code',
      issuer: 'https://auth.example.com',
      discovery: true,
      client_auth_method: 'basic',
      uid_field: 'sub',
      pkce: true,
      client_options: {
        identifier: 'gitlab',
        secret: 'vcs_xxxxxxxxxxxxxxxx',
        redirect_uri: 'https://git.example.com/users/auth/openid_connect/callback'
      }
    }
  }
]
```

---

## 4. ArgoCD（`argocd-cm` ConfigMap）

回调地址：`https://argocd.example.com/auth/callback`

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: argocd-cm
  namespace: argocd
data:
  url: https://argocd.example.com
  oidc.config: |
    name: Vouch
    issuer: https://auth.example.com
    clientID: argocd
    clientSecret: $oidc.vouch.clientSecret
    requestedScopes: ["openid", "profile", "email", "groups"]
    logoutURL: https://auth.example.com/oauth/logout?id_token_hint={{token}}&post_logout_redirect_uri=https://argocd.example.com
```

在 `argocd-rbac-cm` 中可直接按 Vouch 角色（`groups`）赋权，例如：
```csv
g, super_admin, role:admin
```

---

## 5. Gitea / Forgejo

进入管理员后台 → 认证源 → 添加认证源 → **OAuth2**：
- 提供商：`OpenID Connect`
- 名称：`Vouch`
- 客户端 ID：`gitea`
- 客户端密钥：`vcs_xxxxxxxxxxxxxxxx`
- OpenID Connect 自动发现 URL：`https://auth.example.com/.well-known/openid-configuration`
- 附加范围：`profile email roles`
- Vouch 中填写回调地址：`https://git.example.com/user/oauth2/Vouch/callback`

---

## 6. 无内置登录能力的静态站点 / 内部工具（标准 `oauth2-proxy`）

对于没有任何登录功能的内部工具（如静态文档站、Prometheus、简易管理脚本），可在其前方部署标准的 **`oauth2-proxy`** 对接 Vouch 的 OIDC 端点：

1. 在 Vouch `/admin/apps` 注册应用（如 `internal-tool`），回调地址填 `https://tool.example.com/oauth2/callback`，登出回调填 `https://tool.example.com/`。
2. 启动 `oauth2-proxy`（Docker Compose 示例）：

```yaml
services:
  oauth2-proxy:
    image: quay.io/oauth2-proxy/oauth2-proxy:v7.8.1
    command:
      - --provider=oidc
      - --oidc-issuer-url=https://auth.example.com
      - --client-id=internal-tool
      - --client-secret=vcs_xxxxxxxxxxxxxxxx
      - --redirect-url=https://tool.example.com/oauth2/callback
      - --scope=openid profile email roles
      - --email-domain=*
      # Vouch 无邮箱验证流程，email_verified 默认为 false；若未设置 VOUCH_OIDC_EMAIL_VERIFIED=true 须开启此项
      - --insecure-oidc-allow-unverified-email=true
      - --cookie-secret=<32-byte-base64url-secret>
      - --cookie-secure=true
      - --upstream=http://127.0.0.1:3001
      - --http-address=127.0.0.1:4180
      - --pass-user-headers=true
      - --reverse-proxy=true
    network_mode: host
```

3. Caddy 直接反代到 `oauth2-proxy`：

```caddyfile
tool.example.com {
	reverse_proxy 127.0.0.1:4180
}
```
