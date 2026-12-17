export const SYSTEM_ROLE_SUPER_ADMIN = 'super_admin'

export interface RoleSummary {
  id: string
  code: string
  name: string
  is_system: boolean
}

export interface RoleAppGrant {
  app_id: string
  app_code?: string
  app_name?: string
  app_role: string
}

export interface RoleMember {
  user_id: string
  username: string
  display_name: string
  status: 'active' | 'disabled'
}

export interface RoleDetail {
  id: string
  code: string
  name: string
  description: string
  is_system: boolean
  apps: RoleAppGrant[]
  members: RoleMember[]
  app_count: number
  member_count: number
  created_at: string
  updated_at: string
}

export interface User {
  id: string
  username: string
  email: string
  display_name: string
  status: 'active' | 'disabled'
  roles: RoleSummary[]
  last_login_at: string | null
  created_at: string
  updated_at: string
}

export function hasRole(user: User | null | undefined, code: string): boolean {
  if (!user?.roles) return false
  const target = code.toLowerCase()
  return user.roles.some((r) => r.code.toLowerCase() === target)
}

export function isSuperAdminUser(user: User | null | undefined): boolean {
  return hasRole(user, SYSTEM_ROLE_SUPER_ADMIN)
}

export interface PortalApp {
  id: string
  code: string
  name: string
  description: string
  home_url: string
  icon_url: string
  role: string
}

export interface AppOIDCConfig {
  client_id: string
  client_secret_prefix: string
  redirect_uris: string[]
  post_logout_redirect_uris: string[]
  allowed_scopes: string[]
  grant_types: string[]
  token_endpoint_auth_method: 'client_secret_basic' | 'client_secret_post' | 'none'
  require_pkce: boolean
  skip_consent: boolean
  id_token_ttl_seconds: number
  access_token_ttl_seconds: number
  refresh_token_ttl_seconds: number
}

export interface AppOIDCPayload {
  enabled: boolean
  client_id?: string
  redirect_uris?: string[]
  post_logout_redirect_uris?: string[]
  allowed_scopes?: string[]
  grant_types?: string[]
  token_endpoint_auth_method?: 'client_secret_basic' | 'client_secret_post' | 'none'
  require_pkce?: boolean
  skip_consent?: boolean
  id_token_ttl_seconds?: number
  access_token_ttl_seconds?: number
  refresh_token_ttl_seconds?: number
}

export interface AppItem {
  id: string
  code: string
  name: string
  description: string
  access_mode: 'restricted' | 'authenticated' | 'public'
  default_role: string
  home_url: string
  icon_url: string
  show_in_portal: boolean
  enabled: boolean
  sort_order: number
  resource_uri: string
  resource_scopes: string[]
  resource_skip_consent: boolean
  oidc?: AppOIDCConfig
  oidc_client_secret?: string
  created_at: string
  updated_at: string
}

export interface AppPayload {
  code: string
  name: string
  description: string
  access_mode: 'restricted' | 'authenticated' | 'public'
  default_role: string
  home_url: string
  icon_url: string
  show_in_portal: boolean
  enabled: boolean
  sort_order: number
  resource_uri?: string
  resource_scopes?: string[]
  resource_skip_consent?: boolean
  oidc?: AppOIDCPayload
}

export interface GrantDetail {
  id: string
  user_id: string
  app_id: string
  role: string
  username: string
  display_name: string
  app_code: string
  app_name: string
  created_at: string
  updated_at: string
}

export interface SessionItem {
  id: string
  user_id: string
  ip_address: string
  user_agent: string
  expires_at: string
  last_active_at: string
  created_at: string
  is_current?: boolean
  username?: string
  display_name?: string
}

export interface AuditLogItem {
  id: number
  actor_id: string | null
  actor_username: string
  action: string
  target_type: string
  target_id: string
  ip_address: string
  user_agent: string
  metadata: Record<string, unknown>
  created_at: string
}

export interface MCPTokenItem {
  id: string
  token_prefix: string
  user_id: string
  name: string
  max_role: 'auditor' | 'operator' | 'admin'
  ip_address: string
  user_agent: string
  expires_at: string
  last_used_at: string | null
  created_at: string
}

export interface OIDCScopeInfo {
  name: string
  label: string
  description: string
}

export interface OAuthConsentInfo {
  client_type: 'mcp' | 'oidc' | 'mcp_resource'
  client: {
    client_id: string
    client_name: string
    redirect_uris: string[]
    app_code?: string
    app_name?: string
  }
  user: User
  has_access: boolean
  skip_consent: boolean
  granted_role: string
  suggested_role: string
  allowed_roles: string[]
  app?: {
    id: string
    code: string
    name: string
    description: string
  }
  app_role?: string
  resource_uri?: string
  scopes?: OIDCScopeInfo[]
}

export interface OIDCProviderInfo {
  issuer: string
  discovery_url: string
  authorization_endpoint: string
  token_endpoint: string
  userinfo_endpoint: string
  jwks_uri: string
  registration_endpoint: string
  revocation_endpoint: string
  end_session_endpoint: string
  scopes_supported: string[]
  signing_keys: Array<{
    kid: string
    algorithm: string
    source: string
    primary: boolean
    encrypted: boolean
    created_at: string
  }>
  key_rotation_supported: boolean
}

export interface OIDCLogoutParams {
  id_token_hint?: string
  client_id?: string
  post_logout_redirect_uri?: string
  state?: string
}

export interface OIDCLogoutInfo {
  client_id?: string
  client_name?: string
  redirect_url?: string
}

export interface Pagination {
  page: number
  page_size: number
  total: number
}

export class ApiError extends Error {
  status: number
  code: string

  constructor(status: number, code: string, message: string) {
    super(message)
    this.status = status
    this.code = code
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {}
  if (init?.body) {
    headers['Content-Type'] = 'application/json'
  }
  const resp = await fetch(path, {
    credentials: 'same-origin',
    ...init,
    headers: {
      ...headers,
      ...(init?.headers as Record<string, string> | undefined),
    },
  })

  if (resp.status === 204) {
    return undefined as T
  }

  const text = await resp.text()
  const json = text ? JSON.parse(text) : {}

  if (!resp.ok) {
    const code = json?.error?.code || 'REQUEST_FAILED'
    const message = json?.error?.message || `请求失败 (${resp.status})`
    throw new ApiError(resp.status, code, message)
  }

  return json as T
}

export const api = {
  // Auth & Self-Service
  login(payload: { username: string; password: string; redirect?: string }) {
    return request<{ data: { user: User; redirect_url: string } }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  },
  logout() {
    return request<void>('/api/auth/logout', { method: 'POST' })
  },
  me() {
    return request<{ data: User }>('/api/auth/me')
  },
  changePassword(payload: { current_password: string; new_password: string }) {
    return request<void>('/api/auth/password', {
      method: 'PUT',
      body: JSON.stringify(payload),
    })
  },
  portalApps() {
    return request<{ data: PortalApp[] }>('/api/auth/apps')
  },
  ownSessions() {
    return request<{ data: SessionItem[] }>('/api/auth/sessions')
  },
  revokeOwnSession(id: string) {
    return request<void>(`/api/auth/sessions/${id}`, { method: 'DELETE' })
  },
  ownMCPTokens() {
    return request<{ data: { mcp_role: string; tokens: MCPTokenItem[] } }>('/api/auth/mcp-tokens')
  },
  createOwnMCPToken(payload: { name: string; role?: string; ttl_hours?: number }) {
    return request<{ data: { token: string; role: string; expires_at: string; record: MCPTokenItem } }>('/api/auth/mcp-tokens', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  },
  revokeOwnMCPToken(id: string) {
    return request<void>(`/api/auth/mcp-tokens/${id}`, { method: 'DELETE' })
  },
  oidcLogoutInfo(queryString: string) {
    return request<{ data: OIDCLogoutInfo }>(`/api/oauth/logout?${queryString}`)
  },
  oidcLogoutConfirm(payload: OIDCLogoutParams) {
    return request<{ data: { redirect_url: string } }>('/api/oauth/logout', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  },
  oauthConsentInfo(queryString: string) {
    return request<{ data: OAuthConsentInfo }>(`/api/oauth/consent?${queryString}`)
  },
  oauthConsentDecision(payload: {
    approve: boolean
    role?: string
    client_id: string
    redirect_uri: string
    response_type: string
    code_challenge: string
    code_challenge_method: string
    scope: string
    state: string
    nonce?: string
    prompt?: string
    max_age?: string
    resource: string
  }) {
    return request<{ data: { redirect_url: string } }>('/api/oauth/consent', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  },

  // Admin: Users
  adminListUsers(params: { q?: string; status?: string; page?: number; page_size?: number } = {}) {
    const qs = new URLSearchParams()
    if (params.q) qs.set('q', params.q)
    if (params.status) qs.set('status', params.status)
    if (params.page) qs.set('page', String(params.page))
    if (params.page_size) qs.set('page_size', String(params.page_size))
    return request<{ data: User[]; pagination: Pagination }>(`/api/admin/users?${qs.toString()}`)
  },
  adminCreateUser(payload: {
    username: string
    email: string
    display_name: string
    password: string
    role_ids?: string[]
  }) {
    return request<{ data: User }>('/api/admin/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  },
  adminUpdateUser(
    id: string,
    payload: {
      email: string
      display_name: string
      status: string
      role_ids?: string[]
    },
  ) {
    return request<{ data: User }>(`/api/admin/users/${id}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    })
  },
  adminSetUserRoles(id: string, role_ids: string[]) {
    return request<{ data: RoleSummary[] }>(`/api/admin/users/${id}/roles`, {
      method: 'PUT',
      body: JSON.stringify({ role_ids }),
    })
  },
  adminResetPassword(id: string, new_password: string) {
    return request<void>(`/api/admin/users/${id}/reset-password`, {
      method: 'POST',
      body: JSON.stringify({ new_password }),
    })
  },
  adminDeleteUser(id: string) {
    return request<void>(`/api/admin/users/${id}`, { method: 'DELETE' })
  },

  // Admin: Roles
  adminListRoles() {
    return request<{ data: RoleDetail[] }>('/api/admin/roles')
  },
  adminCreateRole(payload: {
    code: string
    name: string
    description: string
    apps?: Array<{ app_id: string; app_role: string }>
    user_ids?: string[]
  }) {
    return request<{ data: RoleDetail }>('/api/admin/roles', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  },
  adminUpdateRole(
    id: string,
    payload: {
      code: string
      name: string
      description: string
      apps?: Array<{ app_id: string; app_role: string }>
      user_ids?: string[]
    },
  ) {
    return request<{ data: RoleDetail }>(`/api/admin/roles/${id}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    })
  },
  adminDeleteRole(id: string) {
    return request<void>(`/api/admin/roles/${id}`, { method: 'DELETE' })
  },

  // Admin: Apps (OIDC)
  adminListApps() {
    return request<{ data: AppItem[] }>('/api/admin/apps')
  },
  adminCreateApp(payload: AppPayload) {
    return request<{ data: AppItem }>('/api/admin/apps', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
  },
  adminUpdateApp(id: string, payload: AppPayload) {
    return request<{ data: AppItem }>(`/api/admin/apps/${id}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    })
  },
  adminRotateAppOIDCSecret(id: string) {
    return request<{ data: AppItem }>(`/api/admin/apps/${id}/oidc/rotate-secret`, {
      method: 'POST',
    })
  },
  adminDeleteApp(id: string) {
    return request<void>(`/api/admin/apps/${id}`, { method: 'DELETE' })
  },
  adminGetOIDCInfo() {
    return request<{ data: OIDCProviderInfo }>('/api/admin/oidc-info')
  },
  adminRotateOIDCSigningKey() {
    return request<{ data: OIDCProviderInfo }>('/api/admin/oidc-keys/rotate', { method: 'POST' })
  },
  adminRetireOIDCSigningKey(kid: string) {
    return request<{ data: OIDCProviderInfo }>(`/api/admin/oidc-keys/${encodeURIComponent(kid)}`, {
      method: 'DELETE',
    })
  },

  // Admin: Grants
  adminListGrants(params: { user_id?: string; app_id?: string } = {}) {
    const qs = new URLSearchParams()
    if (params.user_id) qs.set('user_id', params.user_id)
    if (params.app_id) qs.set('app_id', params.app_id)
    return request<{ data: GrantDetail[] }>(`/api/admin/grants?${qs.toString()}`)
  },
  adminUpsertGrant(payload: { user_id: string; app_id: string; role: string }) {
    return request<{ data: unknown }>('/api/admin/grants', {
      method: 'PUT',
      body: JSON.stringify(payload),
    })
  },
  adminDeleteGrant(id: string) {
    return request<void>(`/api/admin/grants/${id}`, { method: 'DELETE' })
  },

  // Admin: Sessions
  adminListSessions(params: { page?: number; page_size?: number } = {}) {
    const qs = new URLSearchParams()
    if (params.page) qs.set('page', String(params.page))
    if (params.page_size) qs.set('page_size', String(params.page_size))
    return request<{ data: SessionItem[]; pagination: Pagination }>(`/api/admin/sessions?${qs.toString()}`)
  },
  adminRevokeSession(id: string) {
    return request<void>(`/api/admin/sessions/${id}`, { method: 'DELETE' })
  },

  // Admin: Audit Logs
  adminListAuditLogs(params: { action?: string; page?: number; page_size?: number } = {}) {
    const qs = new URLSearchParams()
    if (params.action) qs.set('action', params.action)
    if (params.page) qs.set('page', String(params.page))
    if (params.page_size) qs.set('page_size', String(params.page_size))
    return request<{ data: AuditLogItem[]; pagination: Pagination }>(`/api/admin/audit-logs?${qs.toString()}`)
  },
}

export function formatTime(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString('zh-CN', { hour12: false })
}
