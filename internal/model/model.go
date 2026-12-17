package model

import (
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	UserStatusActive   = "active"
	UserStatusDisabled = "disabled"

	AccessModeRestricted    = "restricted"
	AccessModeAuthenticated = "authenticated"
	AccessModePublic        = "public"

	MCPAppCode      = "vouch-mcp"
	MCPRoleAuditor  = "auditor"
	MCPRoleOperator = "operator"
	MCPRoleAdmin    = "admin"

	SystemRoleSuperAdmin = "super_admin"

	OAuthClientTypeMCP         = "mcp"
	OAuthClientTypeOIDC        = "oidc"
	OAuthConsentModeMCPRes     = "mcp_resource"

	OAuthAuthMethodNone              = "none"
	OAuthAuthMethodClientSecretBasic = "client_secret_basic"
	OAuthAuthMethodClientSecretPost  = "client_secret_post"
)

type User struct {
	ID           uuid.UUID     `json:"id"`
	Username     string        `json:"username"`
	Email        string        `json:"email"`
	DisplayName  string        `json:"display_name"`
	PasswordHash string        `json:"-"`
	Status       string        `json:"status"`
	Roles        []RoleSummary `json:"roles"`
	LastLoginAt  *time.Time    `json:"last_login_at"`
	CreatedAt    time.Time     `json:"created_at"`
	UpdatedAt    time.Time     `json:"updated_at"`
}

func (u *User) HasRole(code string) bool {
	if u == nil {
		return false
	}
	for _, r := range u.Roles {
		if strings.EqualFold(r.Code, code) {
			return true
		}
	}
	return false
}

func (u *User) IsSuperAdmin() bool {
	return u.HasRole(SystemRoleSuperAdmin)
}

type Role struct {
	ID          uuid.UUID `json:"id"`
	Code        string    `json:"code"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	IsSystem    bool      `json:"is_system"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type RoleSummary struct {
	ID       uuid.UUID `json:"id"`
	Code     string    `json:"code"`
	Name     string    `json:"name"`
	IsSystem bool      `json:"is_system"`
}

type RoleAppGrant struct {
	AppID   uuid.UUID `json:"app_id"`
	AppCode string    `json:"app_code,omitempty"`
	AppName string    `json:"app_name,omitempty"`
	AppRole string    `json:"app_role"`
}

type RoleMember struct {
	UserID      uuid.UUID `json:"user_id"`
	Username    string    `json:"username"`
	DisplayName string    `json:"display_name"`
	Status      string    `json:"status"`
}

type RoleDetail struct {
	Role
	Apps        []RoleAppGrant `json:"apps"`
	Members     []RoleMember   `json:"members"`
	AppCount    int            `json:"app_count"`
	MemberCount int            `json:"member_count"`
}

type AppOIDCConfig struct {
	ClientID                string   `json:"client_id"`
	ClientSecretPrefix      string   `json:"client_secret_prefix"`
	RedirectURIs            []string `json:"redirect_uris"`
	PostLogoutRedirectURIs  []string `json:"post_logout_redirect_uris"`
	AllowedScopes           []string `json:"allowed_scopes"`
	GrantTypes              []string `json:"grant_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	RequirePKCE             bool     `json:"require_pkce"`
	SkipConsent             bool     `json:"skip_consent"`
	IDTokenTTLSeconds       int      `json:"id_token_ttl_seconds"`
	AccessTokenTTLSeconds   int      `json:"access_token_ttl_seconds"`
	RefreshTokenTTLSeconds  int      `json:"refresh_token_ttl_seconds"`
}

type App struct {
	ID                  uuid.UUID      `json:"id"`
	Code                string         `json:"code"`
	Name                string         `json:"name"`
	Description         string         `json:"description"`
	AccessMode          string         `json:"access_mode"`
	DefaultRole         string         `json:"default_role"`
	HomeURL             string         `json:"home_url"`
	IconURL             string         `json:"icon_url"`
	ShowInPortal        bool           `json:"show_in_portal"`
	Enabled             bool           `json:"enabled"`
	SortOrder           int            `json:"sort_order"`
	ResourceURI         string         `json:"resource_uri"`
	ResourceScopes      []string       `json:"resource_scopes"`
	ResourceSkipConsent bool           `json:"resource_skip_consent"`
	OIDC                *AppOIDCConfig `json:"oidc,omitempty"`
	OIDCClientSecret    string         `json:"oidc_client_secret,omitempty"`
	CreatedAt           time.Time      `json:"created_at"`
	UpdatedAt           time.Time      `json:"updated_at"`
}

type Grant struct {
	ID        uuid.UUID `json:"id"`
	UserID    uuid.UUID `json:"user_id"`
	AppID     uuid.UUID `json:"app_id"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type GrantDetail struct {
	Grant
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	AppCode     string `json:"app_code"`
	AppName     string `json:"app_name"`
}

type Session struct {
	ID           uuid.UUID  `json:"id"`
	TokenHash    string     `json:"-"`
	UserID       uuid.UUID  `json:"user_id"`
	IPAddress    string     `json:"ip_address"`
	UserAgent    string     `json:"user_agent"`
	ExpiresAt    time.Time  `json:"expires_at"`
	LastActiveAt time.Time  `json:"last_active_at"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	IsCurrent    bool       `json:"is_current,omitempty"`
}

type SessionDetail struct {
	Session
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
}

type SessionWithUser struct {
	Session Session
	User    User
}

type PortalApp struct {
	ID          uuid.UUID `json:"id"`
	Code        string    `json:"code"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	HomeURL     string    `json:"home_url"`
	IconURL     string    `json:"icon_url"`
	Role        string    `json:"role"`
}

type AuditLog struct {
	ID            int64          `json:"id"`
	ActorID       *uuid.UUID     `json:"actor_id"`
	ActorUsername string         `json:"actor_username"`
	Action        string         `json:"action"`
	TargetType    string         `json:"target_type"`
	TargetID      string         `json:"target_id"`
	IPAddress     string         `json:"ip_address"`
	UserAgent     string         `json:"user_agent"`
	Metadata      map[string]any `json:"metadata"`
	CreatedAt     time.Time      `json:"created_at"`
}

// Security anomaly analysis models for MCP / LLM inspection.

type FailedLoginByIP struct {
	IPAddress   string    `json:"ip_address"`
	Attempts    int64     `json:"attempts"`
	Usernames   []string  `json:"usernames"`
	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

type FailedLoginByUser struct {
	Username    string    `json:"username"`
	Attempts    int64     `json:"attempts"`
	IPAddresses []string  `json:"ip_addresses"`
	FirstSeenAt time.Time `json:"first_seen_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

type MultiIPSessionUser struct {
	UserID       uuid.UUID `json:"user_id"`
	Username     string    `json:"username"`
	DisplayName  string    `json:"display_name"`
	DistinctIPs  int64     `json:"distinct_ips"`
	SessionCount int64     `json:"session_count"`
	IPAddresses  []string  `json:"ip_addresses"`
	LastActiveAt time.Time `json:"last_active_at"`
}

type SecurityAnomalyReport struct {
	WindowHours        int                  `json:"window_hours"`
	GeneratedAt        time.Time            `json:"generated_at"`
	Summary            SecuritySummary      `json:"summary"`
	FailedLoginsByIP   []FailedLoginByIP    `json:"failed_logins_by_ip"`
	FailedLoginsByUser []FailedLoginByUser  `json:"failed_logins_by_user"`
	MultiIPActiveUsers []MultiIPSessionUser `json:"multi_ip_active_users"`
	RecentAdminActions []AuditLog           `json:"recent_admin_actions"`
}

type SecuritySummary struct {
	TotalUsers     int64 `json:"total_users"`
	ActiveUsers    int64 `json:"active_users"`
	DisabledUsers  int64 `json:"disabled_users"`
	SuperAdmins    int64 `json:"super_admins"`
	ActiveSessions int64 `json:"active_sessions"`
	LoginsInWindow int64 `json:"logins_in_window"`
	FailedInWindow int64 `json:"failed_logins_in_window"`
}

type MCPToken struct {
	ID          uuid.UUID  `json:"id"`
	TokenHash   string     `json:"-"`
	TokenPrefix string     `json:"token_prefix"`
	UserID      uuid.UUID  `json:"user_id"`
	Name        string     `json:"name"`
	MaxRole     string     `json:"max_role"`
	IPAddress   string     `json:"ip_address"`
	UserAgent   string     `json:"user_agent"`
	ExpiresAt   time.Time  `json:"expires_at"`
	LastUsedAt  *time.Time `json:"last_used_at"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	// GrantID is set for tokens issued via the OAuth authorization code flow (not persisted on read paths).
	GrantID *uuid.UUID `json:"-"`
}

type MCPTokenWithUser struct {
	Token MCPToken
	User  User
}

type MCPAuthContext struct {
	User          *User
	EffectiveRole string
	TokenID       *uuid.UUID
	TokenName     string
}

type OAuthClient struct {
	ClientID                string     `json:"client_id"`
	ClientType              string     `json:"client_type"`
	ClientName              string     `json:"client_name"`
	ClientSecretHash        string     `json:"-"`
	ClientSecretPrefix      string     `json:"client_secret_prefix"`
	AppID                   *uuid.UUID `json:"app_id"`
	AppCode                 string     `json:"app_code,omitempty"`
	AppName                 string     `json:"app_name,omitempty"`
	RedirectURIs            []string   `json:"redirect_uris"`
	PostLogoutRedirectURIs  []string   `json:"post_logout_redirect_uris"`
	AllowedScopes           []string   `json:"allowed_scopes"`
	GrantTypes              []string   `json:"grant_types"`
	TokenEndpointAuthMethod string     `json:"token_endpoint_auth_method"`
	RequirePKCE             bool       `json:"require_pkce"`
	SkipConsent             bool       `json:"skip_consent"`
	Enabled                 bool       `json:"enabled"`
	IDTokenTTLSeconds       int        `json:"id_token_ttl_seconds"`
	AccessTokenTTLSeconds   int        `json:"access_token_ttl_seconds"`
	RefreshTokenTTLSeconds  int        `json:"refresh_token_ttl_seconds"`
	CreatedAt               time.Time  `json:"created_at"`
	UpdatedAt               time.Time  `json:"updated_at"`
}

func (c *OAuthClient) IsConfidential() bool {
	return c != nil && c.TokenEndpointAuthMethod != OAuthAuthMethodNone
}

type OAuthCode struct {
	ID                  uuid.UUID  `json:"id"`
	CodeHash            string     `json:"-"`
	ClientID            string     `json:"client_id"`
	UserID              uuid.UUID  `json:"user_id"`
	RedirectURI         string     `json:"redirect_uri"`
	CodeChallenge       string     `json:"-"`
	CodeChallengeMethod string     `json:"-"`
	MaxRole             string     `json:"max_role"`
	Scope               string     `json:"scope"`
	Nonce               string     `json:"nonce"`
	AuthTime            time.Time  `json:"auth_time"`
	Resource            string     `json:"resource"`
	ExpiresAt           time.Time  `json:"expires_at"`
	UsedAt              *time.Time `json:"used_at,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
}

type OAuthRefreshToken struct {
	ID        uuid.UUID  `json:"id"`
	TokenHash string     `json:"-"`
	ClientID  string     `json:"client_id"`
	UserID    uuid.UUID  `json:"user_id"`
	GrantID   *uuid.UUID `json:"grant_id,omitempty"`
	MaxRole   string     `json:"max_role"`
	Scope     string     `json:"scope"`
	AuthTime  time.Time  `json:"auth_time"`
	Resource  string     `json:"resource"`
	ExpiresAt time.Time  `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

type OIDCSigningKey struct {
	ID            uuid.UUID `json:"id"`
	KID           string    `json:"kid"`
	Algorithm     string    `json:"algorithm"`
	PrivateKeyPEM string    `json:"-"`
	PublicKeyPEM  string    `json:"-"`
	IsActive      bool      `json:"is_active"`
	CreatedAt     time.Time `json:"created_at"`
}

type OIDCAccessToken struct {
	ID        uuid.UUID  `json:"id"`
	TokenHash string     `json:"-"`
	ClientID  string     `json:"client_id"`
	UserID    uuid.UUID  `json:"user_id"`
	GrantID   *uuid.UUID `json:"grant_id,omitempty"`
	Scope     string     `json:"scope"`
	Resource  string     `json:"resource"`
	ExpiresAt time.Time  `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

type OIDCAccessTokenWithUser struct {
	Token OIDCAccessToken
	User  User
}
