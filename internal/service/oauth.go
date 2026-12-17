package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"vouch/internal/model"
	"vouch/internal/repository"
	"vouch/internal/security"
)

const (
	oauthCodeTTL         = 5 * time.Minute
	oauthAccessTokenTTL  = 24 * time.Hour
	oauthRefreshTokenTTL = 30 * 24 * time.Hour
)

var (
	ErrOAuthInvalidClient            = errors.New("invalid_client")
	ErrOAuthInvalidGrant             = errors.New("invalid_grant")
	ErrOAuthInvalidReq               = errors.New("invalid_request")
	ErrOAuthUnauthorizedClient       = errors.New("unauthorized_client")
	ErrOAuthRequestNotSupported      = errors.New("request_not_supported")
	ErrOAuthRequestURINotSupported   = errors.New("request_uri_not_supported")
	ErrOAuthRegistrationNotSupported = errors.New("registration_not_supported")
	ErrOAuthInvalidClientMetadata    = errors.New("invalid_client_metadata")
	ErrOAuthInvalidRedirectURI       = errors.New("invalid_redirect_uri")
)

// OAuthErrorCode maps a service error to its RFC 6749 / RFC 8707 / OIDC Core error code.
// Unknown (internal) errors map to "server_error" and their message MUST NOT be exposed to clients.
func OAuthErrorCode(err error) string {
	for _, e := range []error{
		ErrOAuthInvalidClient, ErrOAuthInvalidGrant, ErrOAuthInvalidReq, ErrOAuthUnauthorizedClient,
		ErrOAuthInvalidScope, ErrOAuthInvalidTarget, ErrOAuthUnsupportedRespType, ErrOAuthRequestNotSupported,
		ErrOAuthRequestURINotSupported, ErrOAuthRegistrationNotSupported,
		ErrOAuthInvalidClientMetadata, ErrOAuthInvalidRedirectURI,
	} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	return "server_error"
}

// ClientCredentials carries the client authentication presented at the token / revocation endpoint.
type ClientCredentials struct {
	ClientID     string
	ClientSecret string
	// Method is the authentication method actually used by the request:
	// client_secret_basic, client_secret_post or none.
	Method string
}

type OAuthRegisterInput struct {
	ClientName              string
	RedirectURIs            []string
	TokenEndpointAuthMethod string
	GrantTypes              []string
	ResponseTypes           []string
}

// RegisterOAuthClient implements RFC 7591 Dynamic Client Registration for MCP OAuth 2.1 clients.
// Dynamically registered clients are always public clients (token_endpoint_auth_method=none) protected by PKCE.
func (s *Service) RegisterOAuthClient(ctx context.Context, in OAuthRegisterInput) (*model.OAuthClient, error) {
	if len(in.RedirectURIs) == 0 || len(in.RedirectURIs) > 10 {
		return nil, fmt.Errorf("%w: redirect_uris must contain 1 to 10 URIs", ErrOAuthInvalidRedirectURI)
	}

	cleaned := make([]string, 0, len(in.RedirectURIs))
	for _, raw := range in.RedirectURIs {
		raw = strings.TrimSpace(raw)
		if !isAllowedOAuthRedirectURI(raw) {
			return nil, fmt.Errorf("%w: unsupported redirect_uri %q", ErrOAuthInvalidRedirectURI, raw)
		}
		cleaned = append(cleaned, raw)
	}

	for _, g := range in.GrantTypes {
		if g != "authorization_code" && g != "refresh_token" {
			return nil, fmt.Errorf("%w: unsupported grant_type %q", ErrOAuthInvalidClientMetadata, g)
		}
	}
	for _, rt := range in.ResponseTypes {
		if rt != "code" {
			return nil, fmt.Errorf("%w: unsupported response_type %q", ErrOAuthInvalidClientMetadata, rt)
		}
	}
	switch strings.TrimSpace(in.TokenEndpointAuthMethod) {
	case "", model.OAuthAuthMethodNone, model.OAuthAuthMethodClientSecretPost, model.OAuthAuthMethodClientSecretBasic:
		// Confidential methods are downgraded to "none": DCR clients never receive a secret (RFC 7591 3.2.1
		// allows the server to replace requested metadata; the effective value is echoed in the response).
	default:
		return nil, fmt.Errorf("%w: unsupported token_endpoint_auth_method %q", ErrOAuthInvalidClientMetadata, in.TokenEndpointAuthMethod)
	}

	name := strings.TrimSpace(in.ClientName)
	if name == "" {
		name = "MCP Client"
	}
	if len(name) > 200 {
		name = name[:200]
	}

	clientID, err := security.GeneratePrefixedToken("vcli_", 16)
	if err != nil {
		return nil, err
	}

	c := &model.OAuthClient{
		ClientID:                clientID,
		ClientType:              model.OAuthClientTypeMCP,
		ClientName:              name,
		RedirectURIs:            cleaned,
		AllowedScopes:           []string{"openid", "profile", "email", "roles", "groups", "offline_access", "auditor", "operator", "admin"},
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		TokenEndpointAuthMethod: model.OAuthAuthMethodNone,
		RequirePKCE:             true,
		SkipConsent:             false,
		Enabled:                 true,
	}
	if err := s.repo.CreateOAuthClient(ctx, c); err != nil {
		return nil, err
	}
	return c, nil
}

func isAllowedOAuthRedirectURI(raw string) bool {
	if raw == "" || strings.ContainsAny(raw, "\r\n\t ") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Fragment != "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		return u.Host != ""
	case "http":
		host := strings.ToLower(u.Hostname())
		if host == "localhost" {
			return true
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return true
		}
		return false
	case "javascript", "data", "vbscript", "file":
		return false
	default:
		// Native desktop clients may register custom URI schemes (e.g. cursor://, vscode://).
		return len(scheme) >= 2
	}
}

type OAuthAuthorizeParams struct {
	ClientID            string
	RedirectURI         string
	ResponseType        string
	CodeChallenge       string
	CodeChallengeMethod string
	Scope               string
	State               string
	Nonce               string
	Prompt              string
	MaxAge              string
	Resource            string
	IDTokenHint         string
	LoginHint           string
	Request             string
	RequestURI          string
	Registration        string
}

type OAuthConsentAppSummary struct {
	ID          uuid.UUID `json:"id"`
	Code        string    `json:"code"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
}

type OAuthConsentInfo struct {
	ClientType    string                  `json:"client_type"`
	Client        model.OAuthClient       `json:"client"`
	User          model.User              `json:"user"`
	HasAccess     bool                    `json:"has_access"`
	SkipConsent   bool                    `json:"skip_consent"`
	GrantedRole   string                  `json:"granted_role"`
	SuggestedRole string                  `json:"suggested_role"`
	AllowedRoles  []string                `json:"allowed_roles"`
	App           *OAuthConsentAppSummary `json:"app,omitempty"`
	AppRole       string                  `json:"app_role,omitempty"`
	ResourceURI   string                  `json:"resource_uri,omitempty"`
	Scopes        []OIDCScopeInfo         `json:"scopes,omitempty"`
}

// ResolvedOAuthAuthorize holds the validated OAuth client and optional RFC 8707 target resource server.
type ResolvedOAuthAuthorize struct {
	Client            *model.OAuthClient
	ResourceApp       *model.App
	CanonicalResource string
}

func matchesRedirectURI(registered, requested string, allowLoopbackDynamicPort bool) bool {
	if registered == requested {
		return true
	}
	if !allowLoopbackDynamicPort {
		return false
	}
	regURL, err1 := url.Parse(registered)
	reqURL, err2 := url.Parse(requested)
	if err1 != nil || err2 != nil {
		return false
	}
	if !strings.EqualFold(regURL.Scheme, "http") || !strings.EqualFold(reqURL.Scheme, "http") {
		return false
	}
	if regURL.Port() != "" {
		return false
	}
	regIP := net.ParseIP(regURL.Hostname())
	reqIP := net.ParseIP(reqURL.Hostname())
	if regIP == nil || reqIP == nil || !regIP.IsLoopback() || !regIP.Equal(reqIP) {
		return false
	}
	return regURL.Path == reqURL.Path && regURL.RawQuery == reqURL.RawQuery
}

// ValidateOAuthClientAndRedirect verifies client_id (registered & enabled) and redirect_uri match.
// Errors from this method MUST NOT trigger redirects to redirect_uri.
func (s *Service) ValidateOAuthClientAndRedirect(ctx context.Context, clientID, redirectURI string) (*model.OAuthClient, error) {
	if strings.TrimSpace(clientID) == "" {
		return nil, fmt.Errorf("%w: missing client_id", ErrOAuthInvalidClient)
	}
	client, err := s.repo.GetOAuthClient(ctx, strings.TrimSpace(clientID))
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("%w: unknown client_id", ErrOAuthInvalidClient)
		}
		return nil, err
	}
	if !client.Enabled {
		return nil, fmt.Errorf("%w: client is disabled", ErrOAuthInvalidClient)
	}

	matchedRedirect := false
	allowLoopbackPort := client.ClientType == model.OAuthClientTypeMCP
	for _, allowed := range client.RedirectURIs {
		if matchesRedirectURI(allowed, redirectURI, allowLoopbackPort) {
			matchedRedirect = true
			break
		}
	}
	if !matchedRedirect {
		return nil, fmt.Errorf("%w: redirect_uri does not match registered client", ErrOAuthInvalidReq)
	}
	return client, nil
}

// ValidateOAuthAuthorizeParams validates all OAuth/OIDC/RFC 8707 authorize parameters.
// Returns a non-nil ResolvedOAuthAuthorize once client_id and redirect_uri are verified so callers know
// whether error redirects to redirect_uri are safe.
func (s *Service) ValidateOAuthAuthorizeParams(ctx context.Context, p OAuthAuthorizeParams) (*ResolvedOAuthAuthorize, error) {
	client, err := s.ValidateOAuthClientAndRedirect(ctx, p.ClientID, p.RedirectURI)
	if err != nil {
		return nil, err
	}
	resolved := &ResolvedOAuthAuthorize{Client: client}

	// OIDC Core 6.1 / 6.2 / 7.2.1: Request Objects and self-issued registration are not supported.
	if strings.TrimSpace(p.Request) != "" {
		return resolved, fmt.Errorf("%w: the request parameter is not supported", ErrOAuthRequestNotSupported)
	}
	if strings.TrimSpace(p.RequestURI) != "" {
		return resolved, fmt.Errorf("%w: the request_uri parameter is not supported", ErrOAuthRequestURINotSupported)
	}
	if strings.TrimSpace(p.Registration) != "" {
		return resolved, fmt.Errorf("%w: the registration parameter is not supported", ErrOAuthRegistrationNotSupported)
	}

	if p.ResponseType != "code" {
		return resolved, fmt.Errorf("%w: response_type must be code", ErrOAuthUnsupportedRespType)
	}

	pkceRequired := client.ClientType == model.OAuthClientTypeMCP || !client.IsConfidential() || client.RequirePKCE
	codeChallenge := strings.TrimSpace(p.CodeChallenge)
	if pkceRequired && codeChallenge == "" {
		return resolved, fmt.Errorf("%w: PKCE code_challenge is required", ErrOAuthInvalidReq)
	}
	if codeChallenge != "" {
		// RFC 7636 4.3: an absent method means "plain", which is not supported. Require explicit S256.
		if p.CodeChallengeMethod != "S256" {
			return resolved, fmt.Errorf("%w: code_challenge_method must be S256", ErrOAuthInvalidReq)
		}
		if len(codeChallenge) != 43 || !security.IsValidPKCEValue(codeChallenge) {
			return resolved, fmt.Errorf("%w: malformed code_challenge", ErrOAuthInvalidReq)
		}
	} else if p.CodeChallengeMethod != "" {
		return resolved, fmt.Errorf("%w: code_challenge_method requires code_challenge", ErrOAuthInvalidReq)
	}

	if _, _, err := ParseMaxAge(p.MaxAge); err != nil {
		return resolved, err
	}
	if err := validatePromptParam(p.Prompt); err != nil {
		return resolved, err
	}

	// RFC 8707 Resource Indicators validation & target Resource Server lookup.
	targetApp, canonicalResource, err := s.ResolveTargetResourceApp(ctx, client, p.Resource)
	if err != nil {
		return resolved, err
	}
	resolved.ResourceApp = targetApp
	resolved.CanonicalResource = canonicalResource

	if client.ClientType == model.OAuthClientTypeOIDC {
		if !hasGrantType(client, "authorization_code") {
			return resolved, fmt.Errorf("%w: authorization_code grant is not enabled for this client", ErrOAuthUnauthorizedClient)
		}
		if _, err := resolveGrantedOIDCScopes(p.Scope, client.AllowedScopes); err != nil {
			return resolved, err
		}
		if hint := strings.TrimSpace(p.IDTokenHint); hint != "" {
			if _, err := s.VerifyIDTokenHint(ctx, hint); err != nil {
				return resolved, fmt.Errorf("%w: invalid id_token_hint", ErrOAuthInvalidReq)
			}
		}
	} else if resolved.ResourceApp != nil {
		if !hasGrantType(client, "authorization_code") {
			return resolved, fmt.Errorf("%w: authorization_code grant is not enabled for this client", ErrOAuthUnauthorizedClient)
		}
		if _, err := resolveResourceScopes(p.Scope, resolved.ResourceApp.ResourceScopes); err != nil {
			return resolved, err
		}
	}

	return resolved, nil
}

func validatePromptParam(prompt string) error {
	parts := strings.Fields(prompt)
	if len(parts) == 0 {
		return nil
	}
	hasNone := false
	for _, tok := range parts {
		switch tok {
		case "none":
			hasNone = true
		case "login", "consent", "select_account":
		default:
			return fmt.Errorf("%w: unsupported prompt value %q", ErrOAuthInvalidReq, tok)
		}
	}
	if hasNone && len(parts) > 1 {
		return fmt.Errorf("%w: prompt=none cannot be combined with other prompt values", ErrOAuthInvalidReq)
	}
	return nil
}

func (s *Service) GetOAuthConsentInfo(ctx context.Context, user *model.User, p OAuthAuthorizeParams) (*OAuthConsentInfo, error) {
	resolved, err := s.ValidateOAuthAuthorizeParams(ctx, p)
	if err != nil {
		return nil, err
	}
	client := resolved.Client

	if client.ClientType == model.OAuthClientTypeOIDC {
		grantedScopes, err := resolveGrantedOIDCScopes(p.Scope, client.AllowedScopes)
		if err != nil {
			return nil, err
		}
		app, appRole, allowed, err := s.ResolveUserOIDCAppAccess(ctx, user, client)
		if err != nil {
			return nil, err
		}
		var appSummary *OAuthConsentAppSummary
		if app != nil {
			appSummary = &OAuthConsentAppSummary{
				ID:          app.ID,
				Code:        app.Code,
				Name:        app.Name,
				Description: app.Description,
			}
		}
		return &OAuthConsentInfo{
			ClientType:  model.OAuthClientTypeOIDC,
			Client:      *client,
			User:        *user,
			HasAccess:   allowed,
			SkipConsent: client.SkipConsent && !hasScope(p.Prompt, "consent"),
			App:         appSummary,
			AppRole:     appRole,
			ResourceURI: resolved.CanonicalResource,
			Scopes:      describeOIDCScopes(grantedScopes),
		}, nil
	}

	if resolved.ResourceApp != nil {
		app := resolved.ResourceApp
		grantedScopes, err := resolveResourceScopes(p.Scope, app.ResourceScopes)
		if err != nil {
			return nil, err
		}
		appRole, allowed, err := s.ResolveUserAppAccess(ctx, user, app)
		if err != nil {
			return nil, err
		}
		return &OAuthConsentInfo{
			ClientType:  model.OAuthConsentModeMCPRes,
			Client:      *client,
			User:        *user,
			HasAccess:   allowed,
			SkipConsent: app.ResourceSkipConsent && !hasScope(p.Prompt, "consent"),
			App: &OAuthConsentAppSummary{
				ID:          app.ID,
				Code:        app.Code,
				Name:        app.Name,
				Description: app.Description,
			},
			AppRole:     appRole,
			ResourceURI: resolved.CanonicalResource,
			Scopes:      describeOIDCScopes(grantedScopes),
		}, nil
	}

	// Built-in vouch-mcp OAuth 2.1 flow
	grantedRole, err := s.ResolveUserMCPRole(ctx, user)
	if err != nil {
		return nil, err
	}
	allowed := allowedRolesUpTo(grantedRole)
	suggested := grantedRole
	if reqScope := parseScopeRole(p.Scope); reqScope != "" && grantedRole != "" {
		suggested = MinMCPRole(grantedRole, reqScope)
	}

	return &OAuthConsentInfo{
		ClientType:    model.OAuthClientTypeMCP,
		Client:        *client,
		User:          *user,
		HasAccess:     grantedRole != "",
		SkipConsent:   false,
		GrantedRole:   grantedRole,
		SuggestedRole: suggested,
		AllowedRoles:  allowed,
		ResourceURI:   resolved.CanonicalResource,
	}, nil
}

func allowedRolesUpTo(role string) []string {
	switch role {
	case model.MCPRoleAdmin:
		return []string{model.MCPRoleAuditor, model.MCPRoleOperator, model.MCPRoleAdmin}
	case model.MCPRoleOperator:
		return []string{model.MCPRoleAuditor, model.MCPRoleOperator}
	case model.MCPRoleAuditor:
		return []string{model.MCPRoleAuditor}
	default:
		return []string{}
	}
}

func parseScopeRole(scope string) string {
	best := ""
	for _, part := range strings.Fields(scope) {
		r := NormalizeMCPRole(part)
		if MCPRoleRank(r) > MCPRoleRank(best) {
			best = r
		}
	}
	return best
}

// ApproveOAuthAuthorization creates a short-lived single-use authorization code and returns the callback redirect URL.
func (s *Service) ApproveOAuthAuthorization(ctx context.Context, user *model.User, p OAuthAuthorizeParams, requestedRole string, authTime time.Time, ip, ua string) (string, error) {
	resolved, err := s.ValidateOAuthAuthorizeParams(ctx, p)
	if err != nil {
		return "", err
	}
	client := resolved.Client

	if authTime.IsZero() {
		authTime = time.Now()
	}

	var (
		effectiveRole string
		grantedScope  string
		auditAction   string
		auditMeta     map[string]any
	)

	if client.ClientType == model.OAuthClientTypeOIDC {
		app, appRole, allowed, err := s.ResolveUserOIDCAppAccess(ctx, user, client)
		if err != nil {
			return "", err
		}
		if !allowed {
			return "", ErrNoAppPermission
		}
		scopes, err := resolveGrantedOIDCScopes(p.Scope, client.AllowedScopes)
		if err != nil {
			return "", err
		}
		grantedScope = strings.Join(scopes, " ")
		effectiveRole = appRole
		auditAction = "oidc.authorize"
		appCode := ""
		if app != nil {
			appCode = app.Code
		}
		auditMeta = map[string]any{
			"client_name": client.ClientName,
			"scope":       grantedScope,
			"app_code":    appCode,
			"app_role":    appRole,
		}
		if resolved.CanonicalResource != "" {
			auditMeta["resource"] = resolved.CanonicalResource
		}
	} else if resolved.ResourceApp != nil {
		app := resolved.ResourceApp
		appRole, allowed, err := s.ResolveUserAppAccess(ctx, user, app)
		if err != nil {
			return "", err
		}
		if !allowed {
			return "", ErrNoAppPermission
		}
		scopes, err := resolveResourceScopes(p.Scope, app.ResourceScopes)
		if err != nil {
			return "", err
		}
		grantedScope = strings.Join(scopes, " ")
		effectiveRole = appRole
		auditAction = "oauth.resource_authorize"
		auditMeta = map[string]any{
			"client_name": client.ClientName,
			"scope":       grantedScope,
			"app_code":    app.Code,
			"app_role":    appRole,
			"resource":    resolved.CanonicalResource,
		}
	} else {
		grantedRole, err := s.ResolveUserMCPRole(ctx, user)
		if err != nil {
			return "", err
		}
		if grantedRole == "" {
			return "", ErrNoMCPPermission
		}

		effectiveRole = grantedRole
		if strings.TrimSpace(requestedRole) != "" {
			norm := NormalizeMCPRole(requestedRole)
			if norm == "" {
				return "", validationErr("invalid role")
			}
			effectiveRole = MinMCPRole(grantedRole, norm)
		} else if scopeRole := parseScopeRole(p.Scope); scopeRole != "" {
			effectiveRole = MinMCPRole(grantedRole, scopeRole)
		}
		grantedScope = effectiveRole
		auditAction = "oauth.authorize"
		auditMeta = map[string]any{
			"client_name": client.ClientName,
			"max_role":    effectiveRole,
		}
	}

	rawCode, err := security.GeneratePrefixedToken("vcode_", 24)
	if err != nil {
		return "", err
	}
	codeChallenge := strings.TrimSpace(p.CodeChallenge)
	codeChallengeMethod := ""
	if codeChallenge != "" {
		codeChallengeMethod = "S256"
	}

	codeRec := &model.OAuthCode{
		CodeHash:            security.HashToken(rawCode),
		ClientID:            client.ClientID,
		UserID:              user.ID,
		RedirectURI:         p.RedirectURI,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		MaxRole:             effectiveRole,
		Scope:               grantedScope,
		Nonce:               strings.TrimSpace(p.Nonce),
		AuthTime:            authTime,
		Resource:            resolved.CanonicalResource,
		ExpiresAt:           time.Now().Add(oauthCodeTTL),
	}
	if err := s.repo.CreateOAuthCode(ctx, codeRec); err != nil {
		return "", err
	}

	s.recordAudit(ctx, &user.ID, user.Username, auditAction, "oauth_client", client.ClientID, ip, ua, auditMeta)

	return BuildOAuthCallbackURL(p.RedirectURI, map[string]string{
		"code":  rawCode,
		"state": p.State,
		"iss":   s.cfg.PublicURL, // RFC 9207 authorization server issuer identification
	})
}

func (s *Service) BuildOAuthDenyRedirect(ctx context.Context, p OAuthAuthorizeParams) (string, error) {
	if _, err := s.ValidateOAuthClientAndRedirect(ctx, p.ClientID, p.RedirectURI); err != nil {
		return "", err
	}
	return BuildOAuthErrorRedirect(p.RedirectURI, s.cfg.PublicURL, "access_denied", "User denied authorization", p.State)
}

func BuildOAuthCallbackURL(redirectURI string, params map[string]string) (string, error) {
	cbURL, err := url.Parse(redirectURI)
	if err != nil {
		return "", err
	}
	q := cbURL.Query()
	for k, v := range params {
		if v != "" {
			q.Set(k, v)
		}
	}
	cbURL.RawQuery = q.Encode()
	return cbURL.String(), nil
}

// BuildOAuthErrorRedirect builds an authorization error response redirect (RFC 6749 4.1.2.1)
// including the RFC 9207 `iss` parameter.
func BuildOAuthErrorRedirect(redirectURI, issuer, errCode, errDesc, state string) (string, error) {
	return BuildOAuthCallbackURL(redirectURI, map[string]string{
		"error":             errCode,
		"error_description": errDesc,
		"state":             state,
		"iss":               issuer,
	})
}

type OAuthTokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	IDToken      string `json:"id_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// authenticateOAuthClient authenticates a client at the token / revocation endpoint.
// Confidential OIDC clients must present their client_secret using either client_secret_basic or
// client_secret_post (RFC 6749 Section 2.3.1); combining multiple methods in one request is rejected
// earlier during credential extraction.
func (s *Service) authenticateOAuthClient(ctx context.Context, creds ClientCredentials) (*model.OAuthClient, error) {
	clientID := strings.TrimSpace(creds.ClientID)
	if clientID == "" {
		return nil, fmt.Errorf("%w: missing client_id", ErrOAuthInvalidClient)
	}
	client, err := s.repo.GetOAuthClient(ctx, clientID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("%w: unknown client_id", ErrOAuthInvalidClient)
		}
		return nil, err
	}
	if !client.Enabled {
		return nil, fmt.Errorf("%w: client is disabled", ErrOAuthInvalidClient)
	}
	if client.ClientType == model.OAuthClientTypeOIDC && client.IsConfidential() {
		if creds.ClientSecret == "" {
			return nil, fmt.Errorf("%w: missing client_secret", ErrOAuthInvalidClient)
		}
		if creds.Method != "" &&
			creds.Method != model.OAuthAuthMethodClientSecretBasic &&
			creds.Method != model.OAuthAuthMethodClientSecretPost {
			return nil, fmt.Errorf("%w: unsupported client authentication method", ErrOAuthInvalidClient)
		}
		if !security.ConstantTimeEqualHash(security.HashToken(creds.ClientSecret), client.ClientSecretHash) {
			return nil, fmt.Errorf("%w: invalid client_secret", ErrOAuthInvalidClient)
		}
	}
	return client, nil
}

// revokeGrant revokes the whole token family of an authorization grant (best effort, logged on failure).
func (s *Service) revokeGrant(ctx context.Context, grantID uuid.UUID, reason string, userID uuid.UUID, clientID, ip, ua string) {
	if err := s.repo.RevokeOAuthGrant(ctx, grantID); err != nil {
		s.logger.Error("revoke oauth grant failed", "grant_id", grantID, "reason", reason, "err", err)
	}
	s.recordAudit(ctx, &userID, "", "oauth.grant_revoked", "oauth_client", clientID, ip, ua, map[string]any{
		"grant_id": grantID.String(),
		"reason":   reason,
	})
}

func (s *Service) ExchangeOAuthAuthorizationCode(ctx context.Context, creds ClientCredentials, rawCode, redirectURI, codeVerifier, requestedResource, ip, ua string) (*OAuthTokenResponse, error) {
	rawCode = strings.TrimSpace(rawCode)
	if rawCode == "" {
		return nil, fmt.Errorf("%w: missing code", ErrOAuthInvalidReq)
	}
	codeHash := security.HashToken(rawCode)

	var authedClient *model.OAuthClient
	if strings.TrimSpace(creds.ClientID) != "" {
		var err error
		authedClient, err = s.authenticateOAuthClient(ctx, creds)
		if err != nil {
			return nil, err
		}
	}

	// Look the code up WITHOUT consuming it, so an unauthenticated party cannot burn a victim's code.
	codeRec, err := s.repo.GetOAuthCodeByHash(ctx, codeHash)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			if authedClient == nil {
				return nil, fmt.Errorf("%w: missing client_id", ErrOAuthInvalidClient)
			}
			return nil, fmt.Errorf("%w: authorization code invalid, expired, or already used", ErrOAuthInvalidGrant)
		}
		return nil, err
	}

	if authedClient == nil {
		creds.ClientID = codeRec.ClientID
		authedClient, err = s.authenticateOAuthClient(ctx, creds)
		if err != nil {
			return nil, err
		}
	}
	if codeRec.ClientID != authedClient.ClientID {
		return nil, fmt.Errorf("%w: authorization code was not issued to this client", ErrOAuthInvalidGrant)
	}

	// RFC 6749 4.1.2: a reused code SHOULD revoke all tokens previously issued from it.
	if codeRec.UsedAt != nil {
		s.revokeGrant(ctx, codeRec.ID, "authorization_code_replay", codeRec.UserID, codeRec.ClientID, ip, ua)
		return nil, fmt.Errorf("%w: authorization code invalid, expired, or already used", ErrOAuthInvalidGrant)
	}
	if time.Now().After(codeRec.ExpiresAt) {
		return nil, fmt.Errorf("%w: authorization code invalid, expired, or already used", ErrOAuthInvalidGrant)
	}

	if authedClient.ClientType == model.OAuthClientTypeOIDC {
		if redirectURI != codeRec.RedirectURI {
			return nil, fmt.Errorf("%w: redirect_uri mismatch", ErrOAuthInvalidGrant)
		}
	} else if redirectURI != "" && codeRec.RedirectURI != redirectURI {
		return nil, fmt.Errorf("%w: redirect_uri mismatch", ErrOAuthInvalidGrant)
	}

	codeVerifier = strings.TrimSpace(codeVerifier)
	if codeRec.CodeChallenge != "" {
		if codeVerifier == "" {
			return nil, fmt.Errorf("%w: missing code_verifier", ErrOAuthInvalidReq)
		}
		if !security.IsValidPKCEValue(codeVerifier) || !security.VerifyPKCES256(codeVerifier, codeRec.CodeChallenge) {
			return nil, fmt.Errorf("%w: PKCE verification failed", ErrOAuthInvalidGrant)
		}
	} else if codeVerifier != "" {
		// RFC 9700 2.1.1: reject code_verifier for codes issued without a code_challenge (PKCE downgrade).
		return nil, fmt.Errorf("%w: code_verifier supplied but authorization request had no code_challenge", ErrOAuthInvalidGrant)
	}

	// RFC 8707 Section 2.2: verify resource indicator before consuming the code.
	effectiveResource, err := s.validateTokenResource(authedClient, codeRec.Resource, requestedResource)
	if err != nil {
		return nil, err
	}

	var targetApp *model.App
	isExternalMCPResource := authedClient.ClientType == model.OAuthClientTypeMCP && !s.IsBuiltinMCPResource(effectiveResource)
	if isExternalMCPResource || (authedClient.ClientType == model.OAuthClientTypeOIDC && effectiveResource != "") {
		targetApp, effectiveResource, err = s.ResolveTargetResourceApp(ctx, authedClient, effectiveResource)
		if err != nil {
			return nil, err
		}
	}

	if _, err := s.repo.ConsumeOAuthCode(ctx, codeHash); err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			// Lost a race against a concurrent redemption: treat as replay.
			s.revokeGrant(ctx, codeRec.ID, "authorization_code_replay", codeRec.UserID, codeRec.ClientID, ip, ua)
			return nil, fmt.Errorf("%w: authorization code invalid, expired, or already used", ErrOAuthInvalidGrant)
		}
		return nil, err
	}

	grantID := codeRec.ID
	if authedClient.ClientType == model.OAuthClientTypeOIDC || isExternalMCPResource {
		return s.mintOIDCTokenSet(ctx, authedClient, targetApp, effectiveResource, codeRec.UserID, codeRec.Scope, codeRec.Scope, codeRec.Nonce, codeRec.AuthTime, grantID, ip, ua)
	}
	return s.mintOAuthTokenPair(ctx, codeRec.ClientID, codeRec.UserID, codeRec.MaxRole, grantID, ip, ua)
}

// narrowScope validates an optional refresh-time `scope` parameter (RFC 6749 Section 6): it MUST NOT include
// any scope not originally granted. Returns the effective access token scope.
func narrowScope(original, requested string) (string, error) {
	requested = strings.TrimSpace(requested)
	if requested == "" {
		return original, nil
	}
	seen := make(map[string]struct{})
	out := make([]string, 0)
	for _, sc := range strings.Fields(requested) {
		if !hasScope(original, sc) {
			return "", fmt.Errorf("%w: scope %q exceeds the originally granted scope", ErrOAuthInvalidScope, sc)
		}
		if _, dup := seen[sc]; !dup {
			seen[sc] = struct{}{}
			out = append(out, sc)
		}
	}
	return strings.Join(out, " "), nil
}

func (s *Service) RefreshOAuthToken(ctx context.Context, creds ClientCredentials, rawRefreshToken, requestedScope, requestedResource, ip, ua string) (*OAuthTokenResponse, error) {
	rawRefreshToken = strings.TrimSpace(rawRefreshToken)
	if rawRefreshToken == "" {
		return nil, fmt.Errorf("%w: missing refresh_token", ErrOAuthInvalidReq)
	}
	tokenHash := security.HashToken(rawRefreshToken)

	var authedClient *model.OAuthClient
	if strings.TrimSpace(creds.ClientID) != "" {
		var err error
		authedClient, err = s.authenticateOAuthClient(ctx, creds)
		if err != nil {
			return nil, err
		}
	}

	rtRec, err := s.repo.GetOAuthRefreshTokenByHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			if authedClient == nil {
				return nil, fmt.Errorf("%w: missing client_id", ErrOAuthInvalidClient)
			}
			return nil, fmt.Errorf("%w: refresh token invalid, expired, or revoked", ErrOAuthInvalidGrant)
		}
		return nil, err
	}

	if authedClient == nil {
		creds.ClientID = rtRec.ClientID
		authedClient, err = s.authenticateOAuthClient(ctx, creds)
		if err != nil {
			return nil, err
		}
	}
	if rtRec.ClientID != authedClient.ClientID {
		return nil, fmt.Errorf("%w: refresh token was not issued to this client", ErrOAuthInvalidGrant)
	}

	grantID := rtRec.ID
	if rtRec.GrantID != nil {
		grantID = *rtRec.GrantID
	}

	// RFC 9700 4.14.2: reuse of a rotated (revoked) refresh token indicates theft; revoke the whole family.
	if rtRec.RevokedAt != nil {
		s.revokeGrant(ctx, grantID, "refresh_token_reuse", rtRec.UserID, rtRec.ClientID, ip, ua)
		return nil, fmt.Errorf("%w: refresh token invalid, expired, or revoked", ErrOAuthInvalidGrant)
	}
	if time.Now().After(rtRec.ExpiresAt) {
		return nil, fmt.Errorf("%w: refresh token invalid, expired, or revoked", ErrOAuthInvalidGrant)
	}

	// RFC 8707 Section 2.2: verify resource indicator before consuming the refresh token.
	effectiveResource, err := s.validateTokenResource(authedClient, rtRec.Resource, requestedResource)
	if err != nil {
		return nil, err
	}

	isExternalMCPResource := authedClient.ClientType == model.OAuthClientTypeMCP && !s.IsBuiltinMCPResource(effectiveResource)
	accessScope := rtRec.Scope
	var targetApp *model.App
	if authedClient.ClientType == model.OAuthClientTypeOIDC || isExternalMCPResource {
		if !hasGrantType(authedClient, "refresh_token") {
			return nil, fmt.Errorf("%w: refresh_token grant is not enabled for this client", ErrOAuthUnauthorizedClient)
		}
		if accessScope, err = narrowScope(rtRec.Scope, requestedScope); err != nil {
			return nil, err
		}
		if effectiveResource != "" {
			targetApp, effectiveResource, err = s.ResolveTargetResourceApp(ctx, authedClient, effectiveResource)
			if err != nil {
				return nil, err
			}
		}
	}

	if _, err := s.repo.ConsumeOAuthRefreshToken(ctx, tokenHash); err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			s.revokeGrant(ctx, grantID, "refresh_token_reuse", rtRec.UserID, rtRec.ClientID, ip, ua)
			return nil, fmt.Errorf("%w: refresh token invalid, expired, or revoked", ErrOAuthInvalidGrant)
		}
		return nil, err
	}

	if authedClient.ClientType == model.OAuthClientTypeOIDC || isExternalMCPResource {
		return s.mintOIDCTokenSet(ctx, authedClient, targetApp, effectiveResource, rtRec.UserID, accessScope, rtRec.Scope, "", rtRec.AuthTime, grantID, ip, ua)
	}
	return s.mintOAuthTokenPair(ctx, rtRec.ClientID, rtRec.UserID, rtRec.MaxRole, grantID, ip, ua)
}

func (s *Service) mintOAuthTokenPair(ctx context.Context, clientID string, userID uuid.UUID, maxRole string, grantID uuid.UUID, ip, ua string) (*OAuthTokenResponse, error) {
	user, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("%w: user not found", ErrOAuthInvalidGrant)
	}
	if user.Status != model.UserStatusActive {
		return nil, fmt.Errorf("%w: user is disabled", ErrOAuthInvalidGrant)
	}
	liveRole, err := s.ResolveUserMCPRole(ctx, user)
	if err != nil {
		return nil, err
	}
	if liveRole == "" {
		return nil, fmt.Errorf("%w: user no longer has vouch-mcp permission", ErrOAuthInvalidGrant)
	}
	effectiveRole := MinMCPRole(liveRole, maxRole)
	if effectiveRole == "" {
		return nil, fmt.Errorf("%w: insufficient MCP role", ErrOAuthInvalidGrant)
	}

	clientName := "oauth-mcp-client"
	if c, err := s.repo.GetOAuthClient(ctx, clientID); err == nil && c.ClientName != "" {
		clientName = c.ClientName
	}

	rawAccess, err := security.GenerateMCPToken()
	if err != nil {
		return nil, err
	}
	prefix := rawAccess
	if len(prefix) > 14 {
		prefix = prefix[:14]
	}

	accessRec := &model.MCPToken{
		TokenHash:   security.HashToken(rawAccess),
		TokenPrefix: prefix,
		UserID:      user.ID,
		Name:        clientName,
		MaxRole:     effectiveRole,
		IPAddress:   ip,
		UserAgent:   ua,
		ExpiresAt:   time.Now().Add(oauthAccessTokenTTL),
		GrantID:     &grantID,
	}
	if err := s.repo.CreateMCPToken(ctx, accessRec); err != nil {
		return nil, err
	}

	rawRefresh, err := security.GeneratePrefixedToken("vmr_", 24)
	if err != nil {
		return nil, err
	}
	refreshRec := &model.OAuthRefreshToken{
		TokenHash: security.HashToken(rawRefresh),
		ClientID:  clientID,
		UserID:    user.ID,
		GrantID:   &grantID,
		MaxRole:   effectiveRole,
		Scope:     effectiveRole,
		ExpiresAt: time.Now().Add(oauthRefreshTokenTTL),
	}
	if err := s.repo.CreateOAuthRefreshToken(ctx, refreshRec); err != nil {
		return nil, err
	}

	s.recordAudit(ctx, &user.ID, user.Username, "oauth.token_issue", "mcp_token", accessRec.ID.String(), ip, ua, map[string]any{
		"client_id":   clientID,
		"client_name": clientName,
		"max_role":    effectiveRole,
	})

	return &OAuthTokenResponse{
		AccessToken:  rawAccess,
		TokenType:    "Bearer",
		ExpiresIn:    int64(oauthAccessTokenTTL.Seconds()),
		RefreshToken: rawRefresh,
		Scope:        effectiveRole,
	}, nil
}
