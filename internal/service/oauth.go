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
	ErrOAuthInvalidClient = errors.New("invalid_client")
	ErrOAuthInvalidGrant  = errors.New("invalid_grant")
	ErrOAuthInvalidReq    = errors.New("invalid_request")
)

type OAuthRegisterInput struct {
	ClientName              string
	RedirectURIs            []string
	TokenEndpointAuthMethod string
}

// RegisterOAuthClient implements RFC 7591 Dynamic Client Registration for MCP OAuth 2.1 clients.
func (s *Service) RegisterOAuthClient(ctx context.Context, in OAuthRegisterInput) (*model.OAuthClient, error) {
	if len(in.RedirectURIs) == 0 || len(in.RedirectURIs) > 10 {
		return nil, fmt.Errorf("%w: redirect_uris must contain 1 to 10 URIs", ErrOAuthInvalidReq)
	}

	cleaned := make([]string, 0, len(in.RedirectURIs))
	for _, raw := range in.RedirectURIs {
		raw = strings.TrimSpace(raw)
		if !isAllowedOAuthRedirectURI(raw) {
			return nil, fmt.Errorf("%w: unsupported redirect_uri %q", ErrOAuthInvalidReq, raw)
		}
		cleaned = append(cleaned, raw)
	}

	name := strings.TrimSpace(in.ClientName)
	if name == "" {
		name = "MCP Client"
	}
	if len(name) > 200 {
		name = name[:200]
	}

	authMethod := strings.TrimSpace(in.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = model.OAuthAuthMethodNone
	}
	if authMethod != model.OAuthAuthMethodNone && authMethod != model.OAuthAuthMethodClientSecretPost {
		authMethod = model.OAuthAuthMethodNone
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
		AllowedScopes:           []string{"auditor", "operator", "admin"},
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		TokenEndpointAuthMethod: authMethod,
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
	Scopes        []OIDCScopeInfo         `json:"scopes,omitempty"`
}

// ValidateOAuthClientAndRedirect verifies client_id (registered & enabled) and exact redirect_uri match.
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
	for _, allowed := range client.RedirectURIs {
		if allowed == redirectURI {
			matchedRedirect = true
			break
		}
	}
	if !matchedRedirect {
		return nil, fmt.Errorf("%w: redirect_uri does not match registered client", ErrOAuthInvalidReq)
	}
	return client, nil
}

// ValidateOAuthAuthorizeParams validates all OAuth/OIDC authorize parameters.
// Returns the resolved client (non-nil once client_id and redirect_uri are verified) and any validation error.
func (s *Service) ValidateOAuthAuthorizeParams(ctx context.Context, p OAuthAuthorizeParams) (*model.OAuthClient, error) {
	client, err := s.ValidateOAuthClientAndRedirect(ctx, p.ClientID, p.RedirectURI)
	if err != nil {
		return nil, err
	}

	if p.ResponseType != "code" {
		return client, fmt.Errorf("%w: response_type must be code", ErrOAuthUnsupportedRespType)
	}

	pkceRequired := client.ClientType == model.OAuthClientTypeMCP || !client.IsConfidential() || client.RequirePKCE
	codeChallenge := strings.TrimSpace(p.CodeChallenge)
	if pkceRequired && codeChallenge == "" {
		return client, fmt.Errorf("%w: PKCE code_challenge is required", ErrOAuthInvalidReq)
	}
	if codeChallenge != "" && p.CodeChallengeMethod != "" && p.CodeChallengeMethod != "S256" {
		return client, fmt.Errorf("%w: only code_challenge_method=S256 is supported", ErrOAuthInvalidReq)
	}

	if client.ClientType == model.OAuthClientTypeOIDC {
		if !hasGrantType(client, "authorization_code") {
			return client, fmt.Errorf("%w: authorization_code grant is not enabled for this client", ErrOAuthInvalidReq)
		}
		if _, err := resolveGrantedOIDCScopes(p.Scope, client.AllowedScopes); err != nil {
			return client, err
		}
		if _, _, err := ParseMaxAge(p.MaxAge); err != nil {
			return client, err
		}
		if err := validatePromptParam(p.Prompt); err != nil {
			return client, err
		}
	}

	return client, nil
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
	client, err := s.ValidateOAuthAuthorizeParams(ctx, p)
	if err != nil {
		return nil, err
	}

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
			Scopes:      describeOIDCScopes(grantedScopes),
		}, nil
	}

	// MCP OAuth 2.1 flow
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
	client, err := s.ValidateOAuthAuthorizeParams(ctx, p)
	if err != nil {
		return "", err
	}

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
		Resource:            strings.TrimSpace(p.Resource),
		ExpiresAt:           time.Now().Add(oauthCodeTTL),
	}
	if err := s.repo.CreateOAuthCode(ctx, codeRec); err != nil {
		return "", err
	}

	s.recordAudit(ctx, &user.ID, user.Username, auditAction, "oauth_client", client.ClientID, ip, ua, auditMeta)

	return BuildOAuthCallbackURL(p.RedirectURI, map[string]string{
		"code":  rawCode,
		"state": p.State,
	})
}

func (s *Service) BuildOAuthDenyRedirect(ctx context.Context, p OAuthAuthorizeParams) (string, error) {
	if _, err := s.ValidateOAuthClientAndRedirect(ctx, p.ClientID, p.RedirectURI); err != nil {
		return "", err
	}
	return BuildOAuthErrorRedirect(p.RedirectURI, "access_denied", "User denied authorization", p.State)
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

func BuildOAuthErrorRedirect(redirectURI, errCode, errDesc, state string) (string, error) {
	return BuildOAuthCallbackURL(redirectURI, map[string]string{
		"error":             errCode,
		"error_description": errDesc,
		"state":             state,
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

func (s *Service) authenticateOAuthClient(ctx context.Context, clientID, clientSecret string) (*model.OAuthClient, error) {
	clientID = strings.TrimSpace(clientID)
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
		if clientSecret == "" {
			return nil, fmt.Errorf("%w: missing client_secret", ErrOAuthInvalidClient)
		}
		if !security.ConstantTimeEqualHash(security.HashToken(clientSecret), client.ClientSecretHash) {
			return nil, fmt.Errorf("%w: invalid client_secret", ErrOAuthInvalidClient)
		}
	}
	return client, nil
}

func (s *Service) ExchangeOAuthAuthorizationCode(ctx context.Context, clientID, clientSecret, rawCode, redirectURI, codeVerifier, ip, ua string) (*OAuthTokenResponse, error) {
	if strings.TrimSpace(rawCode) == "" {
		return nil, fmt.Errorf("%w: missing code", ErrOAuthInvalidReq)
	}

	var authedClient *model.OAuthClient
	if strings.TrimSpace(clientID) != "" {
		var err error
		authedClient, err = s.authenticateOAuthClient(ctx, clientID, clientSecret)
		if err != nil {
			return nil, err
		}
	}

	codeRec, err := s.repo.ConsumeOAuthCode(ctx, security.HashToken(strings.TrimSpace(rawCode)))
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("%w: authorization code invalid, expired, or already used", ErrOAuthInvalidGrant)
		}
		return nil, err
	}

	if authedClient == nil {
		authedClient, err = s.authenticateOAuthClient(ctx, codeRec.ClientID, clientSecret)
		if err != nil {
			return nil, err
		}
	} else if codeRec.ClientID != authedClient.ClientID {
		return nil, fmt.Errorf("%w: client_id mismatch", ErrOAuthInvalidGrant)
	}

	if authedClient.ClientType == model.OAuthClientTypeOIDC {
		if redirectURI != codeRec.RedirectURI {
			return nil, fmt.Errorf("%w: redirect_uri mismatch", ErrOAuthInvalidGrant)
		}
	} else if redirectURI != "" && codeRec.RedirectURI != redirectURI {
		return nil, fmt.Errorf("%w: redirect_uri mismatch", ErrOAuthInvalidGrant)
	}

	// Verify PKCE whenever a code_challenge was recorded (always true for MCP, public OIDC, and require_pkce clients).
	if codeRec.CodeChallenge != "" {
		if strings.TrimSpace(codeVerifier) == "" {
			return nil, fmt.Errorf("%w: missing code_verifier", ErrOAuthInvalidReq)
		}
		if !security.VerifyPKCES256(codeVerifier, codeRec.CodeChallenge) {
			return nil, fmt.Errorf("%w: PKCE verification failed", ErrOAuthInvalidGrant)
		}
	}

	if authedClient.ClientType == model.OAuthClientTypeOIDC {
		return s.mintOIDCTokenSet(ctx, authedClient, codeRec.UserID, codeRec.Scope, codeRec.Nonce, codeRec.AuthTime, ip, ua)
	}
	return s.mintOAuthTokenPair(ctx, codeRec.ClientID, codeRec.UserID, codeRec.MaxRole, ip, ua)
}

func (s *Service) RefreshOAuthToken(ctx context.Context, clientID, clientSecret, rawRefreshToken, ip, ua string) (*OAuthTokenResponse, error) {
	if strings.TrimSpace(rawRefreshToken) == "" {
		return nil, fmt.Errorf("%w: missing refresh_token", ErrOAuthInvalidReq)
	}

	var authedClient *model.OAuthClient
	if strings.TrimSpace(clientID) != "" {
		var err error
		authedClient, err = s.authenticateOAuthClient(ctx, clientID, clientSecret)
		if err != nil {
			return nil, err
		}
	}

	rtRec, err := s.repo.ConsumeOAuthRefreshToken(ctx, security.HashToken(strings.TrimSpace(rawRefreshToken)))
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("%w: refresh token invalid, expired, or revoked", ErrOAuthInvalidGrant)
		}
		return nil, err
	}

	if authedClient == nil {
		authedClient, err = s.authenticateOAuthClient(ctx, rtRec.ClientID, clientSecret)
		if err != nil {
			return nil, err
		}
	} else if rtRec.ClientID != authedClient.ClientID {
		return nil, fmt.Errorf("%w: client_id mismatch", ErrOAuthInvalidGrant)
	}

	if authedClient.ClientType == model.OAuthClientTypeOIDC {
		if !hasGrantType(authedClient, "refresh_token") {
			return nil, fmt.Errorf("%w: refresh_token grant is not enabled for this client", ErrOAuthInvalidGrant)
		}
		return s.mintOIDCTokenSet(ctx, authedClient, rtRec.UserID, rtRec.Scope, "", rtRec.AuthTime, ip, ua)
	}
	return s.mintOAuthTokenPair(ctx, rtRec.ClientID, rtRec.UserID, rtRec.MaxRole, ip, ua)
}

func (s *Service) mintOAuthTokenPair(ctx context.Context, clientID string, userID uuid.UUID, maxRole, ip, ua string) (*OAuthTokenResponse, error) {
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
