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
		authMethod = "none"
	}
	if authMethod != "none" && authMethod != "client_secret_post" {
		authMethod = "none"
	}

	clientID, err := security.GeneratePrefixedToken("vcli_", 16)
	if err != nil {
		return nil, err
	}

	c := &model.OAuthClient{
		ClientID:                clientID,
		ClientName:              name,
		RedirectURIs:            cleaned,
		TokenEndpointAuthMethod: authMethod,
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
		// Native desktop MCP clients may register custom URI schemes (e.g. cursor://, vscode://).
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
	Resource            string
}

type OAuthConsentInfo struct {
	Client        model.OAuthClient `json:"client"`
	User          model.User        `json:"user"`
	GrantedRole   string            `json:"granted_role"`
	SuggestedRole string            `json:"suggested_role"`
	AllowedRoles  []string          `json:"allowed_roles"`
}

func (s *Service) ValidateOAuthAuthorizeParams(ctx context.Context, p OAuthAuthorizeParams) (*model.OAuthClient, error) {
	if p.ResponseType != "code" {
		return nil, fmt.Errorf("%w: response_type must be code", ErrOAuthInvalidReq)
	}
	if strings.TrimSpace(p.ClientID) == "" {
		return nil, fmt.Errorf("%w: missing client_id", ErrOAuthInvalidClient)
	}
	client, err := s.repo.GetOAuthClient(ctx, strings.TrimSpace(p.ClientID))
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("%w: unknown client_id", ErrOAuthInvalidClient)
		}
		return nil, err
	}

	matchedRedirect := false
	for _, allowed := range client.RedirectURIs {
		if allowed == p.RedirectURI {
			matchedRedirect = true
			break
		}
	}
	if !matchedRedirect {
		return nil, fmt.Errorf("%w: redirect_uri does not match registered client", ErrOAuthInvalidReq)
	}

	if strings.TrimSpace(p.CodeChallenge) == "" {
		return nil, fmt.Errorf("%w: PKCE code_challenge is required", ErrOAuthInvalidReq)
	}
	if p.CodeChallengeMethod != "" && p.CodeChallengeMethod != "S256" {
		return nil, fmt.Errorf("%w: only code_challenge_method=S256 is supported", ErrOAuthInvalidReq)
	}

	return client, nil
}

func (s *Service) GetOAuthConsentInfo(ctx context.Context, user *model.User, p OAuthAuthorizeParams) (*OAuthConsentInfo, error) {
	client, err := s.ValidateOAuthAuthorizeParams(ctx, p)
	if err != nil {
		return nil, err
	}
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
		Client:        *client,
		User:          *user,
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
func (s *Service) ApproveOAuthAuthorization(ctx context.Context, user *model.User, p OAuthAuthorizeParams, requestedRole, ip, ua string) (string, error) {
	client, err := s.ValidateOAuthAuthorizeParams(ctx, p)
	if err != nil {
		return "", err
	}
	grantedRole, err := s.ResolveUserMCPRole(ctx, user)
	if err != nil {
		return "", err
	}
	if grantedRole == "" {
		return "", ErrNoMCPPermission
	}

	effectiveRole := grantedRole
	if strings.TrimSpace(requestedRole) != "" {
		norm := NormalizeMCPRole(requestedRole)
		if norm == "" {
			return "", fmt.Errorf("%w: invalid role", ErrValidation)
		}
		effectiveRole = MinMCPRole(grantedRole, norm)
	} else if scopeRole := parseScopeRole(p.Scope); scopeRole != "" {
		effectiveRole = MinMCPRole(grantedRole, scopeRole)
	}

	rawCode, err := security.GeneratePrefixedToken("vcode_", 24)
	if err != nil {
		return "", err
	}
	codeRec := &model.OAuthCode{
		CodeHash:            security.HashToken(rawCode),
		ClientID:            client.ClientID,
		UserID:              user.ID,
		RedirectURI:         p.RedirectURI,
		CodeChallenge:       p.CodeChallenge,
		CodeChallengeMethod: "S256",
		MaxRole:             effectiveRole,
		Resource:            strings.TrimSpace(p.Resource),
		ExpiresAt:           time.Now().Add(oauthCodeTTL),
	}
	if err := s.repo.CreateOAuthCode(ctx, codeRec); err != nil {
		return "", err
	}

	s.recordAudit(ctx, &user.ID, user.Username, "oauth.authorize", "oauth_client", client.ClientID, ip, ua, map[string]any{
		"client_name": client.ClientName,
		"max_role":    effectiveRole,
	})

	cbURL, err := url.Parse(p.RedirectURI)
	if err != nil {
		return "", err
	}
	q := cbURL.Query()
	q.Set("code", rawCode)
	if p.State != "" {
		q.Set("state", p.State)
	}
	cbURL.RawQuery = q.Encode()
	return cbURL.String(), nil
}

func (s *Service) BuildOAuthDenyRedirect(ctx context.Context, p OAuthAuthorizeParams) (string, error) {
	if _, err := s.ValidateOAuthAuthorizeParams(ctx, p); err != nil {
		return "", err
	}
	cbURL, err := url.Parse(p.RedirectURI)
	if err != nil {
		return "", err
	}
	q := cbURL.Query()
	q.Set("error", "access_denied")
	q.Set("error_description", "User denied authorization")
	if p.State != "" {
		q.Set("state", p.State)
	}
	cbURL.RawQuery = q.Encode()
	return cbURL.String(), nil
}

type OAuthTokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

func (s *Service) ExchangeOAuthAuthorizationCode(ctx context.Context, clientID, rawCode, redirectURI, codeVerifier, ip, ua string) (*OAuthTokenResponse, error) {
	if strings.TrimSpace(rawCode) == "" || strings.TrimSpace(codeVerifier) == "" {
		return nil, fmt.Errorf("%w: missing code or code_verifier", ErrOAuthInvalidReq)
	}

	codeRec, err := s.repo.ConsumeOAuthCode(ctx, security.HashToken(strings.TrimSpace(rawCode)))
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("%w: authorization code invalid, expired, or already used", ErrOAuthInvalidGrant)
		}
		return nil, err
	}

	if clientID != "" && codeRec.ClientID != clientID {
		return nil, fmt.Errorf("%w: client_id mismatch", ErrOAuthInvalidGrant)
	}
	if redirectURI != "" && codeRec.RedirectURI != redirectURI {
		return nil, fmt.Errorf("%w: redirect_uri mismatch", ErrOAuthInvalidGrant)
	}
	if !security.VerifyPKCES256(codeVerifier, codeRec.CodeChallenge) {
		return nil, fmt.Errorf("%w: PKCE verification failed", ErrOAuthInvalidGrant)
	}

	return s.mintOAuthTokenPair(ctx, codeRec.ClientID, codeRec.UserID, codeRec.MaxRole, ip, ua)
}

func (s *Service) RefreshOAuthToken(ctx context.Context, clientID, rawRefreshToken, ip, ua string) (*OAuthTokenResponse, error) {
	if strings.TrimSpace(rawRefreshToken) == "" {
		return nil, fmt.Errorf("%w: missing refresh_token", ErrOAuthInvalidReq)
	}

	rtRec, err := s.repo.ConsumeOAuthRefreshToken(ctx, security.HashToken(strings.TrimSpace(rawRefreshToken)))
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("%w: refresh token invalid, expired, or revoked", ErrOAuthInvalidGrant)
		}
		return nil, err
	}
	if clientID != "" && rtRec.ClientID != clientID {
		return nil, fmt.Errorf("%w: client_id mismatch", ErrOAuthInvalidGrant)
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
