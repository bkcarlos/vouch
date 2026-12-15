package service

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"vouch/internal/model"
	"vouch/internal/repository"
	"vouch/internal/security"
)

const (
	oidcKeyCacheTTL = 5 * time.Minute

	defaultOIDCIDTokenTTL      = 3600
	defaultOIDCAccessTokenTTL  = 3600
	defaultOIDCRefreshTokenTTL = 2592000 // 30 days
)

var (
	ErrOIDCInvalidToken = errors.New("invalid_token")
	ErrOAuthInvalidScope = errors.New("invalid_scope")
	ErrOAuthUnsupportedRespType = errors.New("unsupported_response_type")
)

var standardOIDCScopes = []string{
	"openid",
	"profile",
	"email",
	"roles",
	"groups",
	"offline_access",
}

type OIDCScopeInfo struct {
	Name        string `json:"name"`
	Label       string `json:"label"`
	Description string `json:"description"`
}

var oidcScopeCatalog = map[string]OIDCScopeInfo{
	"openid": {
		Name:        "openid",
		Label:       "基础身份标识",
		Description: "验证您的 Vouch 账号唯一标识（sub）",
	},
	"profile": {
		Name:        "profile",
		Label:       "个人资料",
		Description: "读取您的用户名与显示名称",
	},
	"email": {
		Name:        "email",
		Label:       "电子邮箱",
		Description: "读取您的电子邮箱地址",
	},
	"roles": {
		Name:        "roles",
		Label:       "角色与权限",
		Description: "读取您的全局角色及当前应用内的权限角色",
	},
	"groups": {
		Name:        "groups",
		Label:       "用户组 / 角色",
		Description: "以 groups 声明读取您的 Vouch 角色列表",
	},
	"offline_access": {
		Name:        "offline_access",
		Label:       "离线刷新令牌",
		Description: "允许应用在您离线后自动续期登录凭证（Refresh Token）",
	},
}

type OIDCSigningKeySummary struct {
	KID       string    `json:"kid"`
	Algorithm string    `json:"algorithm"`
	Source    string    `json:"source"`
	CreatedAt time.Time `json:"created_at"`
}

type OIDCProviderInfo struct {
	Issuer                   string                  `json:"issuer"`
	DiscoveryURL             string                  `json:"discovery_url"`
	AuthorizationEndpoint    string                  `json:"authorization_endpoint"`
	TokenEndpoint            string                  `json:"token_endpoint"`
	UserInfoEndpoint         string                  `json:"userinfo_endpoint"`
	JWKSURI                  string                  `json:"jwks_uri"`
	RevocationEndpoint       string                  `json:"revocation_endpoint"`
	EndSessionEndpoint       string                  `json:"end_session_endpoint"`
	ScopesSupported          []string                `json:"scopes_supported"`
	SigningKeys              []OIDCSigningKeySummary `json:"signing_keys"`
}

// EnsureOIDCSigningKey ensures at least one active RSA signing keypair is loaded and persisted.
func (s *Service) EnsureOIDCSigningKey(ctx context.Context) error {
	_, _, _, _, err := s.loadOIDCKeys(ctx, true)
	return err
}

func (s *Service) loadOIDCKeys(ctx context.Context, forceReload bool) (
	*security.OIDCKeyPair,
	map[string]*rsa.PublicKey,
	[]security.JWK,
	[]OIDCSigningKeySummary,
	error,
) {
	if !forceReload {
		s.oidcMu.RLock()
		if s.oidcSigningKey != nil && time.Since(s.oidcKeysLoadedAt) < oidcKeyCacheTTL {
			kp := s.oidcSigningKey
			pubMap := s.oidcPublicKeys
			jwks := s.oidcJWKS
			meta := s.oidcKeyMeta
			s.oidcMu.RUnlock()
			return kp, pubMap, jwks, meta, nil
		}
		s.oidcMu.RUnlock()
	}

	s.oidcMu.Lock()
	defer s.oidcMu.Unlock()

	if !forceReload && s.oidcSigningKey != nil && time.Since(s.oidcKeysLoadedAt) < oidcKeyCacheTTL {
		return s.oidcSigningKey, s.oidcPublicKeys, s.oidcJWKS, s.oidcKeyMeta, nil
	}

	var primary *security.OIDCKeyPair
	pubMap := make(map[string]*rsa.PublicKey)
	jwks := make([]security.JWK, 0, 2)
	meta := make([]OIDCSigningKeySummary, 0, 2)
	seenKID := make(map[string]struct{})

	// 1. Optional external PEM key from config (file or env).
	extPEM := s.cfg.OIDCSigningKeyPEM
	if extPEM == "" && s.cfg.OIDCSigningKeyFile != "" {
		raw, err := os.ReadFile(s.cfg.OIDCSigningKeyFile)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("read VOUCH_OIDC_SIGNING_KEY_FILE: %w", err)
		}
		extPEM = string(raw)
	}
	if extPEM != "" {
		kp, err := security.ParseRSAPrivateKeyPEM(extPEM)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("parse configured OIDC signing key: %w", err)
		}
		primary = kp
		pubMap[kp.KID] = kp.PublicKey
		jwks = append(jwks, security.PublicJWK(kp.KID, kp.PublicKey))
		meta = append(meta, OIDCSigningKeySummary{
			KID:       kp.KID,
			Algorithm: kp.Algorithm,
			Source:    "config",
			CreatedAt: time.Now(),
		})
		seenKID[kp.KID] = struct{}{}
	}

	// 2. Load active keys from PostgreSQL (if repo is available).
	if s.repo != nil {
		dbKeys, err := s.repo.ListActiveOIDCSigningKeys(ctx)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("list OIDC signing keys: %w", err)
		}
		// Auto-generate and persist an RSA-2048 keypair on first startup if no key exists yet.
		if len(dbKeys) == 0 && primary == nil {
			generated, err := security.GenerateRSASigningKey()
			if err != nil {
				return nil, nil, nil, nil, err
			}
			rec := &model.OIDCSigningKey{
				KID:           generated.KID,
				Algorithm:     generated.Algorithm,
				PrivateKeyPEM: generated.PrivateKeyPEM,
				PublicKeyPEM:  generated.PublicKeyPEM,
				IsActive:      true,
			}
			if createErr := s.repo.CreateOIDCSigningKey(ctx, rec); createErr != nil {
				// Another replica may have inserted concurrently; reload once.
				dbKeys, err = s.repo.ListActiveOIDCSigningKeys(ctx)
				if err != nil || len(dbKeys) == 0 {
					return nil, nil, nil, nil, fmt.Errorf("create OIDC signing key: %w", createErr)
				}
			} else {
				s.logger.Info("generated and persisted new OIDC RS256 signing key", "kid", rec.KID)
				dbKeys = []model.OIDCSigningKey{*rec}
			}
		}

		for _, rec := range dbKeys {
			if _, exists := seenKID[rec.KID]; exists {
				continue
			}
			kp, err := security.ParseRSAPrivateKeyPEM(rec.PrivateKeyPEM)
			if err != nil {
				s.logger.Error("skip invalid OIDC signing key in database", "kid", rec.KID, "err", err)
				continue
			}
			kp.KID = rec.KID
			if primary == nil {
				primary = kp
			}
			pubMap[kp.KID] = kp.PublicKey
			jwks = append(jwks, security.PublicJWK(kp.KID, kp.PublicKey))
			meta = append(meta, OIDCSigningKeySummary{
				KID:       kp.KID,
				Algorithm: rec.Algorithm,
				Source:    "database",
				CreatedAt: rec.CreatedAt,
			})
			seenKID[kp.KID] = struct{}{}
		}
	}

	if primary == nil {
		return nil, nil, nil, nil, errors.New("no OIDC signing key available")
	}

	s.oidcSigningKey = primary
	s.oidcPublicKeys = pubMap
	s.oidcJWKS = jwks
	s.oidcKeyMeta = meta
	s.oidcKeysLoadedAt = time.Now()
	return primary, pubMap, jwks, meta, nil
}

// GetJWKS returns the active public JWK set for /.well-known/jwks.json.
func (s *Service) GetJWKS(ctx context.Context) ([]security.JWK, error) {
	_, _, jwks, _, err := s.loadOIDCKeys(ctx, false)
	if err != nil {
		return nil, err
	}
	return jwks, nil
}

// GetOIDCProviderInfo returns discovery URLs and signing key metadata for the admin UI.
func (s *Service) GetOIDCProviderInfo(ctx context.Context) (*OIDCProviderInfo, error) {
	_, _, _, meta, err := s.loadOIDCKeys(ctx, false)
	if err != nil {
		return nil, err
	}
	pub := s.cfg.PublicURL
	return &OIDCProviderInfo{
		Issuer:                pub,
		DiscoveryURL:          pub + "/.well-known/openid-configuration",
		AuthorizationEndpoint: pub + "/oauth/authorize",
		TokenEndpoint:         pub + "/oauth/token",
		UserInfoEndpoint:      pub + "/oauth/userinfo",
		JWKSURI:               pub + "/.well-known/jwks.json",
		RevocationEndpoint:    pub + "/oauth/revoke",
		EndSessionEndpoint:    pub + "/oauth/logout",
		ScopesSupported:       append([]string(nil), standardOIDCScopes...),
		SigningKeys:           meta,
	}, nil
}

// ResolveUserOIDCAppAccess checks whether a user is allowed to log in to an OIDC client
// (enforcing the bound Vouch App's enabled status, access_mode, direct grants, and role grants).
func (s *Service) ResolveUserOIDCAppAccess(ctx context.Context, user *model.User, client *model.OAuthClient) (*model.App, string, bool, error) {
	if client == nil || client.AppID == nil {
		return nil, "", true, nil
	}
	app, err := s.repo.GetAppByID(ctx, *client.AppID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			// Linked app was deleted; treat as unbound/denied? Safer to deny if app_id set but missing.
			return nil, "", false, nil
		}
		return nil, "", false, err
	}
	if !app.Enabled {
		return app, "", false, nil
	}
	role, err := s.resolveUserRoleForApp(ctx, user, app)
	if err != nil {
		return app, "", false, err
	}
	if role == "" && app.AccessMode == model.AccessModePublic {
		if app.DefaultRole != "" {
			role = app.DefaultRole
		} else {
			role = "user"
		}
	}
	if role == "" {
		return app, "", false, nil
	}
	return app, role, true, nil
}

func resolveGrantedOIDCScopes(requestedScope string, allowedScopes []string) ([]string, error) {
	allowedSet := make(map[string]struct{}, len(allowedScopes))
	for _, sc := range allowedScopes {
		sc = strings.TrimSpace(sc)
		if sc != "" {
			allowedSet[sc] = struct{}{}
		}
	}
	if len(allowedSet) == 0 {
		for _, sc := range standardOIDCScopes {
			allowedSet[sc] = struct{}{}
		}
	}

	reqParts := strings.Fields(requestedScope)
	if len(reqParts) == 0 {
		if _, ok := allowedSet["openid"]; ok {
			return []string{"openid"}, nil
		}
		return []string{}, nil
	}

	seen := make(map[string]struct{}, len(reqParts))
	granted := make([]string, 0, len(reqParts))
	for _, sc := range reqParts {
		if _, dup := seen[sc]; dup {
			continue
		}
		if _, ok := allowedSet[sc]; ok {
			seen[sc] = struct{}{}
			granted = append(granted, sc)
		} else if sc == "openid" {
			return nil, fmt.Errorf("%w: openid scope is not enabled for this client", ErrOAuthInvalidScope)
		}
	}
	if len(granted) == 0 {
		return nil, fmt.Errorf("%w: no requested scope is permitted for this client", ErrOAuthInvalidScope)
	}
	return granted, nil
}

func hasScope(scopeStr, target string) bool {
	for _, sc := range strings.Fields(scopeStr) {
		if sc == target {
			return true
		}
	}
	return false
}

func describeOIDCScopes(scopes []string) []OIDCScopeInfo {
	out := make([]OIDCScopeInfo, 0, len(scopes))
	for _, sc := range scopes {
		if info, ok := oidcScopeCatalog[sc]; ok {
			out = append(out, info)
		} else {
			out = append(out, OIDCScopeInfo{
				Name:        sc,
				Label:       sc,
				Description: "自定义权限范围：" + sc,
			})
		}
	}
	return out
}

func hasGrantType(client *model.OAuthClient, grantType string) bool {
	if client == nil || len(client.GrantTypes) == 0 {
		return grantType == "authorization_code" || grantType == "refresh_token"
	}
	for _, g := range client.GrantTypes {
		if g == grantType {
			return true
		}
	}
	return false
}

func buildOIDCUserClaims(user *model.User, scopeStr string, app *model.App, appRole string) map[string]any {
	claims := map[string]any{
		"sub": user.ID.String(),
	}
	if hasScope(scopeStr, "profile") {
		claims["preferred_username"] = user.Username
		name := strings.TrimSpace(user.DisplayName)
		if name == "" {
			name = user.Username
		}
		claims["name"] = name
		claims["updated_at"] = user.UpdatedAt.Unix()
	}
	if hasScope(scopeStr, "email") && strings.TrimSpace(user.Email) != "" {
		claims["email"] = user.Email
		claims["email_verified"] = true
	}

	includeRoles := hasScope(scopeStr, "roles") || hasScope(scopeStr, "groups")
	if includeRoles {
		roleCodes := make([]string, 0, len(user.Roles))
		for _, r := range user.Roles {
			roleCodes = append(roleCodes, r.Code)
		}
		claims["roles"] = roleCodes
		claims["groups"] = roleCodes
	}
	if app != nil && (includeRoles || hasScope(scopeStr, "profile")) {
		claims["app_code"] = app.Code
		if appRole != "" {
			claims["app_role"] = appRole
		}
	}
	return claims
}

func (s *Service) mintOIDCTokenSet(
	ctx context.Context,
	client *model.OAuthClient,
	userID uuid.UUID,
	scopeStr, nonce string,
	authTime time.Time,
	ip, ua string,
) (*OAuthTokenResponse, error) {
	user, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("%w: user not found", ErrOAuthInvalidGrant)
	}
	if user.Status != model.UserStatusActive {
		return nil, fmt.Errorf("%w: user is disabled", ErrOAuthInvalidGrant)
	}

	app, appRole, allowed, err := s.ResolveUserOIDCAppAccess(ctx, user, client)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, fmt.Errorf("%w: user does not have access to this application", ErrOAuthInvalidGrant)
	}

	kp, _, _, _, err := s.loadOIDCKeys(ctx, false)
	if err != nil {
		return nil, fmt.Errorf("load OIDC signing key: %w", err)
	}

	now := time.Now()
	if authTime.IsZero() {
		authTime = now
	}

	accessTTL := time.Duration(client.AccessTokenTTLSeconds) * time.Second
	if accessTTL <= 0 {
		accessTTL = time.Duration(defaultOIDCAccessTokenTTL) * time.Second
	}
	idTTL := time.Duration(client.IDTokenTTLSeconds) * time.Second
	if idTTL <= 0 {
		idTTL = time.Duration(defaultOIDCIDTokenTTL) * time.Second
	}
	refreshTTL := time.Duration(client.RefreshTokenTTLSeconds) * time.Second
	if refreshTTL <= 0 {
		refreshTTL = time.Duration(defaultOIDCRefreshTokenTTL) * time.Second
	}

	// Build RS256-signed JWT access_token and persist its hash for instant revocation & UserInfo verification.
	jti := uuid.NewString()
	accessClaims := map[string]any{
		"iss":       s.cfg.PublicURL,
		"sub":       user.ID.String(),
		"aud":       client.ClientID,
		"client_id": client.ClientID,
		"jti":       jti,
		"iat":       now.Unix(),
		"exp":       now.Add(accessTTL).Unix(),
		"scope":     scopeStr,
	}
	if hasScope(scopeStr, "profile") {
		accessClaims["preferred_username"] = user.Username
	}
	if hasScope(scopeStr, "roles") || hasScope(scopeStr, "groups") {
		roleCodes := make([]string, 0, len(user.Roles))
		for _, r := range user.Roles {
			roleCodes = append(roleCodes, r.Code)
		}
		accessClaims["roles"] = roleCodes
		accessClaims["groups"] = roleCodes
	}
	if app != nil {
		accessClaims["app_code"] = app.Code
		if appRole != "" {
			accessClaims["app_role"] = appRole
		}
	}

	rawAccessToken, err := security.SignJWT(kp, accessClaims)
	if err != nil {
		return nil, fmt.Errorf("sign OIDC access token: %w", err)
	}

	atRec := &model.OIDCAccessToken{
		TokenHash: security.HashToken(rawAccessToken),
		ClientID:  client.ClientID,
		UserID:    user.ID,
		Scope:     scopeStr,
		ExpiresAt: now.Add(accessTTL),
	}
	if err := s.repo.CreateOIDCAccessToken(ctx, atRec); err != nil {
		return nil, err
	}

	// Build RS256-signed OIDC ID Token when `openid` scope is present.
	var idToken string
	if hasScope(scopeStr, "openid") {
		idClaims := buildOIDCUserClaims(user, scopeStr, app, appRole)
		idClaims["iss"] = s.cfg.PublicURL
		idClaims["aud"] = client.ClientID
		idClaims["iat"] = now.Unix()
		idClaims["exp"] = now.Add(idTTL).Unix()
		idClaims["auth_time"] = authTime.Unix()
		idClaims["at_hash"] = security.ComputeAtHash(rawAccessToken)
		if nonce != "" {
			idClaims["nonce"] = nonce
		}
		idToken, err = security.SignJWT(kp, idClaims)
		if err != nil {
			return nil, fmt.Errorf("sign OIDC id_token: %w", err)
		}
	}

	// Issue rotating refresh_token when offline_access scope is granted and client supports refresh_token.
	var rawRefresh string
	if hasScope(scopeStr, "offline_access") && hasGrantType(client, "refresh_token") {
		rawRefresh, err = security.GeneratePrefixedToken("vrt_", 24)
		if err != nil {
			return nil, err
		}
		rtRec := &model.OAuthRefreshToken{
			TokenHash: security.HashToken(rawRefresh),
			ClientID:  client.ClientID,
			UserID:    user.ID,
			MaxRole:   appRole,
			Scope:     scopeStr,
			AuthTime:  authTime,
			ExpiresAt: now.Add(refreshTTL),
		}
		if err := s.repo.CreateOAuthRefreshToken(ctx, rtRec); err != nil {
			return nil, err
		}
	}

	s.recordAudit(ctx, &user.ID, user.Username, "oidc.token_issue", "oauth_client", client.ClientID, ip, ua, map[string]any{
		"client_name": client.ClientName,
		"scope":       scopeStr,
		"app_code":    client.AppCode,
		"app_role":    appRole,
	})

	return &OAuthTokenResponse{
		AccessToken:  rawAccessToken,
		TokenType:    "Bearer",
		ExpiresIn:    int64(accessTTL.Seconds()),
		RefreshToken: rawRefresh,
		IDToken:      idToken,
		Scope:        scopeStr,
	}, nil
}

// GetOIDCUserInfo validates an OIDC Bearer access token and returns standard UserInfo claims.
func (s *Service) GetOIDCUserInfo(ctx context.Context, rawAccessToken string) (map[string]any, error) {
	rawAccessToken = strings.TrimSpace(rawAccessToken)
	if rawAccessToken == "" {
		return nil, ErrOIDCInvalidToken
	}

	_, pubKeys, _, _, err := s.loadOIDCKeys(ctx, false)
	if err != nil {
		return nil, err
	}
	claims, err := security.VerifyJWT(rawAccessToken, pubKeys, false)
	if errors.Is(err, security.ErrUnknownSigningKey) {
		// Retry once after refreshing keys from DB in case another replica rotated keys.
		_, pubKeys, _, _, err = s.loadOIDCKeys(ctx, true)
		if err != nil {
			return nil, err
		}
		claims, err = security.VerifyJWT(rawAccessToken, pubKeys, false)
	}
	if err != nil {
		return nil, ErrOIDCInvalidToken
	}
	if iss, _ := claims["iss"].(string); iss != s.cfg.PublicURL {
		return nil, ErrOIDCInvalidToken
	}

	twu, err := s.repo.GetActiveOIDCAccessTokenWithUser(ctx, security.HashToken(rawAccessToken))
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, ErrOIDCInvalidToken
		}
		return nil, err
	}
	if twu.User.Status != model.UserStatusActive {
		return nil, ErrOIDCInvalidToken
	}

	client, err := s.repo.GetOAuthClient(ctx, twu.Token.ClientID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, ErrOIDCInvalidToken
		}
		return nil, err
	}
	if !client.Enabled {
		return nil, ErrOIDCInvalidToken
	}

	app, appRole, allowed, err := s.ResolveUserOIDCAppAccess(ctx, &twu.User, client)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, ErrOIDCInvalidToken
	}

	return buildOIDCUserClaims(&twu.User, twu.Token.Scope, app, appRole), nil
}

// RevokeOAuthToken implements RFC 7009 token revocation for OIDC access/refresh tokens and MCP tokens.
func (s *Service) RevokeOAuthToken(ctx context.Context, clientID, clientSecret, rawToken, tokenTypeHint string) error {
	rawToken = strings.TrimSpace(rawToken)
	clientID = strings.TrimSpace(clientID)

	if clientID != "" {
		if _, err := s.authenticateOAuthClient(ctx, clientID, clientSecret); err != nil {
			return err
		}
	}
	if rawToken == "" {
		return nil
	}

	hash := security.HashToken(rawToken)
	switch tokenTypeHint {
	case "access_token":
		_ = s.repo.RevokeOIDCAccessTokenByHash(ctx, hash, clientID)
		if strings.HasPrefix(rawToken, "vmcp_") {
			_, _ = s.repo.RevokeMCPTokenByHash(ctx, hash)
		}
	case "refresh_token":
		_ = s.repo.RevokeOAuthRefreshTokenByHash(ctx, hash, clientID)
	default:
		_ = s.repo.RevokeOIDCAccessTokenByHash(ctx, hash, clientID)
		_ = s.repo.RevokeOAuthRefreshTokenByHash(ctx, hash, clientID)
		if strings.HasPrefix(rawToken, "vmcp_") {
			_, _ = s.repo.RevokeMCPTokenByHash(ctx, hash)
		}
	}
	return nil
}

// ResolveOIDCLogoutRedirect validates post_logout_redirect_uri against the client identified by id_token_hint or client_id.
// Returns an empty string if no registered post_logout_redirect_uri matches (caller falls back to /login).
func (s *Service) ResolveOIDCLogoutRedirect(ctx context.Context, idTokenHint, clientID, postLogoutURI, state string) string {
	postLogoutURI = strings.TrimSpace(postLogoutURI)
	if postLogoutURI == "" {
		return ""
	}
	targetClientID := strings.TrimSpace(clientID)
	if idTokenHint = strings.TrimSpace(idTokenHint); idTokenHint != "" {
		if _, pubKeys, _, _, err := s.loadOIDCKeys(ctx, false); err == nil {
			if claims, err := security.VerifyJWT(idTokenHint, pubKeys, true); err == nil {
				if aud, ok := claims["aud"].(string); ok && aud != "" {
					targetClientID = aud
				}
			}
		}
	}
	if targetClientID == "" {
		return ""
	}

	client, err := s.repo.GetOAuthClient(ctx, targetClientID)
	if err != nil {
		return ""
	}
	matched := false
	for _, allowed := range client.PostLogoutRedirectURIs {
		if allowed == postLogoutURI {
			matched = true
			break
		}
	}
	if !matched {
		return ""
	}

	u, err := url.Parse(postLogoutURI)
	if err != nil {
		return ""
	}
	if strings.TrimSpace(state) != "" {
		q := u.Query()
		q.Set("state", state)
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// ParseMaxAge parses an optional OIDC max_age query parameter into seconds.
func ParseMaxAge(raw string) (int64, bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false, nil
	}
	sec, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || sec < 0 {
		return 0, false, fmt.Errorf("%w: invalid max_age", ErrOAuthInvalidReq)
	}
	return sec, true, nil
}

// ---------- Unified App OIDC Lifecycle ----------

func normalizeAppOIDCInput(appCode string, in *AppOIDCInput) error {
	if in == nil {
		return nil
	}
	in.ClientID = strings.TrimSpace(in.ClientID)
	if in.ClientID == "" {
		in.ClientID = appCode
	}
	if !clientIDRe.MatchString(in.ClientID) {
		return validationErr("OIDC Client ID 须为 2-64 位字母、数字或 ._-")
	}

	if len(in.RedirectURIs) == 0 {
		return validationErr("启用 OIDC 时至少需要配置一个回调地址（Redirect URI）")
	}
	if len(in.RedirectURIs) > 20 {
		return validationErr("回调地址数量不能超过 20 个")
	}
	cleanRedirects := make([]string, 0, len(in.RedirectURIs))
	seen := make(map[string]struct{}, len(in.RedirectURIs))
	for _, raw := range in.RedirectURIs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if !isAllowedOAuthRedirectURI(raw) {
			return validationErr("无效的回调地址: %s（仅支持 https://、http://localhost/127.0.0.1 或自定义原生协议）", raw)
		}
		if _, dup := seen[raw]; !dup {
			seen[raw] = struct{}{}
			cleanRedirects = append(cleanRedirects, raw)
		}
	}
	if len(cleanRedirects) == 0 {
		return validationErr("启用 OIDC 时至少需要配置一个有效的回调地址（Redirect URI）")
	}
	in.RedirectURIs = cleanRedirects

	cleanLogout := make([]string, 0, len(in.PostLogoutRedirectURIs))
	seenLogout := make(map[string]struct{}, len(in.PostLogoutRedirectURIs))
	for _, raw := range in.PostLogoutRedirectURIs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if !isAllowedOAuthRedirectURI(raw) {
			return validationErr("无效的登出回调地址: %s", raw)
		}
		if _, dup := seenLogout[raw]; !dup {
			seenLogout[raw] = struct{}{}
			cleanLogout = append(cleanLogout, raw)
		}
	}
	in.PostLogoutRedirectURIs = cleanLogout

	authMethod := strings.TrimSpace(in.TokenEndpointAuthMethod)
	if authMethod == "" {
		authMethod = model.OAuthAuthMethodClientSecretBasic
	}
	switch authMethod {
	case model.OAuthAuthMethodClientSecretBasic, model.OAuthAuthMethodClientSecretPost, model.OAuthAuthMethodNone:
		in.TokenEndpointAuthMethod = authMethod
	default:
		return validationErr("无效的 OIDC 认证方式: %s", authMethod)
	}
	if in.TokenEndpointAuthMethod == model.OAuthAuthMethodNone {
		in.RequirePKCE = true
	}

	if len(in.AllowedScopes) == 0 {
		in.AllowedScopes = []string{"openid", "profile", "email", "roles", "groups", "offline_access"}
	} else {
		cleanScopes := make([]string, 0, len(in.AllowedScopes))
		seenSc := make(map[string]struct{}, len(in.AllowedScopes))
		for _, sc := range in.AllowedScopes {
			sc = strings.TrimSpace(sc)
			if sc == "" {
				continue
			}
			if _, dup := seenSc[sc]; !dup {
				seenSc[sc] = struct{}{}
				cleanScopes = append(cleanScopes, sc)
			}
		}
		if len(cleanScopes) == 0 {
			return validationErr("至少需要允许一个 OIDC Scope")
		}
		in.AllowedScopes = cleanScopes
	}

	if len(in.GrantTypes) == 0 {
		in.GrantTypes = []string{"authorization_code", "refresh_token"}
	} else {
		cleanGrants := make([]string, 0, len(in.GrantTypes))
		for _, g := range in.GrantTypes {
			g = strings.TrimSpace(g)
			if g == "authorization_code" || g == "refresh_token" {
				cleanGrants = append(cleanGrants, g)
			}
		}
		if len(cleanGrants) == 0 {
			return validationErr("至少需要启用 authorization_code 授权模式")
		}
		in.GrantTypes = cleanGrants
	}

	if in.IDTokenTTLSeconds <= 0 {
		in.IDTokenTTLSeconds = defaultOIDCIDTokenTTL
	}
	if in.IDTokenTTLSeconds < 60 || in.IDTokenTTLSeconds > 86400*7 {
		return validationErr("ID Token 有效期需在 60 秒至 7 天之间")
	}
	if in.AccessTokenTTLSeconds <= 0 {
		in.AccessTokenTTLSeconds = defaultOIDCAccessTokenTTL
	}
	if in.AccessTokenTTLSeconds < 60 || in.AccessTokenTTLSeconds > 86400*7 {
		return validationErr("Access Token 有效期需在 60 秒至 7 天之间")
	}
	if in.RefreshTokenTTLSeconds <= 0 {
		in.RefreshTokenTTLSeconds = defaultOIDCRefreshTokenTTL
	}
	if in.RefreshTokenTTLSeconds < 300 || in.RefreshTokenTTLSeconds > 86400*365 {
		return validationErr("Refresh Token 有效期需在 300 秒至 365 天之间")
	}

	return nil
}

// upsertAppOIDCClient creates or updates the 1:1 OIDC client bound to an App.
// Returns a newly generated plaintext client_secret only when freshly generated.
func (s *Service) upsertAppOIDCClient(ctx context.Context, app *model.App, in *AppOIDCInput) (string, error) {
	existing, err := s.repo.GetOIDCClientByAppID(ctx, app.ID)
	if err != nil && !errors.Is(err, repository.ErrNotFound) {
		return "", err
	}

	if existing == nil {
		var rawSecret, secretHash, secretPrefix string
		if in.TokenEndpointAuthMethod != model.OAuthAuthMethodNone {
			rawSecret, err = security.GeneratePrefixedToken("vcs_", 24)
			if err != nil {
				return "", err
			}
			secretHash = security.HashToken(rawSecret)
			secretPrefix = rawSecret[:12]
		}
		appID := app.ID
		c := &model.OAuthClient{
			ClientID:                in.ClientID,
			ClientType:              model.OAuthClientTypeOIDC,
			ClientName:              app.Name,
			ClientSecretHash:        secretHash,
			ClientSecretPrefix:      secretPrefix,
			AppID:                   &appID,
			RedirectURIs:            in.RedirectURIs,
			PostLogoutRedirectURIs:  in.PostLogoutRedirectURIs,
			AllowedScopes:           in.AllowedScopes,
			GrantTypes:              in.GrantTypes,
			TokenEndpointAuthMethod: in.TokenEndpointAuthMethod,
			RequirePKCE:             in.RequirePKCE,
			SkipConsent:             in.SkipConsent,
			Enabled:                 app.Enabled,
			IDTokenTTLSeconds:       in.IDTokenTTLSeconds,
			AccessTokenTTLSeconds:   in.AccessTokenTTLSeconds,
			RefreshTokenTTLSeconds:  in.RefreshTokenTTLSeconds,
		}
		if err := s.repo.CreateOAuthClient(ctx, c); err != nil {
			return "", err
		}
		return rawSecret, nil
	}

	var generatedSecret string
	secretHash := existing.ClientSecretHash
	secretPrefix := existing.ClientSecretPrefix
	if in.TokenEndpointAuthMethod == model.OAuthAuthMethodNone {
		secretHash = ""
		secretPrefix = ""
	} else if secretHash == "" {
		generatedSecret, err = security.GeneratePrefixedToken("vcs_", 24)
		if err != nil {
			return "", err
		}
		secretHash = security.HashToken(generatedSecret)
		secretPrefix = generatedSecret[:12]
	}

	existing.ClientName = app.Name
	existing.RedirectURIs = in.RedirectURIs
	existing.PostLogoutRedirectURIs = in.PostLogoutRedirectURIs
	existing.AllowedScopes = in.AllowedScopes
	existing.GrantTypes = in.GrantTypes
	existing.TokenEndpointAuthMethod = in.TokenEndpointAuthMethod
	existing.RequirePKCE = in.RequirePKCE
	existing.SkipConsent = in.SkipConsent
	existing.Enabled = app.Enabled
	existing.IDTokenTTLSeconds = in.IDTokenTTLSeconds
	existing.AccessTokenTTLSeconds = in.AccessTokenTTLSeconds
	existing.RefreshTokenTTLSeconds = in.RefreshTokenTTLSeconds
	existing.ClientSecretHash = secretHash
	existing.ClientSecretPrefix = secretPrefix

	if err := s.repo.UpdateOAuthClient(ctx, existing); err != nil {
		return "", err
	}
	return generatedSecret, nil
}

func (s *Service) syncAppOIDCClientMetadata(ctx context.Context, app *model.App) error {
	existing, err := s.repo.GetOIDCClientByAppID(ctx, app.ID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil
		}
		return err
	}
	existing.ClientName = app.Name
	existing.Enabled = app.Enabled
	return s.repo.UpdateOAuthClient(ctx, existing)
}

// AdminRotateAppOIDCSecret rotates the OIDC Client Secret for an App with OIDC enabled.
func (s *Service) AdminRotateAppOIDCSecret(ctx context.Context, actor *model.User, appID uuid.UUID, ip, ua string) (*model.App, error) {
	app, err := s.repo.GetAppByID(ctx, appID)
	if err != nil {
		return nil, err
	}
	existing, err := s.repo.GetOIDCClientByAppID(ctx, appID)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, validationErr("该应用尚未启用 OIDC")
		}
		return nil, err
	}
	if !existing.IsConfidential() {
		return nil, validationErr("公开客户端（none）不使用 Client Secret")
	}

	rawSecret, err := security.GeneratePrefixedToken("vcs_", 24)
	if err != nil {
		return nil, err
	}
	if err := s.repo.UpdateOAuthClientSecret(ctx, existing.ClientID, security.HashToken(rawSecret), rawSecret[:12]); err != nil {
		return nil, err
	}

	if loaded, err := s.repo.GetAppByID(ctx, app.ID); err == nil {
		app = loaded
	}
	app.OIDCClientSecret = rawSecret

	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "app.oidc_rotate_secret", "app", app.ID.String(), ip, ua, map[string]any{
		"code":      app.Code,
		"client_id": existing.ClientID,
	})
	return app, nil
}
