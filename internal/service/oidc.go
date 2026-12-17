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
	ErrOIDCInvalidToken         = errors.New("invalid_token")
	ErrOIDCInsufficientScope    = errors.New("insufficient_scope")
	ErrOAuthInvalidScope        = errors.New("invalid_scope")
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
	Primary   bool      `json:"primary"`
	Encrypted bool      `json:"encrypted"`
	CreatedAt time.Time `json:"created_at"`
}

type OIDCProviderInfo struct {
	Issuer                string                  `json:"issuer"`
	DiscoveryURL          string                  `json:"discovery_url"`
	AuthorizationEndpoint string                  `json:"authorization_endpoint"`
	TokenEndpoint         string                  `json:"token_endpoint"`
	UserInfoEndpoint      string                  `json:"userinfo_endpoint"`
	JWKSURI               string                  `json:"jwks_uri"`
	RegistrationEndpoint  string                  `json:"registration_endpoint"`
	RevocationEndpoint    string                  `json:"revocation_endpoint"`
	EndSessionEndpoint    string                  `json:"end_session_endpoint"`
	ScopesSupported       []string                `json:"scopes_supported"`
	SigningKeys           []OIDCSigningKeySummary `json:"signing_keys"`
	// KeyRotationSupported is false when the signing key is pinned via VOUCH_OIDC_SIGNING_KEY_PEM/FILE.
	KeyRotationSupported bool `json:"key_rotation_supported"`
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
			Primary:   true,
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
			rec, err := s.newSigningKeyRecord()
			if err != nil {
				return nil, nil, nil, nil, err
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
			plainPEM, err := security.OpenPrivateKeyPEM(rec.PrivateKeyPEM, s.keyEncryptionKey())
			if err != nil {
				s.logger.Error("skip undecryptable OIDC signing key in database", "kid", rec.KID, "err", err)
				continue
			}
			kp, err := security.ParseRSAPrivateKeyPEM(plainPEM)
			if err != nil {
				s.logger.Error("skip invalid OIDC signing key in database", "kid", rec.KID, "err", err)
				continue
			}
			encrypted := security.IsEncryptedPEM(rec.PrivateKeyPEM)
			// Opportunistically seal legacy plaintext keys once a KEK is configured.
			if !encrypted {
				if kek := s.keyEncryptionKey(); len(kek) > 0 {
					if sealed, sealErr := security.SealPrivateKeyPEM(plainPEM, kek); sealErr == nil {
						if upErr := s.repo.UpdateOIDCSigningKeyPrivatePEM(ctx, rec.KID, sealed); upErr == nil {
							encrypted = true
							s.logger.Info("encrypted OIDC signing key at rest", "kid", rec.KID)
						} else {
							s.logger.Error("failed to persist encrypted OIDC signing key", "kid", rec.KID, "err", upErr)
						}
					}
				}
			}
			kp.KID = rec.KID
			isPrimary := false
			if primary == nil {
				primary = kp
				isPrimary = true
			}
			pubMap[kp.KID] = kp.PublicKey
			jwks = append(jwks, security.PublicJWK(kp.KID, kp.PublicKey))
			meta = append(meta, OIDCSigningKeySummary{
				KID:       kp.KID,
				Algorithm: rec.Algorithm,
				Source:    "database",
				Primary:   isPrimary,
				Encrypted: encrypted,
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

func (s *Service) keyEncryptionKey() []byte {
	if s.cfg == nil {
		return nil
	}
	return security.DeriveKeyEncryptionKey(s.cfg.OIDCKeyEncryptionKey)
}

func (s *Service) hasConfiguredSigningKey() bool {
	return s.cfg != nil && (s.cfg.OIDCSigningKeyPEM != "" || s.cfg.OIDCSigningKeyFile != "")
}

// newSigningKeyRecord generates a fresh RSA-2048 keypair, sealing the private key when a KEK is configured.
func (s *Service) newSigningKeyRecord() (*model.OIDCSigningKey, error) {
	generated, err := security.GenerateRSASigningKey()
	if err != nil {
		return nil, err
	}
	privPEM, err := security.SealPrivateKeyPEM(generated.PrivateKeyPEM, s.keyEncryptionKey())
	if err != nil {
		return nil, fmt.Errorf("encrypt OIDC signing key: %w", err)
	}
	return &model.OIDCSigningKey{
		KID:           generated.KID,
		Algorithm:     generated.Algorithm,
		PrivateKeyPEM: privPEM,
		PublicKeyPEM:  generated.PublicKeyPEM,
		IsActive:      true,
	}, nil
}

// RotateOIDCSigningKey generates a new primary signing key. Previous keys stay published in the JWKS
// so that already-issued tokens remain verifiable until they are explicitly retired.
func (s *Service) RotateOIDCSigningKey(ctx context.Context, actor *model.User, ip, ua string) (*OIDCProviderInfo, error) {
	if s.hasConfiguredSigningKey() {
		return nil, validationErr("签名密钥由 VOUCH_OIDC_SIGNING_KEY_PEM / VOUCH_OIDC_SIGNING_KEY_FILE 固定配置，请通过替换配置轮换")
	}
	rec, err := s.newSigningKeyRecord()
	if err != nil {
		return nil, err
	}
	if err := s.repo.CreateOIDCSigningKey(ctx, rec); err != nil {
		return nil, err
	}
	if _, _, _, _, err := s.loadOIDCKeys(ctx, true); err != nil {
		return nil, err
	}
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "oidc.key_rotate", "oidc_signing_key", rec.KID, ip, ua, nil)
	return s.GetOIDCProviderInfo(ctx)
}

// RetireOIDCSigningKey removes a non-primary signing key from the JWKS.
func (s *Service) RetireOIDCSigningKey(ctx context.Context, actor *model.User, kid, ip, ua string) (*OIDCProviderInfo, error) {
	kid = strings.TrimSpace(kid)
	primary, _, _, _, err := s.loadOIDCKeys(ctx, true)
	if err != nil {
		return nil, err
	}
	if primary != nil && primary.KID == kid {
		return nil, validationErr("不能停用当前主签名密钥，请先轮换生成新密钥")
	}
	if err := s.repo.RetireOIDCSigningKey(ctx, kid); err != nil {
		return nil, err
	}
	if _, _, _, _, err := s.loadOIDCKeys(ctx, true); err != nil {
		return nil, err
	}
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "oidc.key_retire", "oidc_signing_key", kid, ip, ua, nil)
	return s.GetOIDCProviderInfo(ctx)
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
		RegistrationEndpoint:  pub + "/oauth/register",
		RevocationEndpoint:    pub + "/oauth/revoke",
		EndSessionEndpoint:    pub + "/oauth/logout",
		ScopesSupported:       append([]string(nil), standardOIDCScopes...),
		SigningKeys:           meta,
		KeyRotationSupported:  !s.hasConfiguredSigningKey() && s.repo != nil,
	}, nil
}

// ResolveUserAppAccess checks whether a user is allowed to access a specific Vouch App
// (enforcing enabled status, access_mode, direct grants, role grants, and super_admin).
func (s *Service) ResolveUserAppAccess(ctx context.Context, user *model.User, app *model.App) (string, bool, error) {
	if app == nil {
		return "", true, nil
	}
	if !app.Enabled {
		return "", false, nil
	}
	if user == nil || user.Status != model.UserStatusActive {
		return "", false, nil
	}
	role, err := s.resolveUserRoleForApp(ctx, user, app)
	if err != nil {
		return "", false, err
	}
	if role == "" && app.AccessMode == model.AccessModePublic {
		if app.DefaultRole != "" {
			role = app.DefaultRole
		} else {
			role = "user"
		}
	}
	if role == "" {
		return "", false, nil
	}
	return role, true, nil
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
			return nil, "", false, nil
		}
		return nil, "", false, err
	}
	role, allowed, err := s.ResolveUserAppAccess(ctx, user, app)
	if err != nil {
		return app, "", false, err
	}
	return app, role, allowed, nil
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

// buildOIDCUserClaims builds the standard + Vouch-specific user claims released for the granted scopes.
// emailVerified reflects whether the operator vouches for the email address (Vouch has no verification flow).
func buildOIDCUserClaims(user *model.User, scopeStr string, app *model.App, appRole string, emailVerified bool) map[string]any {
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
		claims["email_verified"] = emailVerified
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

// buildAccessTokenClaims builds RFC 9068 `at+jwt` JWT Access Token claims for OIDC clients and external MCP Resource Servers.
func buildAccessTokenClaims(
	issuer, clientID, resource, scopeStr, jti string,
	user *model.User,
	app *model.App,
	appRole string,
	now, authTime time.Time,
	accessTTL time.Duration,
	emailVerified, isExternalMCPResource bool,
) map[string]any {
	aud := clientID
	if resource != "" {
		aud = resource
	}
	claims := map[string]any{
		"iss":       issuer,
		"sub":       user.ID.String(),
		"aud":       aud,
		"client_id": clientID,
		"jti":       jti,
		"iat":       now.Unix(),
		"exp":       now.Add(accessTTL).Unix(),
		"auth_time": authTime.Unix(),
		"scope":     scopeStr,
	}
	if hasScope(scopeStr, "profile") || isExternalMCPResource {
		claims["preferred_username"] = user.Username
		name := strings.TrimSpace(user.DisplayName)
		if name == "" {
			name = user.Username
		}
		claims["name"] = name
	}
	if hasScope(scopeStr, "email") && strings.TrimSpace(user.Email) != "" {
		claims["email"] = user.Email
		claims["email_verified"] = emailVerified
	}
	if hasScope(scopeStr, "roles") || hasScope(scopeStr, "groups") || isExternalMCPResource {
		roleCodes := make([]string, 0, len(user.Roles))
		for _, r := range user.Roles {
			roleCodes = append(roleCodes, r.Code)
		}
		claims["roles"] = roleCodes
		claims["groups"] = roleCodes
	}
	if app != nil {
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
	targetApp *model.App,
	resource string,
	userID uuid.UUID,
	scopeStr, refreshScope, nonce string,
	authTime time.Time,
	grantID uuid.UUID,
	ip, ua string,
) (*OAuthTokenResponse, error) {
	user, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("%w: user not found", ErrOAuthInvalidGrant)
	}
	if user.Status != model.UserStatusActive {
		return nil, fmt.Errorf("%w: user is disabled", ErrOAuthInvalidGrant)
	}

	var (
		app     *model.App
		appRole string
		allowed bool
	)
	if targetApp != nil {
		app = targetApp
		appRole, allowed, err = s.ResolveUserAppAccess(ctx, user, targetApp)
	} else {
		app, appRole, allowed, err = s.ResolveUserOIDCAppAccess(ctx, user, client)
	}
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

	isExternalMCPResource := client.ClientType == model.OAuthClientTypeMCP && resource != ""

	accessTTL := time.Duration(client.AccessTokenTTLSeconds) * time.Second
	idTTL := time.Duration(client.IDTokenTTLSeconds) * time.Second
	refreshTTL := time.Duration(client.RefreshTokenTTLSeconds) * time.Second
	if isExternalMCPResource && app != nil && app.OIDC != nil {
		if app.OIDC.AccessTokenTTLSeconds > 0 {
			accessTTL = time.Duration(app.OIDC.AccessTokenTTLSeconds) * time.Second
		}
		if app.OIDC.IDTokenTTLSeconds > 0 {
			idTTL = time.Duration(app.OIDC.IDTokenTTLSeconds) * time.Second
		}
		if app.OIDC.RefreshTokenTTLSeconds > 0 {
			refreshTTL = time.Duration(app.OIDC.RefreshTokenTTLSeconds) * time.Second
		}
	}
	if accessTTL <= 0 {
		accessTTL = time.Duration(defaultOIDCAccessTokenTTL) * time.Second
	}
	if idTTL <= 0 {
		idTTL = time.Duration(defaultOIDCIDTokenTTL) * time.Second
	}
	if refreshTTL <= 0 {
		refreshTTL = time.Duration(defaultOIDCRefreshTokenTTL) * time.Second
	}

	// Build RS256-signed RFC 9068 `at+jwt` access_token and persist its hash for instant revocation & UserInfo verification.
	jti := uuid.NewString()
	accessClaims := buildAccessTokenClaims(
		s.cfg.PublicURL, client.ClientID, resource, scopeStr, jti,
		user, app, appRole, now, authTime, accessTTL,
		s.emailVerified(), isExternalMCPResource,
	)

	// RFC 9068: typ "at+jwt" prevents access tokens from being mistaken for ID Tokens.
	rawAccessToken, err := security.SignJWTWithType(kp, security.JWTTypeAccessToken, accessClaims)
	if err != nil {
		return nil, fmt.Errorf("sign OIDC access token: %w", err)
	}

	atRec := &model.OIDCAccessToken{
		TokenHash: security.HashToken(rawAccessToken),
		ClientID:  client.ClientID,
		UserID:    user.ID,
		GrantID:   &grantID,
		Scope:     scopeStr,
		Resource:  resource,
		ExpiresAt: now.Add(accessTTL),
	}
	if err := s.repo.CreateOIDCAccessToken(ctx, atRec); err != nil {
		return nil, err
	}

	// Build RS256-signed OIDC ID Token when `openid` scope is present.
	var idToken string
	if hasScope(scopeStr, "openid") {
		idClaims := buildOIDCUserClaims(user, scopeStr, app, appRole, s.emailVerified())
		idClaims["iss"] = s.cfg.PublicURL
		idClaims["aud"] = client.ClientID
		idClaims["iat"] = now.Unix()
		idClaims["exp"] = now.Add(idTTL).Unix()
		idClaims["auth_time"] = authTime.Unix()
		idClaims["acr"] = "1"
		idClaims["amr"] = []string{"pwd"}
		idClaims["at_hash"] = security.ComputeAtHash(rawAccessToken)
		if nonce != "" {
			idClaims["nonce"] = nonce
		}
		idToken, err = security.SignJWT(kp, idClaims)
		if err != nil {
			return nil, fmt.Errorf("sign OIDC id_token: %w", err)
		}
	}

	// Issue rotating refresh_token:
	// - Traditional OIDC clients require `offline_access` scope + `refresh_token` grant type.
	// - External MCP DCR clients always receive a rotating refresh_token (when refresh_token grant is enabled)
	//   so IDE/CLI MCP clients stay seamlessly authenticated without frequent browser re-logins.
	var rawRefresh string
	// The rotated refresh token keeps the originally granted scope (RFC 6749 Section 6).
	if refreshScope == "" {
		refreshScope = scopeStr
	}
	if hasGrantType(client, "refresh_token") && (hasScope(refreshScope, "offline_access") || isExternalMCPResource) {
		rawRefresh, err = security.GeneratePrefixedToken("vrt_", 24)
		if err != nil {
			return nil, err
		}
		rtRec := &model.OAuthRefreshToken{
			TokenHash: security.HashToken(rawRefresh),
			ClientID:  client.ClientID,
			UserID:    user.ID,
			GrantID:   &grantID,
			MaxRole:   appRole,
			Scope:     refreshScope,
			AuthTime:  authTime,
			Resource:  resource,
			ExpiresAt: now.Add(refreshTTL),
		}
		if err := s.repo.CreateOAuthRefreshToken(ctx, rtRec); err != nil {
			return nil, err
		}
	}

	appCode := client.AppCode
	if app != nil {
		appCode = app.Code
	}
	auditAction := "oidc.token_issue"
	auditMeta := map[string]any{
		"client_name": client.ClientName,
		"scope":       scopeStr,
		"app_code":    appCode,
		"app_role":    appRole,
	}
	if resource != "" {
		auditMeta["resource"] = resource
	}
	if isExternalMCPResource {
		auditAction = "oauth.resource_token_issue"
	}
	s.recordAudit(ctx, &user.ID, user.Username, auditAction, "oauth_client", client.ClientID, ip, ua, auditMeta)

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
	claims, typ, err := security.VerifyJWTWithType(rawAccessToken, pubKeys, false)
	if errors.Is(err, security.ErrUnknownSigningKey) {
		// Retry once after refreshing keys from DB in case another replica rotated keys.
		_, pubKeys, _, _, err = s.loadOIDCKeys(ctx, true)
		if err != nil {
			return nil, err
		}
		claims, typ, err = security.VerifyJWTWithType(rawAccessToken, pubKeys, false)
	}
	if err != nil {
		return nil, ErrOIDCInvalidToken
	}
	if typ != security.JWTTypeAccessToken {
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
	// OIDC Core 5.3: the UserInfo endpoint serves access tokens obtained through an OpenID Connect request.
	if !hasScope(twu.Token.Scope, "openid") {
		return nil, ErrOIDCInsufficientScope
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

	var (
		app     *model.App
		appRole string
		allowed bool
	)
	if twu.Token.Resource != "" {
		app, err = s.repo.GetAppByResourceURI(ctx, twu.Token.Resource)
		if err != nil {
			if errors.Is(err, repository.ErrNotFound) {
				return nil, ErrOIDCInvalidToken
			}
			return nil, err
		}
		appRole, allowed, err = s.ResolveUserAppAccess(ctx, &twu.User, app)
	} else {
		app, appRole, allowed, err = s.ResolveUserOIDCAppAccess(ctx, &twu.User, client)
	}
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, ErrOIDCInvalidToken
	}

	return buildOIDCUserClaims(&twu.User, twu.Token.Scope, app, appRole, s.emailVerified()), nil
}

func (s *Service) emailVerified() bool {
	return s.cfg != nil && s.cfg.OIDCEmailVerified
}

// RevokeOAuthToken implements RFC 7009 token revocation for OIDC access/refresh tokens and MCP tokens.
// The client MUST authenticate (confidential clients) or identify itself via client_id (public clients).
// Revoking a refresh token also revokes every access token issued from the same grant (RFC 7009 2.1).
func (s *Service) RevokeOAuthToken(ctx context.Context, creds ClientCredentials, rawToken, tokenTypeHint string) error {
	client, err := s.authenticateOAuthClient(ctx, creds)
	if err != nil {
		return err
	}
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return fmt.Errorf("%w: missing token", ErrOAuthInvalidReq)
	}
	clientID := client.ClientID
	hash := security.HashToken(rawToken)

	revokeRefresh := func() error {
		rt, err := s.repo.GetOAuthRefreshTokenByHash(ctx, hash)
		if err != nil {
			if errors.Is(err, repository.ErrNotFound) {
				return nil
			}
			return err
		}
		if rt.ClientID != clientID {
			return nil // token belongs to another client: ignore silently (RFC 7009 2.2)
		}
		grantID := rt.ID
		if rt.GrantID != nil {
			grantID = *rt.GrantID
		}
		if err := s.repo.RevokeOAuthRefreshTokenByHash(ctx, hash, clientID); err != nil {
			return err
		}
		return s.repo.RevokeOAuthGrant(ctx, grantID)
	}
	revokeAccess := func() error {
		if err := s.repo.RevokeOIDCAccessTokenByHash(ctx, hash, clientID); err != nil {
			return err
		}
		if strings.HasPrefix(rawToken, "vmcp_") && client.ClientType == model.OAuthClientTypeMCP {
			if _, err := s.repo.RevokeMCPTokenByHash(ctx, hash); err != nil && !errors.Is(err, repository.ErrNotFound) {
				return err
			}
		}
		return nil
	}

	// token_type_hint is only a lookup hint; fall back to the other type when nothing matched (RFC 7009 2.1).
	if tokenTypeHint == "refresh_token" {
		if err := revokeRefresh(); err != nil {
			return err
		}
		return revokeAccess()
	}
	if err := revokeAccess(); err != nil {
		return err
	}
	return revokeRefresh()
}

// VerifyIDTokenHint validates an id_token_hint previously issued by this OP: signature against the published
// keys (expiry is NOT enforced), issuer, and that the JWT is an ID Token rather than an at+jwt access token.
func (s *Service) VerifyIDTokenHint(ctx context.Context, hint string) (map[string]any, error) {
	hint = strings.TrimSpace(hint)
	if hint == "" {
		return nil, ErrOIDCInvalidToken
	}
	_, pubKeys, _, _, err := s.loadOIDCKeys(ctx, false)
	if err != nil {
		return nil, err
	}
	claims, typ, err := security.VerifyJWTWithType(hint, pubKeys, true)
	if errors.Is(err, security.ErrUnknownSigningKey) {
		if _, pubKeys, _, _, err = s.loadOIDCKeys(ctx, true); err != nil {
			return nil, err
		}
		claims, typ, err = security.VerifyJWTWithType(hint, pubKeys, true)
	}
	if err != nil {
		return nil, ErrOIDCInvalidToken
	}
	if typ == security.JWTTypeAccessToken {
		return nil, ErrOIDCInvalidToken
	}
	if iss, _ := claims["iss"].(string); iss != s.cfg.PublicURL {
		return nil, ErrOIDCInvalidToken
	}
	if sub, _ := claims["sub"].(string); sub == "" {
		return nil, ErrOIDCInvalidToken
	}
	if security.FirstAudience(claims) == "" {
		return nil, ErrOIDCInvalidToken
	}
	return claims, nil
}

// OIDCLogoutRequest carries RP-Initiated Logout 1.0 parameters.
type OIDCLogoutRequest struct {
	IDTokenHint           string
	ClientID              string
	PostLogoutRedirectURI string
	State                 string
}

// OIDCLogoutDecision is the result of validating an RP-Initiated Logout request.
type OIDCLogoutDecision struct {
	// RedirectURL is the validated post_logout_redirect_uri (with state), or "" when none may be used.
	RedirectURL string
	// HintValid reports a valid id_token_hint whose client_id (if supplied) matches the ID Token audience.
	HintValid bool
	// HintSubject is the `sub` of a valid id_token_hint.
	HintSubject string
	// ClientID is the client resolved from id_token_hint / client_id.
	ClientID string
}

// ResolveOIDCLogout validates an RP-Initiated Logout request (OIDC RP-Initiated Logout 1.0 Section 2/3):
//   - id_token_hint must be a valid ID Token issued by this OP (expired ones are accepted);
//   - when both id_token_hint and client_id are present they MUST refer to the same client;
//   - post_logout_redirect_uri must exactly match one registered for that client.
//
// An invalid or mismatching request yields no redirect; callers must then require explicit user confirmation.
func (s *Service) ResolveOIDCLogout(ctx context.Context, req OIDCLogoutRequest) OIDCLogoutDecision {
	var d OIDCLogoutDecision
	clientID := strings.TrimSpace(req.ClientID)

	if hint := strings.TrimSpace(req.IDTokenHint); hint != "" {
		claims, err := s.VerifyIDTokenHint(ctx, hint)
		if err != nil {
			return d // invalid hint: never redirect
		}
		aud := security.FirstAudience(claims)
		if clientID != "" && !security.AudienceContains(claims, clientID) {
			return d // client_id / id_token_hint mismatch
		}
		if clientID == "" {
			clientID = aud
		}
		d.HintValid = true
		d.HintSubject, _ = claims["sub"].(string)
	}
	d.ClientID = clientID

	postLogoutURI := strings.TrimSpace(req.PostLogoutRedirectURI)
	if postLogoutURI == "" || clientID == "" || s.repo == nil {
		return d
	}
	client, err := s.repo.GetOAuthClient(ctx, clientID)
	if err != nil || !client.Enabled {
		return d
	}
	matched := false
	for _, allowed := range client.PostLogoutRedirectURIs {
		if allowed == postLogoutURI {
			matched = true
			break
		}
	}
	if !matched {
		return d
	}
	u, err := url.Parse(postLogoutURI)
	if err != nil {
		return d
	}
	if strings.TrimSpace(req.State) != "" {
		q := u.Query()
		q.Set("state", req.State)
		u.RawQuery = q.Encode()
	}
	d.RedirectURL = u.String()
	return d
}

// OIDCLogoutInfo describes a pending RP-Initiated Logout for the confirmation screen.
type OIDCLogoutInfo struct {
	ClientID    string `json:"client_id,omitempty"`
	ClientName  string `json:"client_name,omitempty"`
	RedirectURL string `json:"redirect_url,omitempty"`
}

// GetOIDCLogoutInfo returns display information for the logout confirmation screen.
func (s *Service) GetOIDCLogoutInfo(ctx context.Context, req OIDCLogoutRequest) *OIDCLogoutInfo {
	d := s.ResolveOIDCLogout(ctx, req)
	info := &OIDCLogoutInfo{RedirectURL: d.RedirectURL}
	// Only reveal the client identity when it was authenticated by a valid hint or a registered redirect.
	if d.ClientID != "" && (d.HintValid || d.RedirectURL != "") && s.repo != nil {
		if c, err := s.repo.GetOAuthClient(ctx, d.ClientID); err == nil {
			info.ClientID = c.ClientID
			info.ClientName = c.ClientName
		}
	}
	return info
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
