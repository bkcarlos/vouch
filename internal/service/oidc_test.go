package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	"vouch/internal/config"
	"vouch/internal/model"
	"vouch/internal/security"
)

func TestResolveGrantedOIDCScopes(t *testing.T) {
	allowed := []string{"openid", "profile", "email", "roles"}

	got, err := resolveGrantedOIDCScopes("openid profile unknown_scope email", allowed)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != 3 || got[0] != "openid" || got[1] != "profile" || got[2] != "email" {
		t.Fatalf("unexpected granted scopes: %v", got)
	}

	if _, err := resolveGrantedOIDCScopes("openid", []string{"profile"}); err == nil {
		t.Fatalf("expected error when openid is not allowed")
	}
}

func TestBuildOIDCUserClaims(t *testing.T) {
	uid := uuid.New()
	now := time.Now().Truncate(time.Second)
	user := &model.User{
		ID:          uid,
		Username:    "alice",
		Email:       "alice@example.com",
		DisplayName: "Alice Wang",
		Roles: []model.RoleSummary{
			{ID: uuid.New(), Code: "dev", Name: "研发"},
			{ID: uuid.New(), Code: "super_admin", Name: "超级管理员", IsSystem: true},
		},
		UpdatedAt: now,
	}
	app := &model.App{
		ID:   uuid.New(),
		Code: "grafana",
		Name: "Grafana",
	}

	claims := buildOIDCUserClaims(user, "openid profile email roles", app, "admin", false)
	if claims["sub"] != uid.String() {
		t.Fatalf("sub = %v, want %s", claims["sub"], uid.String())
	}
	if claims["preferred_username"] != "alice" || claims["name"] != "Alice Wang" {
		t.Fatalf("unexpected profile claims: %+v", claims)
	}
	// Vouch has no email verification flow: email_verified must default to false.
	if claims["email"] != "alice@example.com" || claims["email_verified"] != false {
		t.Fatalf("unexpected email claims: %+v", claims)
	}
	if verified := buildOIDCUserClaims(user, "openid email", app, "admin", true); verified["email_verified"] != true {
		t.Fatalf("expected email_verified=true when operator vouches for emails: %+v", verified)
	}
	roles, ok := claims["roles"].([]string)
	if !ok || len(roles) != 2 || roles[0] != "dev" || roles[1] != "super_admin" {
		t.Fatalf("unexpected roles claim: %#v", claims["roles"])
	}
	groups, ok := claims["groups"].([]string)
	if !ok || len(groups) != 2 {
		t.Fatalf("unexpected groups claim: %#v", claims["groups"])
	}
	if claims["app_code"] != "grafana" || claims["app_role"] != "admin" {
		t.Fatalf("unexpected app claims: app_code=%v app_role=%v", claims["app_code"], claims["app_role"])
	}

	// Minimal openid-only scope must omit profile, email, roles.
	minClaims := buildOIDCUserClaims(user, "openid", app, "admin", false)
	if _, has := minClaims["email"]; has {
		t.Fatalf("email should not be present without email scope")
	}
	if _, has := minClaims["preferred_username"]; has {
		t.Fatalf("preferred_username should not be present without profile scope")
	}
	if _, has := minClaims["roles"]; has {
		t.Fatalf("roles should not be present without roles/groups scope")
	}
}

func TestValidatePromptAndMaxAge(t *testing.T) {
	if err := validatePromptParam("login consent"); err != nil {
		t.Fatalf("unexpected error for 'login consent': %v", err)
	}
	if err := validatePromptParam("none login"); err == nil {
		t.Fatalf("expected error for combining none and login")
	}
	if err := validatePromptParam("unknown"); err == nil {
		t.Fatalf("expected error for unknown prompt")
	}

	sec, ok, err := ParseMaxAge("300")
	if err != nil || !ok || sec != 300 {
		t.Fatalf("ParseMaxAge(300) = (%d, %v, %v)", sec, ok, err)
	}
	if _, _, err := ParseMaxAge("-1"); err == nil {
		t.Fatalf("expected error for negative max_age")
	}
}

func TestNormalizeAppInputOIDC(t *testing.T) {
	oidcApp := AppInput{
		Code: "grafana",
		Name: "Grafana",
		OIDC: &AppOIDCInput{
			Enabled:                 true,
			RedirectURIs:            []string{"https://grafana.example.com/login/generic_oauth"},
			TokenEndpointAuthMethod: model.OAuthAuthMethodNone,
		},
	}
	if err := normalizeAppInput(&oidcApp); err != nil {
		t.Fatalf("OIDC app should be valid, got %v", err)
	}
	if oidcApp.OIDC.ClientID != "grafana" {
		t.Fatalf("ClientID should default to app code, got %q", oidcApp.OIDC.ClientID)
	}
	if !oidcApp.OIDC.RequirePKCE {
		t.Fatalf("public client (none) must enforce RequirePKCE=true")
	}
	if len(oidcApp.OIDC.AllowedScopes) == 0 || oidcApp.OIDC.IDTokenTTLSeconds != defaultOIDCIDTokenTTL {
		t.Fatalf("expected default scopes and TTLs to be populated: %+v", oidcApp.OIDC)
	}

	// Internal RBAC/portal app without OIDC (e.g. vouch-mcp) should remain valid.
	internalApp := AppInput{
		Code: "vouch-mcp",
		Name: "Vouch MCP",
	}
	if err := normalizeAppInput(&internalApp); err != nil {
		t.Fatalf("internal non-OIDC app should be valid, got %v", err)
	}

	// Invalid non-localhost HTTP redirect URI must be rejected.
	bad := AppInput{
		Code: "bad",
		Name: "Bad",
		OIDC: &AppOIDCInput{
			Enabled:      true,
			RedirectURIs: []string{"http://evil.example.com/cb"},
		},
	}
	if err := normalizeAppInput(&bad); err == nil {
		t.Fatalf("expected non-localhost http redirect URI to be rejected")
	}
}

func TestServiceOIDCKeysFromConfigPEM(t *testing.T) {
	kp, err := security.GenerateRSASigningKey()
	if err != nil {
		t.Fatalf("GenerateRSASigningKey failed: %v", err)
	}
	cfg := &config.Config{
		PublicURL:         "https://auth.example.com",
		OIDCSigningKeyPEM: kp.PrivateKeyPEM,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := New(cfg, nil, logger)

	jwks, err := svc.GetJWKS(context.Background())
	if err != nil {
		t.Fatalf("GetJWKS failed: %v", err)
	}
	if len(jwks) != 1 || jwks[0].Kid != kp.KID || jwks[0].Alg != "RS256" {
		t.Fatalf("unexpected JWKS: %+v", jwks)
	}

	info, err := svc.GetOIDCProviderInfo(context.Background())
	if err != nil {
		t.Fatalf("GetOIDCProviderInfo failed: %v", err)
	}
	if info.Issuer != "https://auth.example.com" ||
		info.JWKSURI != "https://auth.example.com/.well-known/jwks.json" ||
		info.RegistrationEndpoint != "https://auth.example.com/oauth/register" {
		t.Fatalf("unexpected provider info: %+v", info)
	}
}

func TestNarrowScope(t *testing.T) {
	got, err := narrowScope("openid profile email offline_access", "")
	if err != nil || got != "openid profile email offline_access" {
		t.Fatalf("empty scope must keep original, got %q err=%v", got, err)
	}
	got, err = narrowScope("openid profile email offline_access", "openid email email")
	if err != nil || got != "openid email" {
		t.Fatalf("narrowScope subset = %q err=%v", got, err)
	}
	if _, err := narrowScope("openid profile", "openid roles"); !errors.Is(err, ErrOAuthInvalidScope) {
		t.Fatalf("expected invalid_scope when exceeding original grant, got %v", err)
	}
}

func TestOAuthErrorCode(t *testing.T) {
	cases := map[error]string{
		fmt.Errorf("%w: x", ErrOAuthInvalidGrant):           "invalid_grant",
		fmt.Errorf("%w: x", ErrOAuthUnauthorizedClient):     "unauthorized_client",
		fmt.Errorf("%w: x", ErrOAuthRequestURINotSupported): "request_uri_not_supported",
		fmt.Errorf("%w: x", ErrOAuthInvalidScope):           "invalid_scope",
		errors.New("pq: connection refused"):                "server_error",
	}
	for err, want := range cases {
		if got := OAuthErrorCode(err); got != want {
			t.Fatalf("OAuthErrorCode(%v) = %q, want %q", err, got, want)
		}
	}
}

func newTestOIDCService(t *testing.T) (*Service, *security.OIDCKeyPair) {
	t.Helper()
	kp, err := security.GenerateRSASigningKey()
	if err != nil {
		t.Fatalf("GenerateRSASigningKey failed: %v", err)
	}
	cfg := &config.Config{PublicURL: "https://auth.example.com", OIDCSigningKeyPEM: kp.PrivateKeyPEM}
	return New(cfg, nil, slog.New(slog.NewTextHandler(io.Discard, nil))), kp
}

func TestVerifyIDTokenHint(t *testing.T) {
	svc, kp := newTestOIDCService(t)
	ctx := context.Background()
	now := time.Now().Unix()
	base := func() map[string]any {
		return map[string]any{"iss": "https://auth.example.com", "sub": "user-1", "aud": "grafana", "iat": now - 7200, "exp": now - 3600}
	}

	idToken, _ := security.SignJWT(kp, base())
	claims, err := svc.VerifyIDTokenHint(ctx, idToken)
	if err != nil || claims["sub"] != "user-1" {
		t.Fatalf("expired but valid ID Token must be accepted as hint: claims=%v err=%v", claims, err)
	}

	accessToken, _ := security.SignJWTWithType(kp, security.JWTTypeAccessToken, base())
	if _, err := svc.VerifyIDTokenHint(ctx, accessToken); err == nil {
		t.Fatalf("at+jwt access token must not be accepted as id_token_hint")
	}

	foreign := base()
	foreign["iss"] = "https://evil.example.com"
	foreignTok, _ := security.SignJWT(kp, foreign)
	if _, err := svc.VerifyIDTokenHint(ctx, foreignTok); err == nil {
		t.Fatalf("id_token_hint from another issuer must be rejected")
	}
}

func TestResolveOIDCLogoutClientMismatch(t *testing.T) {
	svc, kp := newTestOIDCService(t)
	ctx := context.Background()
	now := time.Now().Unix()
	idToken, _ := security.SignJWT(kp, map[string]any{"iss": "https://auth.example.com", "sub": "user-1", "aud": "grafana", "iat": now, "exp": now + 60})

	d := svc.ResolveOIDCLogout(ctx, OIDCLogoutRequest{IDTokenHint: idToken, ClientID: "gitlab"})
	if d.HintValid || d.RedirectURL != "" {
		t.Fatalf("client_id / id_token_hint mismatch must not be trusted: %+v", d)
	}
	d = svc.ResolveOIDCLogout(ctx, OIDCLogoutRequest{IDTokenHint: idToken, ClientID: "grafana"})
	if !d.HintValid || d.HintSubject != "user-1" || d.ClientID != "grafana" {
		t.Fatalf("matching client_id / id_token_hint must be trusted: %+v", d)
	}
	d = svc.ResolveOIDCLogout(ctx, OIDCLogoutRequest{IDTokenHint: "not-a-jwt"})
	if d.HintValid {
		t.Fatalf("malformed id_token_hint must not be trusted")
	}
}
