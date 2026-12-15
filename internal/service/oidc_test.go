package service

import (
	"context"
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

	claims := buildOIDCUserClaims(user, "openid profile email roles", app, "admin")
	if claims["sub"] != uid.String() {
		t.Fatalf("sub = %v, want %s", claims["sub"], uid.String())
	}
	if claims["preferred_username"] != "alice" || claims["name"] != "Alice Wang" {
		t.Fatalf("unexpected profile claims: %+v", claims)
	}
	if claims["email"] != "alice@example.com" || claims["email_verified"] != true {
		t.Fatalf("unexpected email claims: %+v", claims)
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
	minClaims := buildOIDCUserClaims(user, "openid", app, "admin")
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

func TestNormalizeAppInputUnifiedForwardAuthAndOIDC(t *testing.T) {
	// Pure OIDC app (no Forward Auth match_host) must be accepted.
	pureOIDC := AppInput{
		Code: "grafana",
		Name: "Grafana",
		OIDC: &AppOIDCInput{
			Enabled:                 true,
			RedirectURIs:            []string{"https://grafana.example.com/login/generic_oauth"},
			TokenEndpointAuthMethod: model.OAuthAuthMethodNone,
		},
	}
	if err := normalizeAppInput(&pureOIDC, false); err != nil {
		t.Fatalf("pure OIDC app should be valid, got %v", err)
	}
	if pureOIDC.OIDC.ClientID != "grafana" {
		t.Fatalf("ClientID should default to app code, got %q", pureOIDC.OIDC.ClientID)
	}
	if !pureOIDC.OIDC.RequirePKCE {
		t.Fatalf("public client (none) must enforce RequirePKCE=true")
	}
	if len(pureOIDC.OIDC.AllowedScopes) == 0 || pureOIDC.OIDC.IDTokenTTLSeconds != defaultOIDCIDTokenTTL {
		t.Fatalf("expected default scopes and TTLs to be populated: %+v", pureOIDC.OIDC)
	}

	// App with neither Forward Auth nor OIDC must be rejected.
	neither := AppInput{
		Code: "empty",
		Name: "Empty",
	}
	if err := normalizeAppInput(&neither, false); err == nil {
		t.Fatalf("expected app without Forward Auth or OIDC to be rejected")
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
	if err := normalizeAppInput(&bad, false); err == nil {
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
	if info.Issuer != "https://auth.example.com" || info.JWKSURI != "https://auth.example.com/.well-known/jwks.json" {
		t.Fatalf("unexpected provider info: %+v", info)
	}
}
