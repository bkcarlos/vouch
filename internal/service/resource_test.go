package service

import (
	"crypto/rsa"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"vouch/internal/model"
	"vouch/internal/security"
)

func TestCanonicalizeResourceURI(t *testing.T) {
	valid := map[string]string{
		"":                                      "",
		"  ":                                    "",
		"https://agent.example.com/mcp":         "https://agent.example.com/mcp",
		"HTTPS://AGENT.EXAMPLE.COM:443/mcp/":    "https://agent.example.com/mcp",
		"https://tools.example.com:8443/mcp/":   "https://tools.example.com:8443/mcp",
		"https://agent.example.com/":            "https://agent.example.com",
		"http://localhost:8080/mcp/":            "http://localhost:8080/mcp",
		"http://127.0.0.1:80/mcp":               "http://127.0.0.1/mcp",
		"http://[::1]:9000/mcp/":                "http://[::1]:9000/mcp",
		"https://[::1]/mcp":                     "https://[::1]/mcp",
	}
	for in, want := range valid {
		got, err := CanonicalizeResourceURI(in)
		if err != nil {
			t.Fatalf("CanonicalizeResourceURI(%q) unexpected error: %v", in, err)
		}
		if got != want {
			t.Fatalf("CanonicalizeResourceURI(%q) = %q, want %q", in, got, want)
		}
	}

	invalid := []string{
		"http://agent.example.com/mcp",
		"https://agent.example.com/mcp#frag",
		"https://agent.example.com/mcp?foo=bar",
		"https://user:pass@agent.example.com/mcp",
		"/mcp",
		"ftp://agent.example.com/mcp",
		"https://agent.example.com/mcp extra",
	}
	for _, in := range invalid {
		if got, err := CanonicalizeResourceURI(in); err == nil {
			t.Fatalf("CanonicalizeResourceURI(%q) = %q, want error", in, got)
		}
	}
}

func TestNormalizeSingleResourceParam(t *testing.T) {
	got, err := NormalizeSingleResourceParam([]string{"https://agent.example.com/mcp", "HTTPS://AGENT.EXAMPLE.COM:443/mcp/"})
	if err != nil || got != "https://agent.example.com/mcp" {
		t.Fatalf("expected deduplicated canonical URI, got %q err=%v", got, err)
	}

	if _, err := NormalizeSingleResourceParam([]string{"https://agent.example.com/mcp", "https://tools.example.com/mcp"}); !errors.Is(err, ErrOAuthInvalidTarget) {
		t.Fatalf("expected ErrOAuthInvalidTarget for distinct resources, got %v", err)
	}

	if _, err := NormalizeSingleResourceParam([]string{"http://evil.example.com/mcp"}); !errors.Is(err, ErrOAuthInvalidTarget) {
		t.Fatalf("expected ErrOAuthInvalidTarget for invalid resource URI, got %v", err)
	}
}

func TestResolveResourceScopes(t *testing.T) {
	// Default scopes when none configured and none requested.
	got, err := resolveResourceScopes("", nil)
	if err != nil || len(got) != 4 || got[0] != "openid" || got[3] != "roles" {
		t.Fatalf("unexpected default resource scopes: %v err=%v", got, err)
	}

	// Filter unknown scopes while retaining valid ones.
	got, err = resolveResourceScopes("openid profile unknown_scope roles", nil)
	if err != nil || len(got) != 3 || got[0] != "openid" || got[1] != "profile" || got[2] != "roles" {
		t.Fatalf("unexpected filtered scopes: %v err=%v", got, err)
	}

	// Only unknown scopes -> invalid_scope.
	if _, err := resolveResourceScopes("totally_unknown", nil); !errors.Is(err, ErrOAuthInvalidScope) {
		t.Fatalf("expected ErrOAuthInvalidScope, got %v", err)
	}

	// Custom configured scopes.
	custom := []string{"mcp:read", "mcp:write"}
	got, err = resolveResourceScopes("", custom)
	if err != nil || len(got) != 2 || got[0] != "mcp:read" || got[1] != "mcp:write" {
		t.Fatalf("unexpected custom default scopes: %v err=%v", got, err)
	}
	got, err = resolveResourceScopes("mcp:read offline_access", custom)
	if err != nil || len(got) != 2 || got[0] != "mcp:read" || got[1] != "offline_access" {
		t.Fatalf("unexpected custom + offline_access scopes: %v err=%v", got, err)
	}
	if _, err := resolveResourceScopes("mcp:admin", custom); !errors.Is(err, ErrOAuthInvalidScope) {
		t.Fatalf("expected ErrOAuthInvalidScope for disallowed custom scope, got %v", err)
	}
}

func TestValidateTokenResource(t *testing.T) {
	svc, _ := newTestOIDCService(t)
	mcpClient := &model.OAuthClient{ClientID: "vcli_1", ClientType: model.OAuthClientTypeMCP}
	oidcClient := &model.OAuthClient{ClientID: "grafana", ClientType: model.OAuthClientTypeOIDC}

	// Authorized external resource matches canonicalized requested resource.
	got, err := svc.validateTokenResource(mcpClient, "https://agent.example.com/mcp", "HTTPS://AGENT.EXAMPLE.COM:443/mcp/")
	if err != nil || got != "https://agent.example.com/mcp" {
		t.Fatalf("expected match, got %q err=%v", got, err)
	}

	// Authorized external resource preserved when omitted on token request.
	got, err = svc.validateTokenResource(mcpClient, "https://agent.example.com/mcp", "")
	if err != nil || got != "https://agent.example.com/mcp" {
		t.Fatalf("expected preserved resource, got %q err=%v", got, err)
	}

	// Mismatched resource rejected with invalid_target.
	if _, err := svc.validateTokenResource(mcpClient, "https://agent.example.com/mcp", "https://tools.example.com/mcp"); !errors.Is(err, ErrOAuthInvalidTarget) {
		t.Fatalf("expected ErrOAuthInvalidTarget on mismatch, got %v", err)
	}

	// Unbound authorization grant cannot escalate to external resource at token time.
	if _, err := svc.validateTokenResource(mcpClient, "", "https://agent.example.com/mcp"); !errors.Is(err, ErrOAuthInvalidTarget) {
		t.Fatalf("expected ErrOAuthInvalidTarget on token-time escalation, got %v", err)
	}
	if _, err := svc.validateTokenResource(oidcClient, "", "https://agent.example.com/mcp"); !errors.Is(err, ErrOAuthInvalidTarget) {
		t.Fatalf("expected ErrOAuthInvalidTarget for OIDC token-time escalation, got %v", err)
	}

	// Built-in vouch-mcp resource allowed when MCP client omitted resource at authorize time.
	got, err = svc.validateTokenResource(mcpClient, "", "https://auth.example.com/mcp")
	if err != nil || got != "https://auth.example.com/mcp" {
		t.Fatalf("expected built-in MCP resource to succeed, got %q err=%v", got, err)
	}
}

func TestBuildAccessTokenClaimsRFC9068(t *testing.T) {
	_, kp := newTestOIDCService(t)
	uid := uuid.New()
	now := time.Now().Truncate(time.Second)
	authTime := now.Add(-5 * time.Minute)
	user := &model.User{
		ID:          uid,
		Username:    "alice",
		Email:       "alice@example.com",
		DisplayName: "Alice Wang",
		Roles: []model.RoleSummary{
			{ID: uuid.New(), Code: "dev", Name: "研发"},
		},
	}
	app := &model.App{
		ID:          uuid.New(),
		Code:        "agent",
		Name:        "Agent MCP",
		ResourceURI: "https://agent.example.com/mcp",
	}

	// External MCP Resource Server token with custom non-OIDC scope still carries identity & RBAC claims.
	claims := buildAccessTokenClaims(
		"https://auth.example.com",
		"vcli_test",
		app.ResourceURI,
		"mcp:read",
		"jti-123",
		user,
		app,
		"editor",
		now,
		authTime,
		time.Hour,
		false,
		true,
	)

	tok, err := security.SignJWTWithType(kp, security.JWTTypeAccessToken, claims)
	if err != nil {
		t.Fatalf("SignJWTWithType failed: %v", err)
	}
	verified, typ, err := security.VerifyJWTWithType(tok, map[string]*rsa.PublicKey{kp.KID: kp.PublicKey}, false)
	if err != nil {
		t.Fatalf("VerifyJWTWithType failed: %v", err)
	}
	if typ != security.JWTTypeAccessToken {
		t.Fatalf("typ = %q, want %q", typ, security.JWTTypeAccessToken)
	}
	if verified["iss"] != "https://auth.example.com" || verified["aud"] != "https://agent.example.com/mcp" {
		t.Fatalf("unexpected iss/aud: %+v", verified)
	}
	if verified["sub"] != uid.String() || verified["client_id"] != "vcli_test" || verified["jti"] != "jti-123" {
		t.Fatalf("unexpected sub/client_id/jti: %+v", verified)
	}
	if verified["preferred_username"] != "alice" || verified["name"] != "Alice Wang" {
		t.Fatalf("expected identity claims on external MCP token: %+v", verified)
	}
	if verified["app_code"] != "agent" || verified["app_role"] != "editor" {
		t.Fatalf("expected app RBAC claims: %+v", verified)
	}
	if _, hasEmail := verified["email"]; hasEmail {
		t.Fatalf("email should be omitted when email scope is not granted")
	}

	// With email scope, email & email_verified are included.
	withEmail := buildAccessTokenClaims(
		"https://auth.example.com", "vcli_test", app.ResourceURI, "openid profile email roles",
		"jti-456", user, app, "admin", now, authTime, time.Hour, true, true,
	)
	if withEmail["email"] != "alice@example.com" || withEmail["email_verified"] != true {
		t.Fatalf("expected email claims with email scope: %+v", withEmail)
	}

	// Standard OIDC token without resource uses client_id as aud.
	oidcClaims := buildAccessTokenClaims(
		"https://auth.example.com", "grafana", "", "openid profile",
		"jti-789", user, app, "viewer", now, authTime, time.Hour, false, false,
	)
	if oidcClaims["aud"] != "grafana" {
		t.Fatalf("OIDC token without resource must use client_id as aud, got %v", oidcClaims["aud"])
	}
}

func TestNormalizeAppInputResourceURI(t *testing.T) {
	svc, _ := newTestOIDCService(t)

	// Pure external MCP Resource Server (no OIDC client needed).
	in := AppInput{
		Code:                "agent",
		Name:                "Agent MCP",
		AccessMode:          model.AccessModeRestricted,
		ResourceURI:         "HTTPS://AGENT.EXAMPLE.COM:443/mcp/",
		ResourceScopes:      []string{" openid ", "profile", "openid", "roles"},
		ResourceSkipConsent: true,
	}
	if err := normalizeAppInput(&in); err != nil {
		t.Fatalf("valid external MCP resource app failed: %v", err)
	}
	if in.ResourceURI != "https://agent.example.com/mcp" {
		t.Fatalf("ResourceURI not canonicalized: %q", in.ResourceURI)
	}
	if len(in.ResourceScopes) != 3 || in.ResourceScopes[0] != "openid" || in.ResourceScopes[2] != "roles" {
		t.Fatalf("unexpected ResourceScopes: %v", in.ResourceScopes)
	}

	// Built-in vouch-mcp cannot set external resource_uri.
	builtinApp := AppInput{
		Code:        model.MCPAppCode,
		Name:        "Vouch MCP",
		ResourceURI: "https://other.example.com/mcp",
	}
	if err := normalizeAppInput(&builtinApp); err == nil {
		t.Fatalf("expected built-in vouch-mcp with resource_uri to fail")
	}

	// Collision with Vouch's own /mcp URI must be rejected.
	if err := svc.validateAppResourceNotBuiltin("https://auth.example.com/mcp"); err == nil {
		t.Fatalf("expected collision with built-in MCP resource URI to fail")
	}
	if err := svc.validateAppResourceNotBuiltin("https://agent.example.com/mcp"); err != nil {
		t.Fatalf("non-colliding resource URI should pass, got %v", err)
	}
}

func TestMatchesRedirectURILoopback(t *testing.T) {
	if !matchesRedirectURI("http://127.0.0.1/callback", "http://127.0.0.1:54321/callback", true) {
		t.Fatalf("expected RFC 8252 loopback dynamic port match for MCP client")
	}
	if matchesRedirectURI("http://127.0.0.1:8080/callback", "http://127.0.0.1:54321/callback", true) {
		t.Fatalf("explicitly registered port must not match a different port")
	}
	if matchesRedirectURI("http://127.0.0.1/callback", "http://127.0.0.1:54321/callback", false) {
		t.Fatalf("OIDC clients must require exact redirect_uri match")
	}
	if matchesRedirectURI("http://127.0.0.1/callback", "http://127.0.0.1:54321/other", true) {
		t.Fatalf("different callback path must not match")
	}
}

func TestOAuthErrorCodeInvalidTarget(t *testing.T) {
	if got := OAuthErrorCode(ErrOAuthInvalidTarget); got != "invalid_target" {
		t.Fatalf("OAuthErrorCode(ErrOAuthInvalidTarget) = %q, want invalid_target", got)
	}
}
