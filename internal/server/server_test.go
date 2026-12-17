package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"vouch/internal/config"
	"vouch/internal/handler"
	"vouch/internal/security"
	"vouch/internal/service"
	"vouch/web"
)

func TestRouterHealthAndEmbeddedSPA(t *testing.T) {
	cfg := &config.Config{
		PublicURL:      "https://auth.yourdomain.com",
		PublicHost:     "auth.yourdomain.com",
		CookieName:     "vouch_session",
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := handler.New(cfg, nil, logger)

	distFS, err := web.DistFS()
	if err != nil {
		t.Fatalf("web.DistFS failed: %v", err)
	}
	router := NewRouter(h, distFS, logger)

	t.Run("healthz returns 200, version metadata, and X-Request-Id header", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET /healthz = %d, want 200", rr.Code)
		}
		if rr.Header().Get("X-Request-Id") == "" {
			t.Fatalf("expected X-Request-Id header from goparts/middleware")
		}
		var body struct {
			Data map[string]string `json:"data"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
			t.Fatalf("invalid healthz JSON: %v", err)
		}
		if body.Data["status"] != "ok" || body.Data["version"] == "" || body.Data["commit"] == "" {
			t.Fatalf("unexpected healthz payload: %+v", body.Data)
		}
	})

	t.Run("api body limit rejects oversized payload with 413", func(t *testing.T) {
		big := strings.Repeat("a", (1<<20)+16)
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(big))
		req.Host = "auth.yourdomain.com"
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("oversized POST /api/auth/login = %d, want 413", rr.Code)
		}
	})

	t.Run("SPA fallback serves index.html for /login", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/login?redirect=https://app1.yourdomain.com", nil)
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET /login = %d, want 200", rr.Code)
		}
		if ct := rr.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
			t.Fatalf("unexpected Content-Type: %q", ct)
		}
		if !strings.Contains(rr.Body.String(), "Vouch") {
			t.Fatalf("expected embedded index.html to contain Vouch")
		}
	})

	t.Run("login rejects cross-origin CSRF request", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{}`))
		req.Host = "auth.yourdomain.com"
		req.Header.Set("Origin", "https://evil.example.com")
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("cross-origin POST /api/auth/login = %d, want 403", rr.Code)
		}
	})
}

func TestOIDCStandardEndpoints(t *testing.T) {
	kp, err := security.GenerateRSASigningKey()
	if err != nil {
		t.Fatalf("GenerateRSASigningKey failed: %v", err)
	}
	cfg := &config.Config{
		PublicURL:         "https://auth.yourdomain.com",
		PublicHost:        "auth.yourdomain.com",
		CookieName:        "vouch_session",
		TrustedProxies:    []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		OIDCSigningKeyPEM: kp.PrivateKeyPEM,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(cfg, nil, logger)
	h := handler.New(cfg, svc, logger)
	router := NewRouter(h, nil, logger)

	t.Run("openid-configuration returns standard OIDC Discovery metadata", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET /.well-known/openid-configuration = %d, want 200", rr.Code)
		}
		if rr.Header().Get("Access-Control-Allow-Origin") != "*" {
			t.Fatalf("expected CORS header on openid-configuration")
		}
		var doc map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		for k, want := range map[string]string{
			"issuer":                 "https://auth.yourdomain.com",
			"authorization_endpoint": "https://auth.yourdomain.com/oauth/authorize",
			"token_endpoint":         "https://auth.yourdomain.com/oauth/token",
			"userinfo_endpoint":      "https://auth.yourdomain.com/oauth/userinfo",
			"jwks_uri":               "https://auth.yourdomain.com/.well-known/jwks.json",
			"revocation_endpoint":    "https://auth.yourdomain.com/oauth/revoke",
			"end_session_endpoint":   "https://auth.yourdomain.com/oauth/logout",
		} {
			if doc[k] != want {
				t.Fatalf("discovery[%q] = %v, want %q", k, doc[k], want)
			}
		}
	})

	t.Run("jwks.json returns active RS256 public key", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET /.well-known/jwks.json = %d, want 200", rr.Code)
		}
		var body struct {
			Keys []security.JWK `json:"keys"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
			t.Fatalf("invalid JWKS JSON: %v", err)
		}
		if len(body.Keys) != 1 || body.Keys[0].Kid != kp.KID || body.Keys[0].Kty != "RSA" || body.Keys[0].Alg != "RS256" {
			t.Fatalf("unexpected JWKS body: %+v", body)
		}
	})

	t.Run("userinfo without bearer token returns 401 with WWW-Authenticate", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/userinfo", nil)
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("GET /oauth/userinfo = %d, want 401", rr.Code)
		}
		if !strings.Contains(rr.Header().Get("WWW-Authenticate"), "Bearer") {
			t.Fatalf("expected Bearer WWW-Authenticate header, got %q", rr.Header().Get("WWW-Authenticate"))
		}
	})

	t.Run("CORS preflight on token, userinfo, revoke, register, and protected-resource returns 204", func(t *testing.T) {
		for _, path := range []string{
			"/oauth/token",
			"/oauth/userinfo",
			"/oauth/revoke",
			"/oauth/register",
			"/.well-known/oauth-protected-resource",
			"/.well-known/oauth-protected-resource/mcp",
			"/oauth/resource-metadata/agent",
		} {
			req := httptest.NewRequest(http.MethodOptions, path, nil)
			rr := httptest.NewRecorder()
			router.ServeHTTP(rr, req)
			if rr.Code != http.StatusNoContent {
				t.Fatalf("OPTIONS %s = %d, want 204", path, rr.Code)
			}
			if rr.Header().Get("Access-Control-Allow-Origin") != "*" {
				t.Fatalf("OPTIONS %s missing CORS header", path)
			}
		}
	})

	t.Run("protected-resource metadata returns RFC 9728 JSON for built-in MCP", func(t *testing.T) {
		for _, path := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"} {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			rr := httptest.NewRecorder()
			router.ServeHTTP(rr, req)
			if rr.Code != http.StatusOK {
				t.Fatalf("GET %s = %d, want 200", path, rr.Code)
			}
			var doc map[string]any
			if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
				t.Fatalf("invalid JSON on %s: %v", path, err)
			}
			if doc["resource"] != "https://auth.yourdomain.com/mcp" || doc["resource_name"] != "Vouch MCP" {
				t.Fatalf("unexpected protected resource metadata on %s: %+v", path, doc)
			}
		}
	})

	t.Run("external app protected-resource metadata returns 404 when unregistered", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/resource-metadata/nonexistent", nil)
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("GET /oauth/resource-metadata/nonexistent = %d, want 404", rr.Code)
		}
	})

	t.Run("token endpoint rejects multiple distinct RFC 8707 resource indicators with invalid_target", func(t *testing.T) {
		form := url.Values{
			"grant_type": {"authorization_code"},
			"code":       {"vcode_x"},
			"resource":   {"https://agent.yourdomain.com/mcp", "https://tools.yourdomain.com/mcp"},
		}
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "invalid_target") {
			t.Fatalf("got %d %s, want 400 invalid_target", rr.Code, rr.Body.String())
		}
	})

	t.Run("end_session_endpoint clears cookie and redirects to /login by default", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/logout", nil)
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusFound {
			t.Fatalf("GET /oauth/logout = %d, want 302", rr.Code)
		}
		if loc := rr.Header().Get("Location"); loc != "/login" {
			t.Fatalf("Location = %q, want /login", loc)
		}
	})
	t.Run("discovery declares unsupported request parameters and RFC 9207 iss", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil)
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		var doc map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &doc); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		for _, k := range []string{"request_parameter_supported", "request_uri_parameter_supported", "claims_parameter_supported"} {
			if v, ok := doc[k]; !ok || v != false {
				t.Fatalf("discovery[%q] = %v, want explicit false", k, v)
			}
		}
		if doc["authorization_response_iss_parameter_supported"] != true {
			t.Fatalf("expected authorization_response_iss_parameter_supported=true")
		}
	})

	t.Run("POST /oauth/authorize is accepted and normalized to GET", func(t *testing.T) {
		form := url.Values{"client_id": {"grafana"}, "response_type": {"code"}, "scope": {"openid"}}
		req := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusSeeOther {
			t.Fatalf("POST /oauth/authorize = %d, want 303", rr.Code)
		}
		loc, err := url.Parse(rr.Header().Get("Location"))
		if err != nil || loc.Path != "/oauth/authorize" || loc.Query().Get("client_id") != "grafana" || loc.Query().Get("scope") != "openid" {
			t.Fatalf("unexpected Location %q", rr.Header().Get("Location"))
		}
	})

	t.Run("POST /oauth/logout is normalized to a top-level GET", func(t *testing.T) {
		form := url.Values{"client_id": {"grafana"}, "state": {"xyz"}}
		req := httptest.NewRequest(http.MethodPost, "/oauth/logout", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusSeeOther || !strings.HasPrefix(rr.Header().Get("Location"), "/oauth/logout?") {
			t.Fatalf("POST /oauth/logout = %d Location=%q", rr.Code, rr.Header().Get("Location"))
		}
	})

	t.Run("token endpoint rejects multiple client authentication methods", func(t *testing.T) {
		form := url.Values{"grant_type": {"authorization_code"}, "code": {"x"}, "client_secret": {"s"}}
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("grafana", "s")
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "invalid_request") {
			t.Fatalf("got %d %s, want 400 invalid_request", rr.Code, rr.Body.String())
		}
	})

	t.Run("token endpoint reports unsupported_grant_type", func(t *testing.T) {
		form := url.Values{"grant_type": {"password"}}
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "unsupported_grant_type") {
			t.Fatalf("got %d %s, want 400 unsupported_grant_type", rr.Code, rr.Body.String())
		}
		if rr.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("token responses must carry Cache-Control: no-store")
		}
	})
}
