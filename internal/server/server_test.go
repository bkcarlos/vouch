package server

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"vouch/internal/config"
	"vouch/internal/handler"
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

	t.Run("healthz returns 200", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET /healthz = %d, want 200", rr.Code)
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

	t.Run("verify rejects untrusted remote IP", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/auth/verify", nil)
		req.RemoteAddr = "203.0.113.10:54321"
		rr := httptest.NewRecorder()
		router.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("GET /api/auth/verify from untrusted IP = %d, want 403", rr.Code)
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
