package security

import (
	"testing"
	"time"

	"vouch/internal/model"
)

func TestPasswordHashAndVerify(t *testing.T) {
	hash, err := HashPassword("CorrectHorseBatteryStaple!")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}

	ok, err := VerifyPassword("CorrectHorseBatteryStaple!", hash)
	if err != nil || !ok {
		t.Fatalf("expected valid password to pass, ok=%v err=%v", ok, err)
	}

	ok, err = VerifyPassword("WrongPassword", hash)
	if err != nil || ok {
		t.Fatalf("expected wrong password to fail, ok=%v err=%v", ok, err)
	}
}

func TestTokenAndHash(t *testing.T) {
	tok1, err := GenerateSessionToken()
	if err != nil || len(tok1) < 32 {
		t.Fatalf("unexpected token: %q, err=%v", tok1, err)
	}
	tok2, _ := GenerateSessionToken()
	if tok1 == tok2 {
		t.Fatalf("expected unique tokens")
	}
	h := HashToken(tok1)
	if len(h) != 64 {
		t.Fatalf("expected 64-char sha256 hex, got %d", len(h))
	}
}

func TestVerifyPKCES256(t *testing.T) {
	// RFC 7636 Appendix B test vector
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if !VerifyPKCES256(verifier, challenge) {
		t.Fatalf("expected valid RFC 7636 S256 verifier to pass")
	}
	if VerifyPKCES256(verifier+"x", challenge) {
		t.Fatalf("expected tampered verifier to fail")
	}
}

func TestValidateRedirectURL(t *testing.T) {
	allowed := []string{".yourdomain.com", "auth.yourdomain.com"}
	appHosts := []string{"internal.example.org"}

	cases := []struct {
		name      string
		raw       string
		allowHTTP bool
		want      string
	}{
		{"empty fallback", "", false, "/portal"},
		{"relative path ok", "/admin/users?page=2", false, "/admin/users?page=2"},
		{"protocol relative blocked", "//evil.com/phish", false, "/portal"},
		{"backslash blocked", `https://app1.yourdomain.com\@evil.com`, false, "/portal"},
		{"allowed subdomain https", "https://app1.yourdomain.com/dashboard?a=1", false, "https://app1.yourdomain.com/dashboard?a=1"},
		{"http blocked when secure", "http://app1.yourdomain.com/", false, "/portal"},
		{"http allowed in dev", "http://app1.yourdomain.com/", true, "http://app1.yourdomain.com/"},
		{"registered app host ok", "https://internal.example.org/home", false, "https://internal.example.org/home"},
		{"external domain blocked", "https://evil.com/login", false, "/portal"},
		{"suffix trick blocked", "https://notyourdomain.com/", false, "/portal"},
		{"javascript scheme blocked", "javascript:alert(1)", true, "/portal"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ValidateRedirectURL(tc.raw, allowed, appHosts, tc.allowHTTP, "/portal")
			if got != tc.want {
				t.Fatalf("ValidateRedirectURL(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestMatchApp(t *testing.T) {
	apps := []model.App{
		{Code: "wild", MatchHost: "*", MatchPathPrefix: "/", Enabled: true},
		{Code: "root", MatchHost: "yourdomain.com", MatchPathPrefix: "/", Enabled: true},
		{Code: "app1", MatchHost: "yourdomain.com", MatchPathPrefix: "/app1", Enabled: true},
		{Code: "app1-admin", MatchHost: "yourdomain.com", MatchPathPrefix: "/app1/admin", Enabled: true},
		{Code: "sub", MatchHost: "app2.yourdomain.com", MatchPathPrefix: "/", Enabled: true},
		{Code: "disabled", MatchHost: "off.yourdomain.com", MatchPathPrefix: "/", Enabled: false},
		{Code: "oidc-only", MatchHost: "", MatchPathPrefix: "/", Enabled: true},
	}

	cases := []struct {
		host string
		uri  string
		want string
	}{
		{"app2.yourdomain.com:443", "/dashboard?x=1", "sub"},
		{"yourdomain.com", "/app1", "app1"},
		{"yourdomain.com", "/app1/items", "app1"},
		{"yourdomain.com", "/app1/admin/settings", "app1-admin"},
		// Ensure '/app10' does NOT match '/app1'
		{"yourdomain.com", "/app10/test", "root"},
		{"other.yourdomain.com", "/foo", "wild"},
		{"off.yourdomain.com", "/", "wild"},
	}

	for _, tc := range cases {
		got := MatchApp(apps, tc.host, tc.uri)
		if got == nil || got.Code != tc.want {
			gotCode := "<nil>"
			if got != nil {
				gotCode = got.Code
			}
			t.Fatalf("MatchApp(%q, %q) = %s, want %s", tc.host, tc.uri, gotCode, tc.want)
		}
	}

	// Pure-OIDC app (empty MatchHost) must never match even an empty host header.
	if got := MatchApp([]model.App{{Code: "oidc-only", MatchHost: "", MatchPathPrefix: "/", Enabled: true}}, "", "/"); got != nil {
		t.Fatalf("pure OIDC app should not match Forward Auth, got %+v", got)
	}
}

func TestSlidingWindowLimiter(t *testing.T) {
	lim := NewSlidingWindowLimiter(3, 100*time.Millisecond)
	key := "1.2.3.4|alice"

	for i := 0; i < 3; i++ {
		if !lim.Allow(key) {
			t.Fatalf("attempt %d should be allowed", i)
		}
		lim.RecordFailure(key)
	}
	if lim.Allow(key) {
		t.Fatalf("4th attempt should be rate limited")
	}

	lim.Reset(key)
	if !lim.Allow(key) {
		t.Fatalf("should be allowed after reset")
	}
}
