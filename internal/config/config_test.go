package config

import (
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoadWithEnvFileAndDefaults(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, "vouch.env")
	content := `
# comment
VOUCH_DATABASE_URL="postgres://u:p@127.0.0.1:5432/vouch"
VOUCH_PUBLIC_URL=https://auth.example.com/
VOUCH_COOKIE_DOMAIN=.example.com
VOUCH_ALLOWED_REDIRECT_DOMAINS=app1.example.org, app2.example.org
VOUCH_TRUSTED_PROXIES=127.0.0.1,10.0.0.0/8
VOUCH_LOG_LEVEL=DEBUG
VOUCH_SESSION_TTL=
`
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write env file: %v", err)
	}

	// Process env should take precedence over .env file, and blank values should fall back to defaults.
	t.Setenv("VOUCH_COOKIE_SECURE", "false")
	t.Setenv("VOUCH_LISTEN_ADDR", "   ")
	t.Setenv("VOUCH_DATABASE_URL", "")

	cfg, err := LoadWithEnvFile(envPath)
	if err != nil {
		t.Fatalf("LoadWithEnvFile failed: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:8080" {
		t.Fatalf("ListenAddr = %q, want default 127.0.0.1:8080", cfg.ListenAddr)
	}
	if cfg.DatabaseURL != "postgres://u:p@127.0.0.1:5432/vouch" {
		t.Fatalf("DatabaseURL = %q", cfg.DatabaseURL)
	}
	if cfg.PublicURL != "https://auth.example.com" || cfg.PublicHost != "auth.example.com" {
		t.Fatalf("PublicURL=%q PublicHost=%q", cfg.PublicURL, cfg.PublicHost)
	}
	if cfg.CookieSecure {
		t.Fatalf("expected CookieSecure=false from process env override")
	}
	if cfg.SessionTTL != 168*time.Hour {
		t.Fatalf("SessionTTL = %v, want 168h default on blank env value", cfg.SessionTTL)
	}
	if cfg.LogLevel != "debug" {
		t.Fatalf("LogLevel = %q, want debug", cfg.LogLevel)
	}
	if !cfg.IsTrustedProxy("127.0.0.1") || !cfg.IsTrustedProxy("10.1.2.3") || cfg.IsTrustedProxy("203.0.113.1") {
		t.Fatalf("unexpected trusted proxy evaluation: %+v", cfg.TrustedProxies)
	}
	if len(cfg.AllowedRedirectDomains) != 4 {
		t.Fatalf("AllowedRedirectDomains = %v, want 4 entries", cfg.AllowedRedirectDomains)
	}
}

func TestLoadRejectsInvalidConfig(t *testing.T) {
	dir := t.TempDir()

	t.Run("missing database url", func(t *testing.T) {
		p := filepath.Join(dir, "empty.env")
		_ = os.WriteFile(p, []byte(""), 0o600)
		t.Setenv("VOUCH_DATABASE_URL", "")
		if _, err := LoadWithEnvFile(p); err == nil {
			t.Fatalf("expected error when VOUCH_DATABASE_URL is missing")
		}
	})

	t.Run("non-positive session ttl", func(t *testing.T) {
		p := filepath.Join(dir, "badttl.env")
		_ = os.WriteFile(p, []byte("VOUCH_DATABASE_URL=postgres://localhost/vouch\nVOUCH_SESSION_TTL=-1h\n"), 0o600)
		t.Setenv("VOUCH_DATABASE_URL", "")
		t.Setenv("VOUCH_SESSION_TTL", "")
		if _, err := LoadWithEnvFile(p); err == nil {
			t.Fatalf("expected error for negative VOUCH_SESSION_TTL")
		}
	})
}

func TestValidateIssuerURL(t *testing.T) {
	cases := []struct {
		raw           string
		allowInsecure bool
		wantErr       bool
	}{
		{"https://auth.example.com", false, false},
		{"http://localhost:8080", false, false},
		{"http://127.0.0.1:8080", false, false},
		{"http://auth.internal", false, true},
		{"http://auth.internal", true, false},
		{"https://auth.example.com?x=1", false, true},
		{"ftp://auth.example.com", true, true},
	}
	for _, c := range cases {
		u, err := url.Parse(c.raw)
		if err != nil {
			t.Fatalf("parse %q: %v", c.raw, err)
		}
		if err := validateIssuerURL(u, c.allowInsecure); (err != nil) != c.wantErr {
			t.Fatalf("validateIssuerURL(%q, %v) err=%v, wantErr=%v", c.raw, c.allowInsecure, err, c.wantErr)
		}
	}
}
