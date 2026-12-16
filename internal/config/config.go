package config

import (
	"bufio"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	gpconfig "github.com/bkcarlos/goparts/config"
)

type Config struct {
	ListenAddr             string
	DatabaseURL            string
	PublicURL              string
	PublicHost             string
	CookieName             string
	CookieDomain           string
	CookieSecure           bool
	SessionTTL             time.Duration
	SessionSliding         bool
	AllowedRedirectDomains []string
	TrustedProxies         []netip.Prefix
	AutoMigrate            bool
	InitAdminUser          string
	InitAdminPassword      string
	SuperAdminRole         string
	LogLevel               string
	MCPReadOnly            bool
	OIDCSigningKeyPEM      string
	OIDCSigningKeyFile     string
	// OIDCKeyEncryptionKey seals database-stored OIDC private keys with AES-256-GCM when set.
	OIDCKeyEncryptionKey string
	// OIDCEmailVerified controls the `email_verified` claim. Vouch has no email verification flow,
	// so it defaults to false unless the operator vouches for admin-managed email addresses.
	OIDCEmailVerified bool
}

// rawConfig defines the declarative env/default/validation schema loaded by goparts/config.
type rawConfig struct {
	ListenAddr             string        `env:"LISTEN_ADDR" default:"127.0.0.1:8080"`
	DatabaseURL            string        `env:"DATABASE_URL" required:"true"`
	PublicURL              string        `env:"PUBLIC_URL" default:"http://localhost:8080" url:"true"`
	CookieName             string        `env:"COOKIE_NAME" default:"vouch_session"`
	CookieDomain           string        `env:"COOKIE_DOMAIN"`
	CookieSecure           bool          `env:"COOKIE_SECURE" default:"true"`
	SessionTTL             time.Duration `env:"SESSION_TTL" default:"168h"`
	SessionSliding         bool          `env:"SESSION_SLIDING" default:"true"`
	AllowedRedirectDomains []string      `env:"ALLOWED_REDIRECT_DOMAINS"`
	TrustedProxies         []string      `env:"TRUSTED_PROXIES" default:"127.0.0.1/32,::1/128"`
	AutoMigrate            bool          `env:"AUTO_MIGRATE" default:"true"`
	InitAdminUser          string        `env:"INIT_ADMIN_USER" default:"admin"`
	InitAdminPassword      string        `env:"INIT_ADMIN_PASSWORD"`
	SuperAdminRole         string        `env:"SUPER_ADMIN_ROLE" default:"admin"`
	LogLevel               string        `env:"LOG_LEVEL" default:"info"`
	MCPReadOnly            bool          `env:"MCP_READONLY" default:"false"`
	OIDCSigningKeyPEM      string        `env:"OIDC_SIGNING_KEY_PEM"`
	OIDCSigningKeyFile     string        `env:"OIDC_SIGNING_KEY_FILE"`
	OIDCKeyEncryptionKey   string        `env:"OIDC_KEY_ENCRYPTION_KEY"`
	OIDCEmailVerified      bool          `env:"OIDC_EMAIL_VERIFIED" default:"false"`
	AllowInsecurePublicURL bool          `env:"ALLOW_INSECURE_PUBLIC_URL" default:"false"`
}

func (r *rawConfig) Validate() error {
	if r.SessionTTL <= 0 {
		return fmt.Errorf("VOUCH_SESSION_TTL must be positive, got %v", r.SessionTTL)
	}
	return nil
}

// Load reads configuration from environment variables (and optional .env / /etc/vouch/vouch.env).
func Load() (*Config, error) {
	return LoadWithEnvFile("")
}

// LoadWithEnvFile loads configuration, preferring an explicit envFile if provided.
func LoadWithEnvFile(envFile string) (*Config, error) {
	fileEnv := make(map[string]string)
	if strings.TrimSpace(envFile) != "" {
		if err := parseDotEnvFile(envFile, fileEnv); err != nil {
			return nil, fmt.Errorf("load env file %q: %w", envFile, err)
		}
	} else {
		_ = parseDotEnvFile(".env", fileEnv)
		if !hasNonBlankEnv("VOUCH_DATABASE_URL", fileEnv) {
			_ = parseDotEnvFile("/etc/vouch/vouch.env", fileEnv)
		}
	}

	raw, err := gpconfig.Load[rawConfig](gpconfig.Options{
		EnvPrefix: "VOUCH_",
		LookupEnv: func(key string) (string, bool) {
			return lookupEnvWithFallback(key, fileEnv)
		},
	})
	if err != nil {
		return nil, err
	}

	publicURL := strings.TrimRight(strings.TrimSpace(raw.PublicURL), "/")
	parsedURL, err := url.Parse(publicURL)
	if err != nil || parsedURL.Scheme == "" || parsedURL.Host == "" {
		return nil, fmt.Errorf("invalid VOUCH_PUBLIC_URL: %q", raw.PublicURL)
	}
	if err := validateIssuerURL(parsedURL, raw.AllowInsecurePublicURL); err != nil {
		return nil, err
	}

	cfg := &Config{
		ListenAddr:           raw.ListenAddr,
		DatabaseURL:          strings.TrimSpace(raw.DatabaseURL),
		PublicURL:            publicURL,
		PublicHost:           strings.ToLower(parsedURL.Hostname()),
		CookieName:           raw.CookieName,
		CookieDomain:         strings.TrimSpace(raw.CookieDomain),
		CookieSecure:         raw.CookieSecure,
		SessionTTL:           raw.SessionTTL,
		SessionSliding:       raw.SessionSliding,
		AutoMigrate:          raw.AutoMigrate,
		InitAdminUser:        raw.InitAdminUser,
		InitAdminPassword:    raw.InitAdminPassword,
		SuperAdminRole:       raw.SuperAdminRole,
		LogLevel:             strings.ToLower(strings.TrimSpace(raw.LogLevel)),
		MCPReadOnly:          raw.MCPReadOnly,
		OIDCSigningKeyPEM:    strings.ReplaceAll(strings.TrimSpace(raw.OIDCSigningKeyPEM), `\n`, "\n"),
		OIDCSigningKeyFile:   strings.TrimSpace(raw.OIDCSigningKeyFile),
		OIDCKeyEncryptionKey: strings.TrimSpace(raw.OIDCKeyEncryptionKey),
		OIDCEmailVerified:    raw.OIDCEmailVerified,
	}

	for _, d := range raw.AllowedRedirectDomains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d != "" {
			cfg.AllowedRedirectDomains = append(cfg.AllowedRedirectDomains, d)
		}
	}
	if cfg.CookieDomain != "" {
		cfg.AllowedRedirectDomains = append(cfg.AllowedRedirectDomains, strings.ToLower(cfg.CookieDomain))
	}
	if cfg.PublicHost != "" {
		cfg.AllowedRedirectDomains = append(cfg.AllowedRedirectDomains, cfg.PublicHost)
	}

	for _, p := range raw.TrustedProxies {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.Contains(p, "/") {
			addr, err := netip.ParseAddr(p)
			if err != nil {
				return nil, fmt.Errorf("invalid VOUCH_TRUSTED_PROXIES entry %q: %w", p, err)
			}
			bits := 32
			if addr.Is6() {
				bits = 128
			}
			cfg.TrustedProxies = append(cfg.TrustedProxies, netip.PrefixFrom(addr, bits))
			continue
		}
		prefix, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, fmt.Errorf("invalid VOUCH_TRUSTED_PROXIES entry %q: %w", p, err)
		}
		cfg.TrustedProxies = append(cfg.TrustedProxies, prefix)
	}

	return cfg, nil
}

// validateIssuerURL enforces OIDC Discovery 1.0 Section 3: the issuer MUST use the https scheme with no
// query or fragment. Plain http is only accepted for loopback hosts or when explicitly allowed.
func validateIssuerURL(u *url.URL, allowInsecure bool) error {
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("invalid VOUCH_PUBLIC_URL %q: issuer must not contain query or fragment", u.String())
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		host := strings.ToLower(u.Hostname())
		if host == "localhost" || allowInsecure {
			return nil
		}
		if addr, err := netip.ParseAddr(host); err == nil && addr.IsLoopback() {
			return nil
		}
		return fmt.Errorf("invalid VOUCH_PUBLIC_URL %q: OIDC issuer must use https (set VOUCH_ALLOW_INSECURE_PUBLIC_URL=true to override)", u.String())
	default:
		return fmt.Errorf("invalid VOUCH_PUBLIC_URL %q: unsupported scheme", u.String())
	}
}

func (c *Config) IsTrustedProxy(ipStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range c.TrustedProxies {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func hasNonBlankEnv(key string, fileEnv map[string]string) bool {
	_, ok := lookupEnvWithFallback(key, fileEnv)
	return ok
}

// lookupEnvWithFallback checks process env first, then .env values, treating blank values as unset
// so .env fallbacks and goparts/config default tags remain effective for empty env placeholders.
func lookupEnvWithFallback(key string, fileEnv map[string]string) (string, bool) {
	if v, ok := os.LookupEnv(key); ok && strings.TrimSpace(v) != "" {
		if key == "VOUCH_INIT_ADMIN_PASSWORD" {
			return v, true
		}
		return strings.TrimSpace(v), true
	}
	if v, ok := fileEnv[key]; ok && strings.TrimSpace(v) != "" {
		if key == "VOUCH_INIT_ADMIN_PASSWORD" {
			return v, true
		}
		return strings.TrimSpace(v), true
	}
	return "", false
}

// parseDotEnvFile parses a minimal KEY=VALUE file into dst without overwriting existing entries.
func parseDotEnvFile(path string, dst map[string]string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		v = strings.Trim(v, `"'`)
		if k == "" {
			continue
		}
		if _, exists := dst[k]; !exists {
			dst[k] = v
		}
	}
	return scanner.Err()
}
