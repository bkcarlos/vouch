package config

import (
	"bufio"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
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
}

// Load reads configuration from environment variables (and optional .env / /etc/vouch/vouch.env).
func Load() (*Config, error) {
	return LoadWithEnvFile("")
}

// LoadWithEnvFile loads configuration, preferring an explicit envFile if provided.
func LoadWithEnvFile(envFile string) (*Config, error) {
	if strings.TrimSpace(envFile) != "" {
		if err := loadDotEnvStrict(envFile); err != nil {
			return nil, fmt.Errorf("load env file %q: %w", envFile, err)
		}
	} else {
		loadDotEnv(".env")
		if strings.TrimSpace(os.Getenv("VOUCH_DATABASE_URL")) == "" {
			loadDotEnv("/etc/vouch/vouch.env")
		}
	}

	cfg := &Config{
		ListenAddr:        getEnv("VOUCH_LISTEN_ADDR", "127.0.0.1:8080"),
		DatabaseURL:       strings.TrimSpace(os.Getenv("VOUCH_DATABASE_URL")),
		PublicURL:         strings.TrimRight(strings.TrimSpace(getEnv("VOUCH_PUBLIC_URL", "http://localhost:8080")), "/"),
		CookieName:        getEnv("VOUCH_COOKIE_NAME", "vouch_session"),
		CookieDomain:      strings.TrimSpace(os.Getenv("VOUCH_COOKIE_DOMAIN")),
		CookieSecure:      getEnvBool("VOUCH_COOKIE_SECURE", true),
		SessionTTL:        getEnvDuration("VOUCH_SESSION_TTL", 168*time.Hour),
		SessionSliding:    getEnvBool("VOUCH_SESSION_SLIDING", true),
		AutoMigrate:       getEnvBool("VOUCH_AUTO_MIGRATE", true),
		InitAdminUser:     getEnv("VOUCH_INIT_ADMIN_USER", "admin"),
		InitAdminPassword: os.Getenv("VOUCH_INIT_ADMIN_PASSWORD"),
		SuperAdminRole:    getEnv("VOUCH_SUPER_ADMIN_ROLE", "admin"),
		LogLevel:          strings.ToLower(getEnv("VOUCH_LOG_LEVEL", "info")),
		MCPReadOnly:       getEnvBool("VOUCH_MCP_READONLY", false),
	}

	if cfg.DatabaseURL == "" {
		return nil, fmt.Errorf("VOUCH_DATABASE_URL is required")
	}

	parsedURL, err := url.Parse(cfg.PublicURL)
	if err != nil || parsedURL.Scheme == "" || parsedURL.Host == "" {
		return nil, fmt.Errorf("invalid VOUCH_PUBLIC_URL: %q", cfg.PublicURL)
	}
	cfg.PublicHost = strings.ToLower(parsedURL.Hostname())

	rawDomains := os.Getenv("VOUCH_ALLOWED_REDIRECT_DOMAINS")
	for _, d := range strings.Split(rawDomains, ",") {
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

	rawProxies := getEnv("VOUCH_TRUSTED_PROXIES", "127.0.0.1/32,::1/128")
	for _, p := range strings.Split(rawProxies, ",") {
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

func getEnv(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok && strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return fallback
	}
	b, err := strconv.ParseBool(strings.TrimSpace(v))
	if err != nil {
		return fallback
	}
	return b
}

func getEnvDuration(key string, fallback time.Duration) time.Duration {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return fallback
	}
	d, err := time.ParseDuration(strings.TrimSpace(v))
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}

// loadDotEnv parses a minimal KEY=VALUE file without overwriting already-set env vars.
func loadDotEnv(path string) {
	_ = loadDotEnvStrict(path)
}

func loadDotEnvStrict(path string) error {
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
		if _, exists := os.LookupEnv(k); !exists {
			_ = os.Setenv(k, v)
		}
	}
	return scanner.Err()
}
