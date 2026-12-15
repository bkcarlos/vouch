package security

import (
	"net/url"
	"strings"
)

// ValidateRedirectURL guards against Open Redirect attacks.
// It returns a safe redirect URL, or fallback ("/portal") when invalid.
func ValidateRedirectURL(raw string, allowedDomains []string, appHosts []string, allowHTTP bool, fallback string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}

	// Disallow control characters and backslashes that browsers may normalize unexpectedly.
	if strings.ContainsAny(raw, "\r\n\t\\") {
		return fallback
	}

	// Allow safe relative paths starting with single '/'.
	if strings.HasPrefix(raw, "/") {
		if strings.HasPrefix(raw, "//") {
			return fallback
		}
		return raw
	}

	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fallback
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(allowHTTP && scheme == "http") {
		return fallback
	}

	host := strings.ToLower(u.Hostname())
	if host == "" {
		return fallback
	}

	for _, allowed := range allowedDomains {
		if hostMatchesRule(host, allowed) {
			return raw
		}
	}
	for _, ah := range appHosts {
		if ah != "" && ah != "*" && hostMatchesRule(host, ah) {
			return raw
		}
	}

	return fallback
}

func hostMatchesRule(host, rule string) bool {
	rule = strings.ToLower(strings.TrimSpace(rule))
	if rule == "" {
		return false
	}
	if strings.HasPrefix(rule, ".") {
		trimmed := strings.TrimPrefix(rule, ".")
		return host == trimmed || strings.HasSuffix(host, rule)
	}
	return host == rule
}
