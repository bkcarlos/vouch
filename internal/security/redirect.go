package security

import (
	"net"
	"net/url"
	"strings"

	"vouch/internal/model"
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

// NormalizeHost strips port and lowercases a Host header value.
func NormalizeHost(rawHost string) string {
	rawHost = strings.TrimSpace(rawHost)
	if rawHost == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(rawHost); err == nil {
		return strings.ToLower(h)
	}
	return strings.ToLower(strings.Trim(rawHost, "[]"))
}

// ExtractPath strips query string and fragment from a request URI.
func ExtractPath(rawURI string) string {
	if rawURI == "" {
		return "/"
	}
	if idx := strings.IndexAny(rawURI, "?#"); idx >= 0 {
		rawURI = rawURI[:idx]
	}
	if !strings.HasPrefix(rawURI, "/") {
		return "/" + rawURI
	}
	return rawURI
}

// MatchApp finds the best-matching enabled app for the given host and URI.
// Priority: exact host over wildcard '*'; within same host specificity, longest boundary-safe path prefix wins.
func MatchApp(apps []model.App, rawHost, rawURI string) *model.App {
	host := NormalizeHost(rawHost)
	path := ExtractPath(rawURI)

	var best *model.App
	bestExactHost := false
	bestPrefixLen := -1

	for i := range apps {
		app := &apps[i]
		if !app.Enabled {
			continue
		}

		ruleHost := NormalizeHost(app.MatchHost)
		if ruleHost == "" {
			continue
		}
		exactHost := false
		if ruleHost == "*" {
			exactHost = false
		} else if ruleHost == host {
			exactHost = true
		} else {
			continue
		}

		prefix := app.MatchPathPrefix
		if prefix == "" {
			prefix = "/"
		}
		if !pathMatchesPrefix(path, prefix) {
			continue
		}

		prefixLen := len(strings.TrimRight(prefix, "/"))
		if prefix == "/" {
			prefixLen = 0
		}

		if best == nil ||
			(exactHost && !bestExactHost) ||
			(exactHost == bestExactHost && prefixLen > bestPrefixLen) {
			best = app
			bestExactHost = exactHost
			bestPrefixLen = prefixLen
		}
	}

	return best
}

// pathMatchesPrefix ensures '/app1' matches '/app1', '/app1/', '/app1/foo', but NOT '/app10'.
func pathMatchesPrefix(path, prefix string) bool {
	if prefix == "/" {
		return true
	}
	normPrefix := strings.TrimRight(prefix, "/")
	if path == normPrefix {
		return true
	}
	return strings.HasPrefix(path, normPrefix+"/")
}
