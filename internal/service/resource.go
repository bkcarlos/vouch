package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"

	"vouch/internal/model"
	"vouch/internal/repository"
)

var (
	// ErrOAuthInvalidTarget maps to RFC 8707 Section 2 / 2.2 `invalid_target`.
	ErrOAuthInvalidTarget = errors.New("invalid_target")
)

var defaultResourceAdvertisedScopes = []string{
	"openid",
	"profile",
	"email",
	"roles",
}

// ProtectedResourceMetadata implements RFC 9728 Section 2 JSON metadata.
type ProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ScopesSupported        []string `json:"scopes_supported"`
	ResourceName           string   `json:"resource_name,omitempty"`
}

// CanonicalizeResourceURI validates and normalizes an RFC 8707 / RFC 9728 resource identifier:
//   - must be an absolute https:// URI (or http://localhost / loopback IP for local development)
//   - must not contain userinfo, query string, or fragment
//   - scheme and host are lowercased, default ports (:443 / :80) and trailing slashes are stripped
func CanonicalizeResourceURI(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if strings.ContainsAny(raw, "\r\n\t ") {
		return "", errors.New("resource URI must not contain whitespace")
	}
	if strings.Contains(raw, "#") {
		return "", errors.New("resource URI must not contain a fragment")
	}
	if strings.Contains(raw, "?") {
		return "", errors.New("resource URI must not contain a query string")
	}

	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return "", errors.New("resource URI must be an absolute URI with scheme and host")
	}
	if u.User != nil {
		return "", errors.New("resource URI must not contain userinfo")
	}

	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", errors.New("resource URI must contain a valid host")
	}

	switch scheme {
	case "https":
	case "http":
		isLocal := host == "localhost"
		if !isLocal {
			if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
				isLocal = true
			}
		}
		if !isLocal {
			return "", errors.New("resource URI must use https (plain http is only allowed for localhost or loopback)")
		}
	default:
		return "", fmt.Errorf("unsupported resource URI scheme %q", scheme)
	}

	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}

	normHost := host
	if port != "" {
		normHost = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		// IPv6 literal without explicit port.
		normHost = "[" + host + "]"
	}

	cleanPath := strings.TrimRight(u.EscapedPath(), "/")
	return scheme + "://" + normHost + cleanPath, nil
}

// NormalizeSingleResourceParam parses one or more RFC 8707 `resource` parameters from query/form values.
// Repeated identical values are deduplicated; distinct multiple resources are rejected with invalid_target.
func NormalizeSingleResourceParam(values []string) (string, error) {
	var canonical string
	for _, raw := range values {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		norm, err := CanonicalizeResourceURI(raw)
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrOAuthInvalidTarget, err)
		}
		if canonical == "" {
			canonical = norm
		} else if canonical != norm {
			return "", fmt.Errorf("%w: multiple distinct resource indicators are not supported", ErrOAuthInvalidTarget)
		}
	}
	return canonical, nil
}

func normalizeResourceScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return []string{}, nil
	}
	if len(scopes) > 32 {
		return nil, validationErr("资源服务器 Scope 数量不能超过 32 个")
	}
	out := make([]string, 0, len(scopes))
	seen := make(map[string]struct{}, len(scopes))
	for _, sc := range scopes {
		sc = strings.TrimSpace(sc)
		if sc == "" {
			continue
		}
		if len(sc) > 64 || strings.ContainsAny(sc, " \t\r\n") {
			return nil, validationErr("无效的资源服务器 Scope: %q", sc)
		}
		if _, dup := seen[sc]; !dup {
			seen[sc] = struct{}{}
			out = append(out, sc)
		}
	}
	return out, nil
}

// BuiltinMCPResourceURI returns the canonical RFC 8707 / RFC 9728 resource URI for Vouch's built-in /mcp server.
func (s *Service) BuiltinMCPResourceURI() string {
	if s.cfg == nil || s.cfg.PublicURL == "" {
		return ""
	}
	raw := strings.TrimRight(s.cfg.PublicURL, "/") + "/mcp"
	if norm, err := CanonicalizeResourceURI(raw); err == nil {
		return norm
	}
	return raw
}

// IsBuiltinMCPResource reports whether a canonical resource URI targets Vouch's built-in vouch-mcp endpoint.
func (s *Service) IsBuiltinMCPResource(canonical string) bool {
	if canonical == "" {
		return true
	}
	builtin := s.BuiltinMCPResourceURI()
	return builtin != "" && canonical == builtin
}

// ResolveTargetResourceApp validates an RFC 8707 `resource` parameter and resolves the registered App if external.
// Returns (nil, "", nil) when resource is empty, or (nil, builtinURI, nil) for built-in vouch-mcp on MCP clients.
func (s *Service) ResolveTargetResourceApp(ctx context.Context, client *model.OAuthClient, rawResource string) (*model.App, string, error) {
	canonical, err := CanonicalizeResourceURI(rawResource)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrOAuthInvalidTarget, err)
	}
	if canonical == "" {
		return nil, "", nil
	}
	if client != nil && client.ClientType == model.OAuthClientTypeMCP && s.IsBuiltinMCPResource(canonical) {
		return nil, canonical, nil
	}
	if s.repo == nil {
		return nil, "", fmt.Errorf("%w: unknown resource server %q", ErrOAuthInvalidTarget, canonical)
	}

	app, err := s.repo.GetAppByResourceURI(ctx, canonical)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, "", fmt.Errorf("%w: unknown resource server %q", ErrOAuthInvalidTarget, canonical)
		}
		return nil, "", err
	}
	if !app.Enabled {
		return nil, "", fmt.Errorf("%w: resource server %q is disabled", ErrOAuthInvalidTarget, canonical)
	}
	if client != nil && client.ClientType == model.OAuthClientTypeOIDC && client.AppID != nil && *client.AppID != app.ID {
		return nil, "", fmt.Errorf("%w: client is not authorized for resource %q", ErrOAuthInvalidTarget, canonical)
	}
	return app, app.ResourceURI, nil
}

// validateTokenResource enforces RFC 8707 Section 2.2 during authorization_code and refresh_token exchanges.
func (s *Service) validateTokenResource(client *model.OAuthClient, authorizedResource, requestedResource string) (string, error) {
	reqCanonical, err := CanonicalizeResourceURI(requestedResource)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrOAuthInvalidTarget, err)
	}
	authCanonical := strings.TrimSpace(authorizedResource)
	if authCanonical != "" {
		if reqCanonical != "" && reqCanonical != authCanonical {
			return "", fmt.Errorf("%w: resource does not match authorization grant", ErrOAuthInvalidTarget)
		}
		return authCanonical, nil
	}
	if reqCanonical == "" {
		return "", nil
	}
	if client != nil && client.ClientType == model.OAuthClientTypeMCP && s.IsBuiltinMCPResource(reqCanonical) {
		return reqCanonical, nil
	}
	return "", fmt.Errorf("%w: resource was not included in the authorization request", ErrOAuthInvalidTarget)
}

// resolveResourceScopes resolves the granted scopes for an external MCP / OAuth 2.1 Resource Server.
// When the client omits `scope`, sensible defaults are granted so RBAC & identity claims are populated.
func resolveResourceScopes(requestedScope string, configuredScopes []string) ([]string, error) {
	allowedSet := make(map[string]struct{})
	var defaultGranted []string

	if len(configuredScopes) > 0 {
		for _, sc := range configuredScopes {
			sc = strings.TrimSpace(sc)
			if sc != "" {
				allowedSet[sc] = struct{}{}
				defaultGranted = append(defaultGranted, sc)
			}
		}
		// Always allow offline_access if requested by standard OAuth/OIDC clients.
		allowedSet["offline_access"] = struct{}{}
	} else {
		for _, sc := range standardOIDCScopes {
			allowedSet[sc] = struct{}{}
		}
		defaultGranted = append([]string(nil), defaultResourceAdvertisedScopes...)
	}

	reqParts := strings.Fields(requestedScope)
	if len(reqParts) == 0 {
		return defaultGranted, nil
	}

	seen := make(map[string]struct{}, len(reqParts))
	granted := make([]string, 0, len(reqParts))
	for _, sc := range reqParts {
		if _, dup := seen[sc]; dup {
			continue
		}
		if _, ok := allowedSet[sc]; ok {
			seen[sc] = struct{}{}
			granted = append(granted, sc)
		}
	}
	if len(granted) == 0 {
		return nil, fmt.Errorf("%w: no requested scope is permitted for this resource", ErrOAuthInvalidScope)
	}
	return granted, nil
}

// GetProtectedResourceMetadataByAppCode returns RFC 9728 Protected Resource Metadata for a registered external resource App.
func (s *Service) GetProtectedResourceMetadataByAppCode(ctx context.Context, code string) (*ProtectedResourceMetadata, error) {
	code = strings.TrimSpace(code)
	if code == "" || s.repo == nil {
		return nil, repository.ErrNotFound
	}
	app, err := s.repo.GetAppByCode(ctx, code)
	if err != nil {
		return nil, err
	}
	if !app.Enabled || strings.TrimSpace(app.ResourceURI) == "" {
		return nil, repository.ErrNotFound
	}
	scopes := append([]string(nil), app.ResourceScopes...)
	if len(scopes) == 0 {
		scopes = append([]string(nil), defaultResourceAdvertisedScopes...)
	}
	return &ProtectedResourceMetadata{
		Resource:               app.ResourceURI,
		AuthorizationServers:   []string{s.cfg.PublicURL},
		BearerMethodsSupported: []string{"header"},
		ScopesSupported:        scopes,
		ResourceName:           app.Name,
	}, nil
}

// GetBuiltinMCPProtectedResourceMetadata returns RFC 9728 Protected Resource Metadata for built-in vouch-mcp.
func (s *Service) GetBuiltinMCPProtectedResourceMetadata() *ProtectedResourceMetadata {
	return &ProtectedResourceMetadata{
		Resource:               s.BuiltinMCPResourceURI(),
		AuthorizationServers:   []string{s.cfg.PublicURL},
		BearerMethodsSupported: []string{"header"},
		ScopesSupported:        []string{model.MCPRoleAuditor, model.MCPRoleOperator, model.MCPRoleAdmin},
		ResourceName:           "Vouch MCP",
	}
}
