package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"vouch/internal/model"
	"vouch/internal/service"
)

func setPublicCORS(w http.ResponseWriter, methods string) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", methods)
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
}

// OAuthCORSPreflight handles CORS preflight for cross-origin public OIDC/OAuth endpoints.
func (h *Handler) OAuthCORSPreflight(methods string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		setPublicCORS(w, methods)
		w.Header().Set("Access-Control-Max-Age", "3600")
		w.WriteHeader(http.StatusNoContent)
	}
}

// OAuthProtectedResourceMetadata implements RFC 9728 (`/.well-known/oauth-protected-resource`).
func (h *Handler) OAuthProtectedResourceMetadata(w http.ResponseWriter, _ *http.Request) {
	setPublicCORS(w, "GET, OPTIONS")
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 h.cfg.PublicURL + "/mcp",
		"authorization_servers":    []string{h.cfg.PublicURL},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         []string{"auditor", "operator", "admin"},
	})
}

// OAuthAuthorizationServerMetadata implements OpenID Connect Discovery 1.0 & RFC 8414
// (`/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server`).
func (h *Handler) OAuthAuthorizationServerMetadata(w http.ResponseWriter, _ *http.Request) {
	setPublicCORS(w, "GET, OPTIONS")
	w.Header().Set("Cache-Control", "public, max-age=300")
	pub := h.cfg.PublicURL
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                pub,
		"authorization_endpoint":                pub + "/oauth/authorize",
		"token_endpoint":                        pub + "/oauth/token",
		"userinfo_endpoint":                     pub + "/oauth/userinfo",
		"jwks_uri":                              pub + "/.well-known/jwks.json",
		"registration_endpoint":                 pub + "/oauth/register",
		"revocation_endpoint":                   pub + "/oauth/revoke",
		"end_session_endpoint":                  pub + "/oauth/logout",
		"response_types_supported":              []string{"code"},
		"response_modes_supported":              []string{"query"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"scopes_supported":                      []string{"openid", "profile", "email", "roles", "groups", "offline_access", "auditor", "operator", "admin"},
		"claims_supported": []string{
			"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "at_hash",
			"preferred_username", "name", "updated_at", "email", "email_verified",
			"roles", "groups", "app_code", "app_role",
		},
	})
}

// OIDCJWKS implements RFC 7517 (`GET /.well-known/jwks.json`).
func (h *Handler) OIDCJWKS(w http.ResponseWriter, r *http.Request) {
	setPublicCORS(w, "GET, OPTIONS")
	if h.svc == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "OIDC service not initialized")
		return
	}
	keys, err := h.svc.GetJWKS(r.Context())
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, map[string]any{
		"keys": keys,
	})
}

// OAuthAuthorize handles GET /oauth/authorize for both OIDC Core 1.0 and MCP OAuth 2.1.
// When interactive consent or error presentation is needed, it delegates to spaFallback to render OAuthAuthorizeView.
func (h *Handler) OAuthAuthorize(spaFallback http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		renderSPA := func() {
			if spaFallback != nil {
				spaFallback.ServeHTTP(w, r)
				return
			}
			writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "invalid authorization request")
		}

		if h.svc == nil {
			renderSPA()
			return
		}

		q := r.URL.Query()
		params := service.OAuthAuthorizeParams{
			ClientID:            q.Get("client_id"),
			RedirectURI:         q.Get("redirect_uri"),
			ResponseType:        q.Get("response_type"),
			CodeChallenge:       q.Get("code_challenge"),
			CodeChallengeMethod: q.Get("code_challenge_method"),
			Scope:               q.Get("scope"),
			State:               q.Get("state"),
			Nonce:               q.Get("nonce"),
			Prompt:              q.Get("prompt"),
			MaxAge:              q.Get("max_age"),
			Resource:            q.Get("resource"),
		}

		client, err := h.svc.ValidateOAuthAuthorizeParams(r.Context(), params)
		if err != nil {
			// If client_id or redirect_uri itself is invalid, NEVER redirect to untrusted redirect_uri.
			if client == nil {
				renderSPA()
				return
			}
			errCode := "invalid_request"
			switch {
			case errors.Is(err, service.ErrOAuthUnsupportedRespType):
				errCode = "unsupported_response_type"
			case errors.Is(err, service.ErrOAuthInvalidScope):
				errCode = "invalid_scope"
			}
			if target, buildErr := service.BuildOAuthErrorRedirect(params.RedirectURI, errCode, err.Error(), params.State); buildErr == nil {
				http.Redirect(w, r, target, http.StatusFound)
				return
			}
			renderSPA()
			return
		}

		promptParts := strings.Fields(params.Prompt)
		promptNone := containsString(promptParts, "none")
		promptLogin := containsString(promptParts, "login")
		promptConsent := containsString(promptParts, "consent")
		maxAgeSec, hasMaxAge, _ := service.ParseMaxAge(params.MaxAge)

		swu, _, authErr := h.svc.AuthenticateSession(r.Context(), h.readSessionCookie(r))
		if authErr != nil {
			h.logger.Error("oauth authorize session check failed", "err", authErr)
			renderSPA()
			return
		}

		needsReauth := promptLogin
		if !needsReauth && swu != nil && hasMaxAge {
			if time.Since(swu.Session.CreatedAt) > time.Duration(maxAgeSec)*time.Second {
				needsReauth = true
			}
		}

		if swu == nil || needsReauth {
			if promptNone {
				if target, buildErr := service.BuildOAuthErrorRedirect(params.RedirectURI, "login_required", "User authentication is required", params.State); buildErr == nil {
					http.Redirect(w, r, target, http.StatusFound)
					return
				}
			}
			returnURL := buildPostLoginAuthorizeURL(r.URL, promptLogin)
			loginQ := url.Values{}
			loginQ.Set("redirect", returnURL)
			if needsReauth {
				loginQ.Set("reauth", "1")
			}
			http.Redirect(w, r, "/login?"+loginQ.Encode(), http.StatusFound)
			return
		}

		// User is authenticated and auth_time satisfies max_age.
		if client.ClientType == model.OAuthClientTypeOIDC {
			_, _, allowed, accessErr := h.svc.ResolveUserOIDCAppAccess(r.Context(), &swu.User, client)
			if accessErr != nil {
				h.logger.Error("oidc app access check failed", "client_id", client.ClientID, "err", accessErr)
				renderSPA()
				return
			}
			if !allowed {
				if promptNone {
					if target, buildErr := service.BuildOAuthErrorRedirect(params.RedirectURI, "access_denied", "User does not have access to this application", params.State); buildErr == nil {
						http.Redirect(w, r, target, http.StatusFound)
						return
					}
				}
				// Show friendly SPA no-permission screen with Deny / Switch Account options.
				renderSPA()
				return
			}

			if client.SkipConsent && !promptConsent {
				redirectURL, appErr := h.svc.ApproveOAuthAuthorization(
					r.Context(), &swu.User, params, "", swu.Session.CreatedAt, h.clientIP(r), r.UserAgent(),
				)
				if appErr != nil {
					if target, buildErr := service.BuildOAuthErrorRedirect(params.RedirectURI, "server_error", appErr.Error(), params.State); buildErr == nil {
						http.Redirect(w, r, target, http.StatusFound)
						return
					}
					renderSPA()
					return
				}
				http.Redirect(w, r, redirectURL, http.StatusFound)
				return
			}

			if promptNone {
				if target, buildErr := service.BuildOAuthErrorRedirect(params.RedirectURI, "consent_required", "User consent is required", params.State); buildErr == nil {
					http.Redirect(w, r, target, http.StatusFound)
					return
				}
			}
			renderSPA()
			return
		}

		// MCP OAuth 2.1 client always requires explicit role consent UI.
		if promptNone {
			if target, buildErr := service.BuildOAuthErrorRedirect(params.RedirectURI, "consent_required", "User consent is required", params.State); buildErr == nil {
				http.Redirect(w, r, target, http.StatusFound)
				return
			}
		}
		renderSPA()
	}
}

func buildPostLoginAuthorizeURL(orig *url.URL, stripPromptLogin bool) string {
	q := orig.Query()
	if stripPromptLogin {
		parts := strings.Fields(q.Get("prompt"))
		kept := make([]string, 0, len(parts))
		for _, p := range parts {
			if p != "login" {
				kept = append(kept, p)
			}
		}
		if len(kept) == 0 {
			q.Del("prompt")
		} else {
			q.Set("prompt", strings.Join(kept, " "))
		}
	}
	encoded := q.Encode()
	if encoded == "" {
		return orig.Path
	}
	return orig.Path + "?" + encoded
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// OAuthRegister implements RFC 7591 Dynamic Client Registration (`POST /oauth/register`).
func (h *Handler) OAuthRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClientName              string   `json:"client_name"`
		RedirectURIs            []string `json:"redirect_uris"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	}
	defer r.Body.Close()
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_client_metadata", "invalid JSON body")
		return
	}

	c, err := h.svc.RegisterOAuthClient(r.Context(), service.OAuthRegisterInput{
		ClientName:              req.ClientName,
		RedirectURIs:            req.RedirectURIs,
		TokenEndpointAuthMethod: req.TokenEndpointAuthMethod,
	})
	if err != nil {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_client_metadata", err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id":                  c.ClientID,
		"client_name":                c.ClientName,
		"redirect_uris":              c.RedirectURIs,
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": c.TokenEndpointAuthMethod,
		"client_id_issued_at":        c.CreatedAt.Unix(),
	})
}

// OAuthConsentInfo handles GET /api/oauth/consent for the logged-in consent screen.
func (h *Handler) OAuthConsentInfo(w http.ResponseWriter, r *http.Request) {
	swu := currentSession(r)
	q := r.URL.Query()
	info, err := h.svc.GetOAuthConsentInfo(r.Context(), &swu.User, service.OAuthAuthorizeParams{
		ClientID:            q.Get("client_id"),
		RedirectURI:         q.Get("redirect_uri"),
		ResponseType:        q.Get("response_type"),
		CodeChallenge:       q.Get("code_challenge"),
		CodeChallengeMethod: q.Get("code_challenge_method"),
		Scope:               q.Get("scope"),
		State:               q.Get("state"),
		Nonce:               q.Get("nonce"),
		Prompt:              q.Get("prompt"),
		MaxAge:              q.Get("max_age"),
		Resource:            q.Get("resource"),
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_OAUTH_REQUEST", err.Error())
		return
	}
	writeData(w, http.StatusOK, info)
}

// OAuthConsentDecision handles POST /api/oauth/consent (approve or deny).
func (h *Handler) OAuthConsentDecision(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Approve             bool   `json:"approve"`
		Role                string `json:"role"`
		ClientID            string `json:"client_id"`
		RedirectURI         string `json:"redirect_uri"`
		ResponseType        string `json:"response_type"`
		CodeChallenge       string `json:"code_challenge"`
		CodeChallengeMethod string `json:"code_challenge_method"`
		Scope               string `json:"scope"`
		State               string `json:"state"`
		Nonce               string `json:"nonce"`
		Prompt              string `json:"prompt"`
		MaxAge              string `json:"max_age"`
		Resource            string `json:"resource"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体 JSON 格式错误")
		return
	}

	params := service.OAuthAuthorizeParams{
		ClientID:            req.ClientID,
		RedirectURI:         req.RedirectURI,
		ResponseType:        req.ResponseType,
		CodeChallenge:       req.CodeChallenge,
		CodeChallengeMethod: req.CodeChallengeMethod,
		Scope:               req.Scope,
		State:               req.State,
		Nonce:               req.Nonce,
		Prompt:              req.Prompt,
		MaxAge:              req.MaxAge,
		Resource:            req.Resource,
	}

	if !req.Approve {
		redirectURL, err := h.svc.BuildOAuthDenyRedirect(r.Context(), params)
		if err != nil {
			writeError(w, http.StatusBadRequest, "INVALID_OAUTH_REQUEST", err.Error())
			return
		}
		writeData(w, http.StatusOK, map[string]string{"redirect_url": redirectURL})
		return
	}

	swu := currentSession(r)
	redirectURL, err := h.svc.ApproveOAuthAuthorization(
		r.Context(), &swu.User, params, req.Role, swu.Session.CreatedAt, h.clientIP(r), r.UserAgent(),
	)
	if err != nil {
		if errors.Is(err, service.ErrNoMCPPermission) {
			writeError(w, http.StatusForbidden, "NO_MCP_PERMISSION", "当前账号未获得 vouch-mcp 调用权限")
			return
		}
		if errors.Is(err, service.ErrNoAppPermission) {
			writeError(w, http.StatusForbidden, "NO_APP_PERMISSION", "当前账号无权访问该应用")
			return
		}
		writeError(w, http.StatusBadRequest, "INVALID_OAUTH_REQUEST", err.Error())
		return
	}
	writeData(w, http.StatusOK, map[string]string{"redirect_url": redirectURL})
}

func extractClientCredentials(r *http.Request, bodyClientID, bodyClientSecret string) (clientID, clientSecret string, usedBasic bool) {
	clientID = bodyClientID
	clientSecret = bodyClientSecret
	if basicUser, basicPass, ok := r.BasicAuth(); ok {
		usedBasic = true
		if unesc, err := url.QueryUnescape(basicUser); err == nil {
			basicUser = unesc
		}
		if unesc, err := url.QueryUnescape(basicPass); err == nil {
			basicPass = unesc
		}
		if clientID == "" {
			clientID = basicUser
		}
		if clientSecret == "" {
			clientSecret = basicPass
		}
	}
	return clientID, clientSecret, usedBasic
}

// OAuthToken handles POST /oauth/token (authorization_code & refresh_token for both OIDC and MCP OAuth 2.1).
func (h *Handler) OAuthToken(w http.ResponseWriter, r *http.Request) {
	setPublicCORS(w, "POST, OPTIONS")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	var grantType, clientID, clientSecret, code, redirectURI, codeVerifier, refreshToken string

	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		var body struct {
			GrantType    string `json:"grant_type"`
			ClientID     string `json:"client_id"`
			ClientSecret string `json:"client_secret"`
			Code         string `json:"code"`
			RedirectURI  string `json:"redirect_uri"`
			CodeVerifier string `json:"code_verifier"`
			RefreshToken string `json:"refresh_token"`
		}
		defer r.Body.Close()
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
			writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload")
			return
		}
		grantType = body.GrantType
		clientID = body.ClientID
		clientSecret = body.ClientSecret
		code = body.Code
		redirectURI = body.RedirectURI
		codeVerifier = body.CodeVerifier
		refreshToken = body.RefreshToken
	} else {
		if err := r.ParseForm(); err != nil {
			writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "failed to parse form body")
			return
		}
		grantType = r.FormValue("grant_type")
		clientID = r.FormValue("client_id")
		clientSecret = r.FormValue("client_secret")
		code = r.FormValue("code")
		redirectURI = r.FormValue("redirect_uri")
		codeVerifier = r.FormValue("code_verifier")
		refreshToken = r.FormValue("refresh_token")
	}

	clientID, clientSecret, usedBasic := extractClientCredentials(r, clientID, clientSecret)

	var (
		res *service.OAuthTokenResponse
		err error
	)
	switch grantType {
	case "authorization_code":
		res, err = h.svc.ExchangeOAuthAuthorizationCode(r.Context(), clientID, clientSecret, code, redirectURI, codeVerifier, h.clientIP(r), r.UserAgent())
	case "refresh_token":
		res, err = h.svc.RefreshOAuthToken(r.Context(), clientID, clientSecret, refreshToken, h.clientIP(r), r.UserAgent())
	default:
		writeOAuthErr(w, http.StatusBadRequest, "unsupported_grant_type", "only authorization_code and refresh_token are supported")
		return
	}

	if err != nil {
		status := http.StatusBadRequest
		codeStr := "invalid_grant"
		if errors.Is(err, service.ErrOAuthInvalidReq) {
			codeStr = "invalid_request"
		} else if errors.Is(err, service.ErrOAuthInvalidClient) {
			codeStr = "invalid_client"
			if usedBasic {
				status = http.StatusUnauthorized
				w.Header().Set("WWW-Authenticate", `Basic realm="vouch"`)
			}
		}
		writeOAuthErr(w, status, codeStr, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, res)
}

// OIDCUserInfo handles GET & POST /oauth/userinfo per OIDC Core 1.0 Section 5.3.
func (h *Handler) OIDCUserInfo(w http.ResponseWriter, r *http.Request) {
	setPublicCORS(w, "GET, POST, OPTIONS")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	var rawToken string
	if authz := strings.TrimSpace(r.Header.Get("Authorization")); authz != "" {
		if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
			rawToken = strings.TrimSpace(authz[7:])
		}
	}
	if rawToken == "" && r.Method == http.MethodPost {
		_ = r.ParseForm()
		rawToken = strings.TrimSpace(r.FormValue("access_token"))
	}
	if rawToken == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="vouch", error="invalid_token", error_description="missing access token"`)
		writeOAuthErr(w, http.StatusUnauthorized, "invalid_token", "missing bearer access token")
		return
	}

	claims, err := h.svc.GetOIDCUserInfo(r.Context(), rawToken)
	if err != nil {
		if errors.Is(err, service.ErrOIDCInvalidToken) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="vouch", error="invalid_token", error_description="access token is invalid or expired"`)
			writeOAuthErr(w, http.StatusUnauthorized, "invalid_token", "access token is invalid, expired, or revoked")
			return
		}
		h.handleServiceErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, claims)
}

// OAuthRevoke handles POST /oauth/revoke per RFC 7009.
func (h *Handler) OAuthRevoke(w http.ResponseWriter, r *http.Request) {
	setPublicCORS(w, "POST, OPTIONS")
	w.Header().Set("Cache-Control", "no-store")

	var token, hint, clientID, clientSecret string
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		var body struct {
			Token         string `json:"token"`
			TokenTypeHint string `json:"token_type_hint"`
			ClientID      string `json:"client_id"`
			ClientSecret  string `json:"client_secret"`
		}
		defer r.Body.Close()
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
			writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "invalid JSON payload")
			return
		}
		token = body.Token
		hint = body.TokenTypeHint
		clientID = body.ClientID
		clientSecret = body.ClientSecret
	} else {
		if err := r.ParseForm(); err != nil {
			writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "failed to parse form body")
			return
		}
		token = r.FormValue("token")
		hint = r.FormValue("token_type_hint")
		clientID = r.FormValue("client_id")
		clientSecret = r.FormValue("client_secret")
	}

	clientID, clientSecret, usedBasic := extractClientCredentials(r, clientID, clientSecret)
	if err := h.svc.RevokeOAuthToken(r.Context(), clientID, clientSecret, token, hint); err != nil {
		if errors.Is(err, service.ErrOAuthInvalidClient) {
			status := http.StatusBadRequest
			if usedBasic {
				status = http.StatusUnauthorized
				w.Header().Set("WWW-Authenticate", `Basic realm="vouch"`)
			}
			writeOAuthErr(w, status, "invalid_client", err.Error())
			return
		}
		writeOAuthErr(w, http.StatusInternalServerError, "server_error", "failed to revoke token")
		return
	}
	w.WriteHeader(http.StatusOK)
}

// OIDCEndSession implements OpenID Connect RP-Initiated Logout 1.0 (`GET/POST /oauth/logout`).
func (h *Handler) OIDCEndSession(w http.ResponseWriter, r *http.Request) {
	var idTokenHint, postLogoutURI, state, clientID string
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		idTokenHint = r.FormValue("id_token_hint")
		postLogoutURI = r.FormValue("post_logout_redirect_uri")
		state = r.FormValue("state")
		clientID = r.FormValue("client_id")
	} else {
		q := r.URL.Query()
		idTokenHint = q.Get("id_token_hint")
		postLogoutURI = q.Get("post_logout_redirect_uri")
		state = q.Get("state")
		clientID = q.Get("client_id")
	}

	if h.svc != nil {
		if swu, _, err := h.svc.AuthenticateSession(r.Context(), h.readSessionCookie(r)); err == nil && swu != nil {
			_ = h.svc.Logout(r.Context(), swu, h.clientIP(r), r.UserAgent())
		}
	}
	h.clearSessionCookie(w)

	target := "/login"
	if h.svc != nil {
		if validated := h.svc.ResolveOIDCLogoutRedirect(r.Context(), idTokenHint, clientID, postLogoutURI, state); validated != "" {
			target = validated
		}
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func writeOAuthErr(w http.ResponseWriter, status int, errCode, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             errCode,
		"error_description": desc,
	})
}
