package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"vouch/internal/model"
	"vouch/internal/repository"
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
	if h.svc != nil {
		writeJSON(w, http.StatusOK, h.svc.GetBuiltinMCPProtectedResourceMetadata())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 h.cfg.PublicURL + "/mcp",
		"authorization_servers":    []string{h.cfg.PublicURL},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         []string{"auditor", "operator", "admin"},
		"resource_name":            "Vouch MCP",
	})
}

// OAuthAppProtectedResourceMetadata serves RFC 9728 Protected Resource Metadata for a registered external MCP / API App
// (`GET /oauth/resource-metadata/{code}`). External resource servers or reverse proxies can proxy their
// `/.well-known/oauth-protected-resource` endpoint directly to this URL.
func (h *Handler) OAuthAppProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	setPublicCORS(w, "GET, OPTIONS")
	if h.svc == nil {
		writeError(w, http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE", "OAuth service not initialized")
		return
	}
	meta, err := h.svc.GetProtectedResourceMetadataByAppCode(r.Context(), chi.URLParam(r, "code"))
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "protected resource not found")
			return
		}
		h.handleServiceErr(w, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, meta)
}

// OAuthAuthorizationServerMetadata implements OpenID Connect Discovery 1.0 & RFC 8414
// (`/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server`).
func (h *Handler) OAuthAuthorizationServerMetadata(w http.ResponseWriter, _ *http.Request) {
	setPublicCORS(w, "GET, OPTIONS")
	w.Header().Set("Cache-Control", "public, max-age=300")
	pub := h.cfg.PublicURL
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                     pub,
		"authorization_endpoint":                     pub + "/oauth/authorize",
		"token_endpoint":                             pub + "/oauth/token",
		"userinfo_endpoint":                          pub + "/oauth/userinfo",
		"jwks_uri":                                   pub + "/.well-known/jwks.json",
		"registration_endpoint":                      pub + "/oauth/register",
		"revocation_endpoint":                        pub + "/oauth/revoke",
		"end_session_endpoint":                       pub + "/oauth/logout",
		"response_types_supported":                   []string{"code"},
		"response_modes_supported":                   []string{"query"},
		"grant_types_supported":                      []string{"authorization_code", "refresh_token"},
		"subject_types_supported":                    []string{"public"},
		"id_token_signing_alg_values_supported":      []string{"RS256"},
		"code_challenge_methods_supported":           []string{"S256"},
		"token_endpoint_auth_methods_supported":      []string{"client_secret_basic", "client_secret_post", "none"},
		"revocation_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"},
		"scopes_supported":                           []string{"openid", "profile", "email", "roles", "groups", "offline_access", "auditor", "operator", "admin"},
		"prompt_values_supported":                    []string{"none", "login", "consent", "select_account"},
		"acr_values_supported":                       []string{"1"},
		"claim_types_supported":                      []string{"normal"},
		"claims_supported": []string{
			"iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "at_hash", "acr", "amr",
			"preferred_username", "name", "updated_at", "email", "email_verified",
			"roles", "groups", "app_code", "app_role",
		},
		// Discovery 1.0 defaults request_uri_parameter_supported to true when omitted: declare explicitly.
		"request_parameter_supported":                    false,
		"request_uri_parameter_supported":                false,
		"claims_parameter_supported":                     false,
		"authorization_response_iss_parameter_supported": true, // RFC 9207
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

// OAuthAuthorize handles GET & POST /oauth/authorize for both OIDC Core 1.0 and MCP OAuth 2.1.
// When interactive consent or error presentation is needed, it delegates to spaFallback to render OAuthAuthorizeView.
func (h *Handler) OAuthAuthorize(spaFallback http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// OIDC Core 3.1.2.1: the authorization endpoint MUST support POST. Normalize to a top-level GET so that the
		// SPA / login round-trips keep the parameters and the SameSite=Lax session cookie is sent.
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "failed to parse form body")
				return
			}
			merged := r.URL.Query()
			for k, v := range r.PostForm {
				merged[k] = v
			}
			http.Redirect(w, r, "/oauth/authorize?"+merged.Encode(), http.StatusSeeOther)
			return
		}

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
			IDTokenHint:         q.Get("id_token_hint"),
			LoginHint:           q.Get("login_hint"),
			Request:             q.Get("request"),
			RequestURI:          q.Get("request_uri"),
			Registration:        q.Get("registration"),
		}

		// redirectErr sends an authorization error response to the (already validated) redirect_uri.
		redirectErr := func(code, desc string) bool {
			target, err := service.BuildOAuthErrorRedirect(params.RedirectURI, h.cfg.PublicURL, code, desc, params.State)
			if err != nil {
				return false
			}
			http.Redirect(w, r, target, http.StatusFound)
			return true
		}

		// Validate multiple RFC 8707 `resource` query parameters if present.
		if len(q["resource"]) > 1 {
			normRes, resErr := service.NormalizeSingleResourceParam(q["resource"])
			if resErr != nil {
				if _, cErr := h.svc.ValidateOAuthClientAndRedirect(r.Context(), params.ClientID, params.RedirectURI); cErr != nil {
					renderSPA()
					return
				}
				code := service.OAuthErrorCode(resErr)
				if !redirectErr(code, oauthErrDescription(code, resErr)) {
					renderSPA()
				}
				return
			}
			params.Resource = normRes
		}

		resolved, err := h.svc.ValidateOAuthAuthorizeParams(r.Context(), params)
		if err != nil {
			// If client_id or redirect_uri itself is invalid, NEVER redirect to untrusted redirect_uri.
			if resolved == nil || resolved.Client == nil {
				renderSPA()
				return
			}
			code := service.OAuthErrorCode(err)
			desc := oauthErrDescription(code, err)
			if code == "server_error" {
				h.logger.Error("oauth authorize validation failed", "client_id", resolved.Client.ClientID, "err", err)
			}
			if !redirectErr(code, desc) {
				renderSPA()
			}
			return
		}
		client := resolved.Client

		promptParts := strings.Fields(params.Prompt)
		promptNone := containsString(promptParts, "none")
		promptLogin := containsString(promptParts, "login")
		promptConsent := containsString(promptParts, "consent")
		promptSelectAccount := containsString(promptParts, "select_account")
		maxAgeSec, hasMaxAge, _ := service.ParseMaxAge(params.MaxAge)

		swu, _, authErr := h.svc.AuthenticateSession(r.Context(), h.readSessionCookie(r))
		if authErr != nil {
			h.logger.Error("oauth authorize session check failed", "err", authErr)
			renderSPA()
			return
		}

		// prompt=select_account is served by the login screen, where the End-User may sign in with another account.
		needsReauth := promptLogin || promptSelectAccount
		if !needsReauth && swu != nil && hasMaxAge {
			if time.Since(swu.Session.CreatedAt) > time.Duration(maxAgeSec)*time.Second {
				needsReauth = true
			}
		}

		// OIDC Core 3.1.2.1: the End-User identified by id_token_hint must be the one currently signed in.
		hintMismatch := false
		if swu != nil && strings.TrimSpace(params.IDTokenHint) != "" && client.ClientType == model.OAuthClientTypeOIDC {
			if claims, hintErr := h.svc.VerifyIDTokenHint(r.Context(), params.IDTokenHint); hintErr == nil {
				if sub, _ := claims["sub"].(string); sub != swu.User.ID.String() {
					hintMismatch = true
					needsReauth = true
				}
			}
		}

		if swu == nil || needsReauth {
			if promptNone {
				if redirectErr("login_required", "End-User authentication is required") {
					return
				}
			}
			returnURL := buildPostLoginAuthorizeURL(r.URL, promptLogin || promptSelectAccount, hintMismatch)
			loginQ := url.Values{}
			loginQ.Set("redirect", returnURL)
			if needsReauth {
				loginQ.Set("reauth", "1")
			}
			if hint := strings.TrimSpace(params.LoginHint); hint != "" && len(hint) <= 255 {
				loginQ.Set("login_hint", hint)
			}
			http.Redirect(w, r, "/login?"+loginQ.Encode(), http.StatusFound)
			return
		}

		// User is authenticated and auth_time satisfies max_age.
		if client.ClientType == model.OAuthClientTypeOIDC {
			_, _, allowed, accessErr := h.svc.ResolveUserOIDCAppAccess(r.Context(), &swu.User, client)
			if accessErr != nil {
				h.logger.Error("oidc app access check failed", "client_id", client.ClientID, "err", accessErr)
				if !redirectErr("server_error", "internal server error") {
					renderSPA()
				}
				return
			}
			if !allowed {
				if promptNone {
					if redirectErr("access_denied", "User does not have access to this application") {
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
					code := service.OAuthErrorCode(appErr)
					if errors.Is(appErr, service.ErrNoAppPermission) {
						code = "access_denied"
					}
					desc := oauthErrDescription(code, appErr)
					if code == "server_error" {
						h.logger.Error("oauth authorize approval failed", "client_id", client.ClientID, "err", appErr)
					}
					if !redirectErr(code, desc) {
						renderSPA()
					}
					return
				}
				http.Redirect(w, r, redirectURL, http.StatusFound)
				return
			}

			if promptNone {
				if redirectErr("consent_required", "User consent is required") {
					return
				}
			}
			renderSPA()
			return
		}

		// External MCP / OAuth 2.1 Resource Server (RFC 8707) via DCR client.
		if resolved.ResourceApp != nil {
			_, allowed, accessErr := h.svc.ResolveUserAppAccess(r.Context(), &swu.User, resolved.ResourceApp)
			if accessErr != nil {
				h.logger.Error("resource server app access check failed", "client_id", client.ClientID, "resource", resolved.CanonicalResource, "err", accessErr)
				if !redirectErr("server_error", "internal server error") {
					renderSPA()
				}
				return
			}
			if !allowed {
				if promptNone {
					if redirectErr("access_denied", "User does not have access to this resource server") {
						return
					}
				}
				renderSPA()
				return
			}

			if resolved.ResourceApp.ResourceSkipConsent && !promptConsent {
				redirectURL, appErr := h.svc.ApproveOAuthAuthorization(
					r.Context(), &swu.User, params, "", swu.Session.CreatedAt, h.clientIP(r), r.UserAgent(),
				)
				if appErr != nil {
					code := service.OAuthErrorCode(appErr)
					if errors.Is(appErr, service.ErrNoAppPermission) {
						code = "access_denied"
					}
					desc := oauthErrDescription(code, appErr)
					if code == "server_error" {
						h.logger.Error("oauth resource authorize approval failed", "client_id", client.ClientID, "resource", resolved.CanonicalResource, "err", appErr)
					}
					if !redirectErr(code, desc) {
						renderSPA()
					}
					return
				}
				http.Redirect(w, r, redirectURL, http.StatusFound)
				return
			}

			if promptNone {
				if redirectErr("consent_required", "User consent is required") {
					return
				}
			}
			renderSPA()
			return
		}

		// Built-in vouch-mcp OAuth 2.1 client always requires explicit role consent UI.
		if promptNone {
			if redirectErr("consent_required", "User consent is required") {
				return
			}
		}
		renderSPA()
	}
}

// oauthErrDescription returns a client-safe error_description: internal errors are never exposed.
func oauthErrDescription(code string, err error) string {
	if code == "server_error" || err == nil {
		return "internal server error"
	}
	msg := err.Error()
	msg = strings.TrimPrefix(msg, code+": ")
	return msg
}

// buildPostLoginAuthorizeURL rebuilds the authorize URL to resume after (re-)authentication.
// prompt=login / select_account are removed (they are satisfied by the fresh login) to avoid redirect loops,
// as is a mismatching id_token_hint once the End-User has explicitly chosen an account.
func buildPostLoginAuthorizeURL(orig *url.URL, stripLoginPrompts, stripIDTokenHint bool) string {
	q := orig.Query()
	if stripLoginPrompts {
		parts := strings.Fields(q.Get("prompt"))
		kept := make([]string, 0, len(parts))
		for _, p := range parts {
			if p != "login" && p != "select_account" {
				kept = append(kept, p)
			}
		}
		if len(kept) == 0 {
			q.Del("prompt")
		} else {
			q.Set("prompt", strings.Join(kept, " "))
		}
	}
	if stripIDTokenHint {
		q.Del("id_token_hint")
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

// OAuthRegister implements RFC 7591 Dynamic Client Registration (`POST /oauth/register`) for MCP clients.
func (h *Handler) OAuthRegister(w http.ResponseWriter, r *http.Request) {
	setPublicCORS(w, "POST, OPTIONS")
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		ClientName              string   `json:"client_name"`
		RedirectURIs            []string `json:"redirect_uris"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
		GrantTypes              []string `json:"grant_types"`
		ResponseTypes           []string `json:"response_types"`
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
		GrantTypes:              req.GrantTypes,
		ResponseTypes:           req.ResponseTypes,
	})
	if err != nil {
		code := service.OAuthErrorCode(err)
		if code == "server_error" {
			h.logger.Error("oauth client registration failed", "err", err)
			writeOAuthErr(w, http.StatusInternalServerError, code, oauthErrDescription(code, err))
			return
		}
		writeOAuthErr(w, http.StatusBadRequest, code, oauthErrDescription(code, err))
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"client_id":                  c.ClientID,
		"client_name":                c.ClientName,
		"redirect_uris":              c.RedirectURIs,
		"grant_types":                c.GrantTypes,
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

// extractClientCredentials resolves client authentication per RFC 6749 Section 2.3. Using more than one
// authentication method in the same request is rejected (Section 2.3: "MUST NOT use more than one").
func extractClientCredentials(r *http.Request, bodyClientID, bodyClientSecret string) (service.ClientCredentials, error) {
	bodyClientID = strings.TrimSpace(bodyClientID)
	if basicUser, basicPass, ok := r.BasicAuth(); ok {
		if bodyClientSecret != "" {
			return service.ClientCredentials{}, errors.New("multiple client authentication methods are not allowed")
		}
		// RFC 6749 2.3.1: credentials are application/x-www-form-urlencoded before Basic encoding.
		if unesc, err := url.QueryUnescape(basicUser); err == nil {
			basicUser = unesc
		}
		if unesc, err := url.QueryUnescape(basicPass); err == nil {
			basicPass = unesc
		}
		if bodyClientID != "" && bodyClientID != basicUser {
			return service.ClientCredentials{}, errors.New("client_id does not match the authenticated client")
		}
		return service.ClientCredentials{ClientID: basicUser, ClientSecret: basicPass, Method: model.OAuthAuthMethodClientSecretBasic}, nil
	}
	if bodyClientSecret != "" {
		return service.ClientCredentials{ClientID: bodyClientID, ClientSecret: bodyClientSecret, Method: model.OAuthAuthMethodClientSecretPost}, nil
	}
	return service.ClientCredentials{ClientID: bodyClientID, Method: model.OAuthAuthMethodNone}, nil
}

// writeOAuthEndpointErr writes an RFC 6749 Section 5.2 error response, hiding internal error details.
func (h *Handler) writeOAuthEndpointErr(w http.ResponseWriter, err error, creds service.ClientCredentials, endpoint string) {
	code := service.OAuthErrorCode(err)
	status := http.StatusBadRequest
	switch code {
	case "invalid_client":
		if creds.Method == model.OAuthAuthMethodClientSecretBasic {
			status = http.StatusUnauthorized
			w.Header().Set("WWW-Authenticate", `Basic realm="vouch"`)
		}
	case "server_error":
		status = http.StatusInternalServerError
		h.logger.Error("oauth endpoint internal error", "endpoint", endpoint, "client_id", creds.ClientID, "err", err)
	}
	writeOAuthErr(w, status, code, oauthErrDescription(code, err))
}

// OAuthToken handles POST /oauth/token (authorization_code & refresh_token for both OIDC and MCP OAuth 2.1).
func (h *Handler) OAuthToken(w http.ResponseWriter, r *http.Request) {
	setPublicCORS(w, "POST, OPTIONS")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	var grantType, clientID, clientSecret, code, redirectURI, codeVerifier, refreshToken, scope, resource string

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
			Scope        string `json:"scope"`
			Resource     string `json:"resource"`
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
		scope = body.Scope
		resource = body.Resource
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "failed to parse form body")
			return
		}
		grantType = r.PostFormValue("grant_type")
		clientID = r.PostFormValue("client_id")
		clientSecret = r.PostFormValue("client_secret")
		code = r.PostFormValue("code")
		redirectURI = r.PostFormValue("redirect_uri")
		codeVerifier = r.PostFormValue("code_verifier")
		refreshToken = r.PostFormValue("refresh_token")
		scope = r.PostFormValue("scope")
		if len(r.PostForm["resource"]) > 1 {
			normRes, resErr := service.NormalizeSingleResourceParam(r.PostForm["resource"])
			if resErr != nil {
				errCode := service.OAuthErrorCode(resErr)
				writeOAuthErr(w, http.StatusBadRequest, errCode, oauthErrDescription(errCode, resErr))
				return
			}
			resource = normRes
		} else {
			resource = r.PostFormValue("resource")
		}
	}

	creds, credErr := extractClientCredentials(r, clientID, clientSecret)
	if credErr != nil {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_request", credErr.Error())
		return
	}

	var (
		res *service.OAuthTokenResponse
		err error
	)
	switch grantType {
	case "authorization_code":
		res, err = h.svc.ExchangeOAuthAuthorizationCode(r.Context(), creds, code, redirectURI, codeVerifier, resource, h.clientIP(r), r.UserAgent())
	case "refresh_token":
		res, err = h.svc.RefreshOAuthToken(r.Context(), creds, refreshToken, scope, resource, h.clientIP(r), r.UserAgent())
	case "":
		writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "missing grant_type")
		return
	default:
		writeOAuthErr(w, http.StatusBadRequest, "unsupported_grant_type", "only authorization_code and refresh_token are supported")
		return
	}

	if err != nil {
		h.writeOAuthEndpointErr(w, err, creds, "token")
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
		rawToken = strings.TrimSpace(r.PostFormValue("access_token"))
	}
	if rawToken == "" {
		// RFC 6750 3.1: no error code when the request lacks any authentication information.
		w.Header().Set("WWW-Authenticate", `Bearer realm="vouch"`)
		writeOAuthErr(w, http.StatusUnauthorized, "invalid_token", "missing bearer access token")
		return
	}

	claims, err := h.svc.GetOIDCUserInfo(r.Context(), rawToken)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrOIDCInvalidToken):
			w.Header().Set("WWW-Authenticate", `Bearer realm="vouch", error="invalid_token", error_description="access token is invalid or expired"`)
			writeOAuthErr(w, http.StatusUnauthorized, "invalid_token", "access token is invalid, expired, or revoked")
		case errors.Is(err, service.ErrOIDCInsufficientScope):
			w.Header().Set("WWW-Authenticate", `Bearer realm="vouch", error="insufficient_scope", scope="openid"`)
			writeOAuthErr(w, http.StatusForbidden, "insufficient_scope", "access token does not carry the openid scope")
		default:
			h.handleServiceErr(w, err)
		}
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
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "failed to parse form body")
			return
		}
		token = r.PostFormValue("token")
		hint = r.PostFormValue("token_type_hint")
		clientID = r.PostFormValue("client_id")
		clientSecret = r.PostFormValue("client_secret")
	}

	creds, credErr := extractClientCredentials(r, clientID, clientSecret)
	if credErr != nil {
		writeOAuthErr(w, http.StatusBadRequest, "invalid_request", credErr.Error())
		return
	}
	if err := h.svc.RevokeOAuthToken(r.Context(), creds, token, hint); err != nil {
		h.writeOAuthEndpointErr(w, err, creds, "revoke")
		return
	}
	w.WriteHeader(http.StatusOK)
}

func logoutRequestFromValues(v url.Values) service.OIDCLogoutRequest {
	return service.OIDCLogoutRequest{
		IDTokenHint:           v.Get("id_token_hint"),
		ClientID:              v.Get("client_id"),
		PostLogoutRedirectURI: v.Get("post_logout_redirect_uri"),
		State:                 v.Get("state"),
	}
}

// OIDCEndSession implements OpenID Connect RP-Initiated Logout 1.0 (`GET/POST /oauth/logout`).
//
// The End-User is logged out without interaction only when a valid id_token_hint identifies the current
// End-User. Otherwise the End-User is asked to confirm on the SPA logout screen, which prevents
// cross-site logout CSRF (RP-Initiated Logout 1.0 Section 2 / 6).
func (h *Handler) OIDCEndSession(w http.ResponseWriter, r *http.Request) {
	// RPs typically POST cross-site; SameSite=Lax session cookies are not sent on such requests.
	// Re-issue as a top-level GET (303) so the OP session is visible.
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err != nil {
			writeOAuthErr(w, http.StatusBadRequest, "invalid_request", "failed to parse form body")
			return
		}
		merged := r.URL.Query()
		for k, v := range r.PostForm {
			merged[k] = v
		}
		target := "/oauth/logout"
		if enc := merged.Encode(); enc != "" {
			target += "?" + enc
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	if h.svc == nil {
		h.clearSessionCookie(w)
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}

	req := logoutRequestFromValues(q)
	decision := h.svc.ResolveOIDCLogout(r.Context(), req)
	target := "/login"
	if decision.RedirectURL != "" {
		target = decision.RedirectURL
	}

	swu, _, err := h.svc.AuthenticateSession(r.Context(), h.readSessionCookie(r))
	if err != nil {
		h.logger.Error("end_session session check failed", "err", err)
	}
	if err != nil || swu == nil {
		// Not signed in at the OP: nothing to terminate.
		h.clearSessionCookie(w)
		http.Redirect(w, r, target, http.StatusFound)
		return
	}

	if decision.HintValid && decision.HintSubject == swu.User.ID.String() {
		_ = h.svc.Logout(r.Context(), swu, h.clientIP(r), r.UserAgent())
		h.clearSessionCookie(w)
		http.Redirect(w, r, target, http.StatusFound)
		return
	}

	confirmQ := url.Values{}
	for _, k := range []string{"id_token_hint", "client_id", "post_logout_redirect_uri", "state"} {
		if v := q.Get(k); v != "" {
			confirmQ.Set(k, v)
		}
	}
	confirmURL := "/logout"
	if enc := confirmQ.Encode(); enc != "" {
		confirmURL += "?" + enc
	}
	http.Redirect(w, r, confirmURL, http.StatusFound)
}

// OIDCLogoutInfo handles GET /api/oauth/logout for the logout confirmation screen.
func (h *Handler) OIDCLogoutInfo(w http.ResponseWriter, r *http.Request) {
	info := h.svc.GetOIDCLogoutInfo(r.Context(), logoutRequestFromValues(r.URL.Query()))
	writeData(w, http.StatusOK, info)
}

// OIDCLogoutConfirm handles POST /api/oauth/logout after explicit End-User confirmation (same-origin only).
func (h *Handler) OIDCLogoutConfirm(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDTokenHint           string `json:"id_token_hint"`
		ClientID              string `json:"client_id"`
		PostLogoutRedirectURI string `json:"post_logout_redirect_uri"`
		State                 string `json:"state"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体 JSON 格式错误")
		return
	}
	decision := h.svc.ResolveOIDCLogout(r.Context(), service.OIDCLogoutRequest{
		IDTokenHint:           req.IDTokenHint,
		ClientID:              req.ClientID,
		PostLogoutRedirectURI: req.PostLogoutRedirectURI,
		State:                 req.State,
	})
	swu := currentSession(r)
	if err := h.svc.Logout(r.Context(), swu, h.clientIP(r), r.UserAgent()); err != nil {
		h.handleServiceErr(w, err)
		return
	}
	h.clearSessionCookie(w)
	target := "/login"
	if decision.RedirectURL != "" {
		target = decision.RedirectURL
	}
	writeData(w, http.StatusOK, map[string]string{"redirect_url": target})
}

func writeOAuthErr(w http.ResponseWriter, status int, errCode, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             errCode,
		"error_description": desc,
	})
}
