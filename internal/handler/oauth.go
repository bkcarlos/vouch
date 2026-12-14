package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"vouch/internal/service"
)

// OAuthProtectedResourceMetadata implements RFC 9728 (`/.well-known/oauth-protected-resource`).
func (h *Handler) OAuthProtectedResourceMetadata(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, map[string]any{
		"resource":                 h.cfg.PublicURL + "/mcp",
		"authorization_servers":    []string{h.cfg.PublicURL},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         []string{"auditor", "operator", "admin"},
	})
}

// OAuthAuthorizationServerMetadata implements RFC 8414 (`/.well-known/oauth-authorization-server`).
func (h *Handler) OAuthAuthorizationServerMetadata(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                h.cfg.PublicURL,
		"authorization_endpoint":                h.cfg.PublicURL + "/oauth/authorize",
		"token_endpoint":                        h.cfg.PublicURL + "/oauth/token",
		"registration_endpoint":                 h.cfg.PublicURL + "/oauth/register",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_post"},
		"scopes_supported":                      []string{"auditor", "operator", "admin"},
	})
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
	redirectURL, err := h.svc.ApproveOAuthAuthorization(r.Context(), &swu.User, params, req.Role, h.clientIP(r), r.UserAgent())
	if err != nil {
		if errors.Is(err, service.ErrNoMCPPermission) {
			writeError(w, http.StatusForbidden, "NO_MCP_PERMISSION", "当前账号未获得 vouch-mcp 调用权限")
			return
		}
		writeError(w, http.StatusBadRequest, "INVALID_OAUTH_REQUEST", err.Error())
		return
	}
	writeData(w, http.StatusOK, map[string]string{"redirect_url": redirectURL})
}

// OAuthToken handles POST /oauth/token (authorization_code with PKCE S256 & refresh_token rotation).
func (h *Handler) OAuthToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	var grantType, clientID, code, redirectURI, codeVerifier, refreshToken string

	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		var body struct {
			GrantType    string `json:"grant_type"`
			ClientID     string `json:"client_id"`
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
		code = r.FormValue("code")
		redirectURI = r.FormValue("redirect_uri")
		codeVerifier = r.FormValue("code_verifier")
		refreshToken = r.FormValue("refresh_token")
	}

	// Also allow client_id from HTTP Basic auth if sent by client.
	if clientID == "" {
		if basicUser, _, ok := r.BasicAuth(); ok {
			if unesc, err := url.QueryUnescape(basicUser); err == nil {
				clientID = unesc
			} else {
				clientID = basicUser
			}
		}
	}

	var (
		res *service.OAuthTokenResponse
		err error
	)
	switch grantType {
	case "authorization_code":
		res, err = h.svc.ExchangeOAuthAuthorizationCode(r.Context(), clientID, code, redirectURI, codeVerifier, h.clientIP(r), r.UserAgent())
	case "refresh_token":
		res, err = h.svc.RefreshOAuthToken(r.Context(), clientID, refreshToken, h.clientIP(r), r.UserAgent())
	default:
		writeOAuthErr(w, http.StatusBadRequest, "unsupported_grant_type", "only authorization_code and refresh_token are supported")
		return
	}

	if err != nil {
		codeStr := "invalid_grant"
		if errors.Is(err, service.ErrOAuthInvalidReq) {
			codeStr = "invalid_request"
		} else if errors.Is(err, service.ErrOAuthInvalidClient) {
			codeStr = "invalid_client"
		}
		writeOAuthErr(w, http.StatusBadRequest, codeStr, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, res)
}

func writeOAuthErr(w http.ResponseWriter, status int, errCode, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             errCode,
		"error_description": desc,
	})
}
