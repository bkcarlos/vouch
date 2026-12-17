package handler

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"vouch/internal/service"
)

// ---------- Users ----------

func (h *Handler) AdminListUsers(w http.ResponseWriter, r *http.Request) {
	page, size := parsePagination(r, 20)
	q := r.URL.Query().Get("q")
	status := r.URL.Query().Get("status")
	users, total, err := h.svc.AdminListUsers(r.Context(), q, status, page, size)
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writePaged(w, users, page, size, total)
}

func (h *Handler) AdminGetUser(w http.ResponseWriter, r *http.Request) {
	id, err := parseUUIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的用户 ID")
		return
	}
	user, grants, err := h.svc.AdminGetUser(r.Context(), id)
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, map[string]any{
		"user":   user,
		"grants": grants,
	})
}

func (h *Handler) AdminCreateUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username    string    `json:"username"`
		Email       string    `json:"email"`
		DisplayName string    `json:"display_name"`
		Password    string    `json:"password"`
		RoleIDs     *[]string `json:"role_ids"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体 JSON 格式错误")
		return
	}
	roleIDs, err := parseUUIDSliceReq(req.RoleIDs)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的角色 ID")
		return
	}
	var roles []uuid.UUID
	if roleIDs != nil {
		roles = *roleIDs
	}
	actor := &currentSession(r).User
	u, err := h.svc.AdminCreateUser(r.Context(), actor, service.CreateUserInput{
		Username:    req.Username,
		Email:       req.Email,
		DisplayName: req.DisplayName,
		Password:    req.Password,
		RoleIDs:     roles,
	}, h.clientIP(r), r.UserAgent())
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusCreated, u)
}

func (h *Handler) AdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	id, err := parseUUIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的用户 ID")
		return
	}
	var req struct {
		Email       string    `json:"email"`
		DisplayName string    `json:"display_name"`
		Status      string    `json:"status"`
		RoleIDs     *[]string `json:"role_ids"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体 JSON 格式错误")
		return
	}
	roleIDs, err := parseUUIDSliceReq(req.RoleIDs)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的角色 ID")
		return
	}
	actor := &currentSession(r).User
	u, err := h.svc.AdminUpdateUser(r.Context(), actor, id, service.UpdateUserInput{
		Email:       req.Email,
		DisplayName: req.DisplayName,
		Status:      req.Status,
		RoleIDs:     roleIDs,
	}, h.clientIP(r), r.UserAgent())
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, u)
}

func (h *Handler) AdminResetPassword(w http.ResponseWriter, r *http.Request) {
	id, err := parseUUIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的用户 ID")
		return
	}
	var req struct {
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体 JSON 格式错误")
		return
	}
	actor := &currentSession(r).User
	if err := h.svc.AdminResetPassword(r.Context(), actor, id, req.NewPassword, h.clientIP(r), r.UserAgent()); err != nil {
		h.handleServiceErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) AdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, err := parseUUIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的用户 ID")
		return
	}
	actor := &currentSession(r).User
	if err := h.svc.AdminDeleteUser(r.Context(), actor, id, h.clientIP(r), r.UserAgent()); err != nil {
		h.handleServiceErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- Apps ----------

func (h *Handler) AdminListApps(w http.ResponseWriter, r *http.Request) {
	apps, err := h.svc.AdminListApps(r.Context())
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, apps)
}

type adminAppOIDCReq struct {
	Enabled                 bool     `json:"enabled"`
	ClientID                string   `json:"client_id"`
	RedirectURIs            []string `json:"redirect_uris"`
	PostLogoutRedirectURIs  []string `json:"post_logout_redirect_uris"`
	AllowedScopes           []string `json:"allowed_scopes"`
	GrantTypes              []string `json:"grant_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	RequirePKCE             bool     `json:"require_pkce"`
	SkipConsent             bool     `json:"skip_consent"`
	IDTokenTTLSeconds       int      `json:"id_token_ttl_seconds"`
	AccessTokenTTLSeconds   int      `json:"access_token_ttl_seconds"`
	RefreshTokenTTLSeconds  int      `json:"refresh_token_ttl_seconds"`
}

type adminAppReq struct {
	Code                string           `json:"code"`
	Name                string           `json:"name"`
	Description         string           `json:"description"`
	AccessMode          string           `json:"access_mode"`
	DefaultRole         string           `json:"default_role"`
	HomeURL             string           `json:"home_url"`
	IconURL             string           `json:"icon_url"`
	ShowInPortal        bool             `json:"show_in_portal"`
	Enabled             bool             `json:"enabled"`
	SortOrder           int              `json:"sort_order"`
	ResourceURI         string           `json:"resource_uri"`
	ResourceScopes      []string         `json:"resource_scopes"`
	ResourceSkipConsent *bool            `json:"resource_skip_consent"`
	OIDC                *adminAppOIDCReq `json:"oidc"`
}

func toServiceAppInput(req adminAppReq) service.AppInput {
	resSkipConsent := true
	if req.ResourceSkipConsent != nil {
		resSkipConsent = *req.ResourceSkipConsent
	}
	in := service.AppInput{
		Code:                req.Code,
		Name:                req.Name,
		Description:         req.Description,
		AccessMode:          req.AccessMode,
		DefaultRole:         req.DefaultRole,
		HomeURL:             req.HomeURL,
		IconURL:             req.IconURL,
		ShowInPortal:        req.ShowInPortal,
		Enabled:             req.Enabled,
		SortOrder:           req.SortOrder,
		ResourceURI:         req.ResourceURI,
		ResourceScopes:      req.ResourceScopes,
		ResourceSkipConsent: resSkipConsent,
	}
	if req.OIDC != nil {
		in.OIDC = &service.AppOIDCInput{
			Enabled:                 req.OIDC.Enabled,
			ClientID:                req.OIDC.ClientID,
			RedirectURIs:            req.OIDC.RedirectURIs,
			PostLogoutRedirectURIs:  req.OIDC.PostLogoutRedirectURIs,
			AllowedScopes:           req.OIDC.AllowedScopes,
			GrantTypes:              req.OIDC.GrantTypes,
			TokenEndpointAuthMethod: req.OIDC.TokenEndpointAuthMethod,
			RequirePKCE:             req.OIDC.RequirePKCE,
			SkipConsent:             req.OIDC.SkipConsent,
			IDTokenTTLSeconds:       req.OIDC.IDTokenTTLSeconds,
			AccessTokenTTLSeconds:   req.OIDC.AccessTokenTTLSeconds,
			RefreshTokenTTLSeconds:  req.OIDC.RefreshTokenTTLSeconds,
		}
	}
	return in
}

func (h *Handler) AdminCreateApp(w http.ResponseWriter, r *http.Request) {
	var req adminAppReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体 JSON 格式错误")
		return
	}
	actor := &currentSession(r).User
	app, err := h.svc.AdminCreateApp(r.Context(), actor, toServiceAppInput(req), h.clientIP(r), r.UserAgent())
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusCreated, app)
}

func (h *Handler) AdminUpdateApp(w http.ResponseWriter, r *http.Request) {
	id, err := parseUUIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的应用 ID")
		return
	}
	var req adminAppReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体 JSON 格式错误")
		return
	}
	actor := &currentSession(r).User
	app, err := h.svc.AdminUpdateApp(r.Context(), actor, id, toServiceAppInput(req), h.clientIP(r), r.UserAgent())
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, app)
}

func (h *Handler) AdminRotateAppOIDCSecret(w http.ResponseWriter, r *http.Request) {
	id, err := parseUUIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的应用 ID")
		return
	}
	actor := &currentSession(r).User
	app, err := h.svc.AdminRotateAppOIDCSecret(r.Context(), actor, id, h.clientIP(r), r.UserAgent())
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, app)
}

func (h *Handler) AdminGetOIDCInfo(w http.ResponseWriter, r *http.Request) {
	info, err := h.svc.GetOIDCProviderInfo(r.Context())
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, info)
}

// AdminRotateOIDCSigningKey generates a new primary OIDC signing key (previous keys stay in the JWKS).
func (h *Handler) AdminRotateOIDCSigningKey(w http.ResponseWriter, r *http.Request) {
	actor := &currentSession(r).User
	info, err := h.svc.RotateOIDCSigningKey(r.Context(), actor, h.clientIP(r), r.UserAgent())
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, info)
}

// AdminRetireOIDCSigningKey removes a non-primary signing key from the JWKS.
func (h *Handler) AdminRetireOIDCSigningKey(w http.ResponseWriter, r *http.Request) {
	actor := &currentSession(r).User
	info, err := h.svc.RetireOIDCSigningKey(r.Context(), actor, chi.URLParam(r, "kid"), h.clientIP(r), r.UserAgent())
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, info)
}

func (h *Handler) AdminDeleteApp(w http.ResponseWriter, r *http.Request) {
	id, err := parseUUIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的应用 ID")
		return
	}
	actor := &currentSession(r).User
	if err := h.svc.AdminDeleteApp(r.Context(), actor, id, h.clientIP(r), r.UserAgent()); err != nil {
		h.handleServiceErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- Grants ----------

func (h *Handler) AdminListGrants(w http.ResponseWriter, r *http.Request) {
	userID, err := parseOptionalUUIDQuery(r, "user_id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的 user_id")
		return
	}
	appID, err := parseOptionalUUIDQuery(r, "app_id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的 app_id")
		return
	}
	grants, err := h.svc.AdminListGrants(r.Context(), userID, appID)
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, grants)
}

func (h *Handler) AdminUpsertGrant(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserID string `json:"user_id"`
		AppID  string `json:"app_id"`
		Role   string `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体 JSON 格式错误")
		return
	}
	userID, err := uuid.Parse(req.UserID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的 user_id")
		return
	}
	appID, err := uuid.Parse(req.AppID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的 app_id")
		return
	}
	actor := &currentSession(r).User
	g, err := h.svc.AdminUpsertGrant(r.Context(), actor, userID, appID, req.Role, h.clientIP(r), r.UserAgent())
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, g)
}

func (h *Handler) AdminDeleteGrant(w http.ResponseWriter, r *http.Request) {
	id, err := parseUUIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的授权 ID")
		return
	}
	actor := &currentSession(r).User
	if err := h.svc.AdminDeleteGrant(r.Context(), actor, id, h.clientIP(r), r.UserAgent()); err != nil {
		h.handleServiceErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- Sessions ----------

func (h *Handler) AdminListSessions(w http.ResponseWriter, r *http.Request) {
	page, size := parsePagination(r, 20)
	userID, err := parseOptionalUUIDQuery(r, "user_id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的 user_id")
		return
	}
	sessions, total, err := h.svc.AdminListSessions(r.Context(), userID, page, size)
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writePaged(w, sessions, page, size, total)
}

func (h *Handler) AdminRevokeSession(w http.ResponseWriter, r *http.Request) {
	id, err := parseUUIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的会话 ID")
		return
	}
	actor := &currentSession(r).User
	if err := h.svc.AdminRevokeSession(r.Context(), actor, id, h.clientIP(r), r.UserAgent()); err != nil {
		h.handleServiceErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) AdminRevokeUserSessions(w http.ResponseWriter, r *http.Request) {
	id, err := parseUUIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的用户 ID")
		return
	}
	actor := &currentSession(r).User
	if err := h.svc.AdminRevokeAllUserSessions(r.Context(), actor, id, h.clientIP(r), r.UserAgent()); err != nil {
		h.handleServiceErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------- Audit Logs ----------

func (h *Handler) AdminListAuditLogs(w http.ResponseWriter, r *http.Request) {
	page, size := parsePagination(r, 50)
	actorID, err := parseOptionalUUIDQuery(r, "actor_id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的 actor_id")
		return
	}
	action := r.URL.Query().Get("action")
	logs, total, err := h.svc.AdminListAuditLogs(r.Context(), actorID, action, page, size)
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writePaged(w, logs, page, size, total)
}
