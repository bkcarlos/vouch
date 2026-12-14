package handler

import (
	"net/http"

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

func (h *Handler) AdminCreateApp(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code            string `json:"code"`
		Name            string `json:"name"`
		Description     string `json:"description"`
		MatchHost       string `json:"match_host"`
		MatchPathPrefix string `json:"match_path_prefix"`
		AccessMode      string `json:"access_mode"`
		DefaultRole     string `json:"default_role"`
		HomeURL         string `json:"home_url"`
		IconURL         string `json:"icon_url"`
		ShowInPortal    bool   `json:"show_in_portal"`
		Enabled         bool   `json:"enabled"`
		SortOrder       int    `json:"sort_order"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体 JSON 格式错误")
		return
	}
	actor := &currentSession(r).User
	app, err := h.svc.AdminCreateApp(r.Context(), actor, service.AppInput{
		Code:            req.Code,
		Name:            req.Name,
		Description:     req.Description,
		MatchHost:       req.MatchHost,
		MatchPathPrefix: req.MatchPathPrefix,
		AccessMode:      req.AccessMode,
		DefaultRole:     req.DefaultRole,
		HomeURL:         req.HomeURL,
		IconURL:         req.IconURL,
		ShowInPortal:    req.ShowInPortal,
		Enabled:         req.Enabled,
		SortOrder:       req.SortOrder,
	}, h.clientIP(r), r.UserAgent())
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
	var req struct {
		Code            string `json:"code"`
		Name            string `json:"name"`
		Description     string `json:"description"`
		MatchHost       string `json:"match_host"`
		MatchPathPrefix string `json:"match_path_prefix"`
		AccessMode      string `json:"access_mode"`
		DefaultRole     string `json:"default_role"`
		HomeURL         string `json:"home_url"`
		IconURL         string `json:"icon_url"`
		ShowInPortal    bool   `json:"show_in_portal"`
		Enabled         bool   `json:"enabled"`
		SortOrder       int    `json:"sort_order"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体 JSON 格式错误")
		return
	}
	actor := &currentSession(r).User
	app, err := h.svc.AdminUpdateApp(r.Context(), actor, id, service.AppInput{
		Code:            req.Code,
		Name:            req.Name,
		Description:     req.Description,
		MatchHost:       req.MatchHost,
		MatchPathPrefix: req.MatchPathPrefix,
		AccessMode:      req.AccessMode,
		DefaultRole:     req.DefaultRole,
		HomeURL:         req.HomeURL,
		IconURL:         req.IconURL,
		ShowInPortal:    req.ShowInPortal,
		Enabled:         req.Enabled,
		SortOrder:       req.SortOrder,
	}, h.clientIP(r), r.UserAgent())
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, app)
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
