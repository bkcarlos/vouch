package handler

import (
	"net/http"

	"github.com/google/uuid"

	"vouch/internal/model"
	"vouch/internal/service"
)

type roleAppGrantReq struct {
	AppID   string `json:"app_id"`
	AppRole string `json:"app_role"`
}

func parseRoleAppsReq(items *[]roleAppGrantReq) (*[]model.RoleAppGrant, error) {
	if items == nil {
		return nil, nil
	}
	out := make([]model.RoleAppGrant, 0, len(*items))
	for _, it := range *items {
		aid, err := uuid.Parse(it.AppID)
		if err != nil {
			return nil, err
		}
		out = append(out, model.RoleAppGrant{
			AppID:   aid,
			AppRole: it.AppRole,
		})
	}
	return &out, nil
}

func parseUUIDSliceReq(items *[]string) (*[]uuid.UUID, error) {
	if items == nil {
		return nil, nil
	}
	out := make([]uuid.UUID, 0, len(*items))
	for _, raw := range *items {
		id, err := uuid.Parse(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return &out, nil
}

// ---------- Roles ----------

func (h *Handler) AdminListRoles(w http.ResponseWriter, r *http.Request) {
	roles, err := h.svc.AdminListRoles(r.Context())
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, roles)
}

func (h *Handler) AdminGetRole(w http.ResponseWriter, r *http.Request) {
	id, err := parseUUIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的角色 ID")
		return
	}
	role, err := h.svc.AdminGetRole(r.Context(), id)
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, role)
}

func (h *Handler) AdminCreateRole(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code        string             `json:"code"`
		Name        string             `json:"name"`
		Description string             `json:"description"`
		Apps        *[]roleAppGrantReq `json:"apps"`
		UserIDs     *[]string          `json:"user_ids"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体 JSON 格式错误")
		return
	}
	apps, err := parseRoleAppsReq(req.Apps)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的应用 ID")
		return
	}
	userIDs, err := parseUUIDSliceReq(req.UserIDs)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的用户 ID")
		return
	}

	actor := &currentSession(r).User
	role, err := h.svc.AdminCreateRole(r.Context(), actor, service.RoleInput{
		Code:        req.Code,
		Name:        req.Name,
		Description: req.Description,
		Apps:        apps,
		UserIDs:     userIDs,
	}, h.clientIP(r), r.UserAgent())
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusCreated, role)
}

func (h *Handler) AdminUpdateRole(w http.ResponseWriter, r *http.Request) {
	id, err := parseUUIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的角色 ID")
		return
	}
	var req struct {
		Code        string             `json:"code"`
		Name        string             `json:"name"`
		Description string             `json:"description"`
		Apps        *[]roleAppGrantReq `json:"apps"`
		UserIDs     *[]string          `json:"user_ids"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体 JSON 格式错误")
		return
	}
	apps, err := parseRoleAppsReq(req.Apps)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的应用 ID")
		return
	}
	userIDs, err := parseUUIDSliceReq(req.UserIDs)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的用户 ID")
		return
	}

	actor := &currentSession(r).User
	role, err := h.svc.AdminUpdateRole(r.Context(), actor, id, service.RoleInput{
		Code:        req.Code,
		Name:        req.Name,
		Description: req.Description,
		Apps:        apps,
		UserIDs:     userIDs,
	}, h.clientIP(r), r.UserAgent())
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, role)
}

func (h *Handler) AdminDeleteRole(w http.ResponseWriter, r *http.Request) {
	id, err := parseUUIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的角色 ID")
		return
	}
	actor := &currentSession(r).User
	if err := h.svc.AdminDeleteRole(r.Context(), actor, id, h.clientIP(r), r.UserAgent()); err != nil {
		h.handleServiceErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) AdminSetRoleApps(w http.ResponseWriter, r *http.Request) {
	id, err := parseUUIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的角色 ID")
		return
	}
	var req struct {
		Apps []roleAppGrantReq `json:"apps"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体 JSON 格式错误")
		return
	}
	apps, err := parseRoleAppsReq(&req.Apps)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的应用 ID")
		return
	}
	actor := &currentSession(r).User
	role, err := h.svc.AdminSetRoleApps(r.Context(), actor, id, *apps, h.clientIP(r), r.UserAgent())
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, role)
}

func (h *Handler) AdminSetRoleMembers(w http.ResponseWriter, r *http.Request) {
	id, err := parseUUIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的角色 ID")
		return
	}
	var req struct {
		UserIDs []string `json:"user_ids"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体 JSON 格式错误")
		return
	}
	userIDs, err := parseUUIDSliceReq(&req.UserIDs)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的用户 ID")
		return
	}
	actor := &currentSession(r).User
	role, err := h.svc.AdminSetRoleMembers(r.Context(), actor, id, *userIDs, h.clientIP(r), r.UserAgent())
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, role)
}

func (h *Handler) AdminSetUserRoles(w http.ResponseWriter, r *http.Request) {
	id, err := parseUUIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的用户 ID")
		return
	}
	var req struct {
		RoleIDs []string `json:"role_ids"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体 JSON 格式错误")
		return
	}
	roleIDs, err := parseUUIDSliceReq(&req.RoleIDs)
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的角色 ID")
		return
	}
	actor := &currentSession(r).User
	roles, err := h.svc.AdminSetUserRoles(r.Context(), actor, id, *roleIDs, h.clientIP(r), r.UserAgent())
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, roles)
}
