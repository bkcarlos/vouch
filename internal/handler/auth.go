package handler

import (
	"net/http"

	"vouch/internal/service"
	"vouch/internal/version"
)

func (h *Handler) Healthz(w http.ResponseWriter, _ *http.Request) {
	writeData(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"version": version.Version,
		"commit":  version.Commit,
	})
}

func (h *Handler) Readyz(w http.ResponseWriter, r *http.Request) {
	if err := h.svc.Ready(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "DB_UNAVAILABLE", "database not ready")
		return
	}
	writeData(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Redirect string `json:"redirect"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体 JSON 格式错误")
		return
	}

	res, err := h.svc.Login(r.Context(), service.LoginInput{
		Username:  req.Username,
		Password:  req.Password,
		Redirect:  req.Redirect,
		IPAddress: h.clientIP(r),
		UserAgent: r.UserAgent(),
	})
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}

	h.setSessionCookie(w, res.RawToken, res.ExpiresAt)
	writeData(w, http.StatusOK, map[string]any{
		"user":         res.User,
		"redirect_url": res.RedirectURL,
	})
}

func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	swu := currentSession(r)
	if err := h.svc.Logout(r.Context(), swu, h.clientIP(r), r.UserAgent()); err != nil {
		h.handleServiceErr(w, err)
		return
	}
	h.clearSessionCookie(w)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) Me(w http.ResponseWriter, r *http.Request) {
	swu := currentSession(r)
	writeData(w, http.StatusOK, swu.User)
}

func (h *Handler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体 JSON 格式错误")
		return
	}

	swu := currentSession(r)
	if err := h.svc.ChangeOwnPassword(r.Context(), swu, req.CurrentPassword, req.NewPassword, h.clientIP(r), r.UserAgent()); err != nil {
		h.handleServiceErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) PortalApps(w http.ResponseWriter, r *http.Request) {
	swu := currentSession(r)
	apps, err := h.svc.ListPortalApps(r.Context(), &swu.User)
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, apps)
}

func (h *Handler) ListOwnSessions(w http.ResponseWriter, r *http.Request) {
	swu := currentSession(r)
	sessions, err := h.svc.ListOwnSessions(r.Context(), swu)
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, sessions)
}

func (h *Handler) RevokeOwnSession(w http.ResponseWriter, r *http.Request) {
	id, err := parseUUIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的会话 ID")
		return
	}
	swu := currentSession(r)
	if err := h.svc.RevokeOwnSession(r.Context(), swu, id, h.clientIP(r), r.UserAgent()); err != nil {
		h.handleServiceErr(w, err)
		return
	}
	if id == swu.Session.ID {
		h.clearSessionCookie(w)
	}
	w.WriteHeader(http.StatusNoContent)
}
