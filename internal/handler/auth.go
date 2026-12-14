package handler

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"vouch/internal/service"
)

func (h *Handler) Healthz(w http.ResponseWriter, _ *http.Request) {
	writeData(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Handler) Readyz(w http.ResponseWriter, r *http.Request) {
	if err := h.svc.Ready(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "DB_UNAVAILABLE", "database not ready")
		return
	}
	writeData(w, http.StatusOK, map[string]string{"status": "ready"})
}

// Verify handles GET /api/auth/verify for Caddy forward_auth and Nginx auth_request.
func (h *Handler) Verify(w http.ResponseWriter, r *http.Request) {
	if !h.cfg.IsTrustedProxy(remoteIP(r)) {
		writeError(w, http.StatusForbidden, "UNTRUSTED_PROXY", "verify endpoint is restricted to trusted gateways")
		return
	}

	rawHost := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if rawHost == "" {
		rawHost = r.Host
	}
	rawURI := strings.TrimSpace(r.Header.Get("X-Forwarded-Uri"))
	if rawURI == "" {
		rawURI = "/"
	}
	rawProto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
	if rawProto == "" {
		if h.cfg.CookieSecure {
			rawProto = "https"
		} else {
			rawProto = "http"
		}
	}

	res, err := h.svc.VerifyForwardAuth(r.Context(), h.readSessionCookie(r), rawHost, rawURI)
	if err != nil {
		h.logger.Error("forward auth verify failed", "host", rawHost, "uri", rawURI, "err", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}

	// Explicitly clear/set identity headers so nothing stale ever leaks.
	w.Header().Set("X-User-Id", "")
	w.Header().Set("X-User-Name", "")
	w.Header().Set("X-User-Display-Name", "")
	w.Header().Set("X-User-Email", "")
	w.Header().Set("X-User-Role", "")
	w.Header().Set("X-Vouch-App", res.AppCode)
	w.Header().Set("Cache-Control", "no-store")

	switch res.StatusCode {
	case http.StatusOK:
		if res.User != nil {
			w.Header().Set("X-User-Id", res.User.ID.String())
			w.Header().Set("X-User-Name", res.User.Username)
			w.Header().Set("X-User-Display-Name", url.QueryEscape(res.User.DisplayName))
			w.Header().Set("X-User-Email", res.User.Email)
			w.Header().Set("X-User-Role", res.Role)
		}
		w.WriteHeader(http.StatusOK)
		return

	case http.StatusUnauthorized:
		if res.Reason != "" {
			w.Header().Set("X-Vouch-Reason", res.Reason)
		}
		if r.URL.Query().Get("on_401") == "redirect" && wantsHTMLRedirect(r) {
			origURL := fmt.Sprintf("%s://%s%s", rawProto, rawHost, rawURI)
			target := fmt.Sprintf("%s/login?redirect=%s", h.cfg.PublicURL, url.QueryEscape(origURL))
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "未登录或会话已失效")
		return

	default:
		if res.Reason != "" {
			w.Header().Set("X-Vouch-Reason", res.Reason)
		}
		if r.URL.Query().Get("on_403") == "redirect" && wantsHTMLRedirect(r) {
			target := fmt.Sprintf("%s/forbidden?app=%s", h.cfg.PublicURL, url.QueryEscape(res.AppCode))
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
		writeError(w, http.StatusForbidden, "FORBIDDEN", "无权访问目标应用")
	}
}

func wantsHTMLRedirect(r *http.Request) bool {
	method := strings.ToUpper(strings.TrimSpace(r.Header.Get("X-Forwarded-Method")))
	if method != "" && method != http.MethodGet && method != http.MethodHead {
		return false
	}
	if strings.EqualFold(r.Header.Get("X-Requested-With"), "XMLHttpRequest") {
		return false
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/html") {
		return false
	}
	return strings.Contains(accept, "text/html") || accept == "" || strings.Contains(accept, "*/*")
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
