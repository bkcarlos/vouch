package handler

import (
	"net/http"
	"strings"

	"vouch/internal/service"
)

// ExchangeMCPToken handles POST /api/auth/mcp-token (headless login with username+password -> MCP Bearer token).
func (h *Handler) ExchangeMCPToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Name     string `json:"name"`
		Role     string `json:"role"`
		TTLHours int    `json:"ttl_hours"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体 JSON 格式错误")
		return
	}

	res, err := h.svc.IssueMCPTokenByCredentials(r.Context(), service.IssueMCPTokenInput{
		Username:  req.Username,
		Password:  req.Password,
		Name:      req.Name,
		Role:      req.Role,
		TTLHours:  req.TTLHours,
		IPAddress: h.clientIP(r),
		UserAgent: r.UserAgent(),
	})
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusCreated, res)
}

// RevokeCurrentMCPToken handles DELETE /api/auth/mcp-token using the presented Authorization: Bearer token.
func (h *Handler) RevokeCurrentMCPToken(w http.ResponseWriter, r *http.Request) {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "缺少 Authorization Bearer Token")
		return
	}
	raw := strings.TrimSpace(auth[7:])
	if err := h.svc.RevokeMCPTokenByRawValue(r.Context(), raw, h.clientIP(r), r.UserAgent()); err != nil {
		h.handleServiceErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ListOwnMCPTokens handles GET /api/auth/mcp-tokens for Web logged-in users.
func (h *Handler) ListOwnMCPTokens(w http.ResponseWriter, r *http.Request) {
	swu := currentSession(r)
	tokens, role, err := h.svc.ListOwnMCPTokens(r.Context(), &swu.User)
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusOK, map[string]any{
		"mcp_role": role,
		"tokens":   tokens,
	})
}

// CreateOwnMCPToken handles POST /api/auth/mcp-tokens for Web logged-in users.
func (h *Handler) CreateOwnMCPToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string `json:"name"`
		Role     string `json:"role"`
		TTLHours int    `json:"ttl_hours"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "请求体 JSON 格式错误")
		return
	}
	swu := currentSession(r)
	res, err := h.svc.IssueMCPTokenForUser(r.Context(), &swu.User, req.Name, req.Role, req.TTLHours, h.clientIP(r), r.UserAgent())
	if err != nil {
		h.handleServiceErr(w, err)
		return
	}
	writeData(w, http.StatusCreated, res)
}

// RevokeOwnMCPToken handles DELETE /api/auth/mcp-tokens/{id} for Web logged-in users.
func (h *Handler) RevokeOwnMCPToken(w http.ResponseWriter, r *http.Request) {
	id, err := parseUUIDParam(r, "id")
	if err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "无效的 Token ID")
		return
	}
	swu := currentSession(r)
	if err := h.svc.RevokeOwnMCPToken(r.Context(), &swu.User, id, h.clientIP(r), r.UserAgent()); err != nil {
		h.handleServiceErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
