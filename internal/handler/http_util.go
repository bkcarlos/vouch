package handler

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/bkcarlos/goparts/apperror"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"vouch/internal/config"
	"vouch/internal/model"
	"vouch/internal/repository"
	"vouch/internal/service"
)

type ctxKey int

const ctxSessionKey ctxKey = 1

type Handler struct {
	cfg         *config.Config
	svc         *service.Service
	logger      *slog.Logger
	errRegistry *apperror.Registry
	errReporter *apperror.Reporter
}

func New(cfg *config.Config, svc *service.Service, logger *slog.Logger) *Handler {
	reporter, _ := apperror.NewReporter(apperror.ReporterConfig{
		IncludeDetail: true,
		Sink: apperror.SinkFunc(func(ctx context.Context, record apperror.Record) error {
			if logger != nil {
				logger.ErrorContext(ctx, "internal handler error",
					"code", record.Code,
					"message", record.Message,
					"detail", record.Detail,
					"fields", record.Fields,
				)
			}
			return nil
		}),
	})
	return &Handler{
		cfg:         cfg,
		svc:         svc,
		logger:      logger,
		errRegistry: newErrorRegistry(),
		errReporter: reporter,
	}
}

func newErrorRegistry() *apperror.Registry {
	reg := apperror.NewRegistry()
	defs := []apperror.Definition{
		{Code: service.ErrInvalidCredentials.Code(), Message: service.ErrInvalidCredentials.Message(), Mapping: apperror.Mapping{HTTP: http.StatusUnauthorized}},
		{Code: service.ErrUserDisabled.Code(), Message: service.ErrUserDisabled.Message(), Mapping: apperror.Mapping{HTTP: http.StatusForbidden}},
		{Code: service.ErrRateLimited.Code(), Message: service.ErrRateLimited.Message(), Mapping: apperror.Mapping{HTTP: http.StatusTooManyRequests}},
		{Code: service.ErrValidation.Code(), Message: service.ErrValidation.Message(), Mapping: apperror.Mapping{HTTP: http.StatusBadRequest}},
		{Code: service.ErrForbiddenAction.Code(), Message: service.ErrForbiddenAction.Message(), Mapping: apperror.Mapping{HTTP: http.StatusForbidden}},
		{Code: service.ErrNoMCPPermission.Code(), Message: service.ErrNoMCPPermission.Message(), Mapping: apperror.Mapping{HTTP: http.StatusForbidden}},
		{Code: service.ErrNoAppPermission.Code(), Message: service.ErrNoAppPermission.Message(), Mapping: apperror.Mapping{HTTP: http.StatusForbidden}},
		{Code: service.ErrInvalidMCPToken.Code(), Message: service.ErrInvalidMCPToken.Message(), Mapping: apperror.Mapping{HTTP: http.StatusUnauthorized}},
		{Code: repository.ErrNotFound.Code(), Message: repository.ErrNotFound.Message(), Mapping: apperror.Mapping{HTTP: http.StatusNotFound}},
		{Code: repository.ErrConflict.Code(), Message: repository.ErrConflict.Message(), Mapping: apperror.Mapping{HTTP: http.StatusConflict}},
	}
	for _, d := range defs {
		_ = reg.Register(d)
	}
	return reg
}

type apiErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type paginationMeta struct {
	Page     int   `json:"page"`
	PageSize int   `json:"page_size"`
	Total    int64 `json:"total"`
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeData(w http.ResponseWriter, status int, data any) {
	writeJSON(w, status, map[string]any{"data": data})
}

func writePaged(w http.ResponseWriter, data any, page, pageSize int, total int64) {
	writeJSON(w, http.StatusOK, map[string]any{
		"data": data,
		"pagination": paginationMeta{
			Page:     page,
			PageSize: pageSize,
			Total:    total,
		},
	})
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": apiErrorBody{
			Code:    code,
			Message: message,
		},
	})
}

func (h *Handler) handleServiceErr(w http.ResponseWriter, err error) {
	if rec := apperror.Describe(err); rec != nil && h.errRegistry != nil {
		if _, registered := h.errRegistry.Lookup(rec.Code); registered {
			writeError(w, h.errRegistry.HTTPStatus(err), rec.Code, rec.Message)
			return
		}
	}
	if h.errReporter != nil {
		_ = h.errReporter.Capture(context.Background(), err, nil)
	} else if h.logger != nil {
		h.logger.Error("internal handler error", "err", err)
	}
	writeError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "服务器内部错误")
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func parseUUIDParam(r *http.Request, name string) (uuid.UUID, error) {
	return uuid.Parse(chi.URLParam(r, name))
}

func parseOptionalUUIDQuery(r *http.Request, name string) (*uuid.UUID, error) {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return nil, nil
	}
	id, err := uuid.Parse(raw)
	if err != nil {
		return nil, err
	}
	return &id, nil
}

func parsePagination(r *http.Request, defaultSize int) (int, int) {
	page := 1
	if v, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && v > 0 {
		page = v
	}
	size := defaultSize
	if v, err := strconv.Atoi(r.URL.Query().Get("page_size")); err == nil && v > 0 && v <= 100 {
		size = v
	}
	return page, size
}

func (h *Handler) readSessionCookie(r *http.Request) string {
	c, err := r.Cookie(h.cfg.CookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

func (h *Handler) setSessionCookie(w http.ResponseWriter, token string, expiresAt time.Time) {
	maxAge := int(time.Until(expiresAt).Seconds())
	if maxAge < 0 {
		maxAge = 0
	}
	http.SetCookie(w, &http.Cookie{
		Name:     h.cfg.CookieName,
		Value:    token,
		Path:     "/",
		Domain:   h.cfg.CookieDomain,
		MaxAge:   maxAge,
		Expires:  expiresAt,
		HttpOnly: true,
		Secure:   h.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *Handler) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     h.cfg.CookieName,
		Value:    "",
		Path:     "/",
		Domain:   h.cfg.CookieDomain,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   h.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (h *Handler) clientIP(r *http.Request) string {
	peer := remoteIP(r)
	if h.cfg.IsTrustedProxy(peer) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if first != "" {
				return first
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}
	return peer
}

func currentSession(r *http.Request) *model.SessionWithUser {
	swu, _ := r.Context().Value(ctxSessionKey).(*model.SessionWithUser)
	return swu
}

// RequireAuth ensures the request carries a valid active session cookie.
func (h *Handler) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		swu, reason, err := h.svc.AuthenticateSession(r.Context(), h.readSessionCookie(r))
		if err != nil {
			h.handleServiceErr(w, err)
			return
		}
		if swu == nil {
			if reason == "user_disabled" {
				writeError(w, http.StatusForbidden, "USER_DISABLED", "账号已被禁用")
				return
			}
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "未登录或登录已过期")
			return
		}
		ctx := context.WithValue(r.Context(), ctxSessionKey, swu)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireSuperAdmin ensures the authenticated user holds the super_admin role.
func (h *Handler) RequireSuperAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		swu := currentSession(r)
		if swu == nil || !swu.User.IsSuperAdmin() {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "需要超级管理员权限")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireSameOrigin provides lightweight CSRF defense for state-changing browser API requests.
func (h *Handler) RequireSameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}

		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin == "" {
			origin = strings.TrimSpace(r.Header.Get("Referer"))
		}
		if origin != "" {
			u, err := url.Parse(origin)
			if err != nil || u.Host == "" {
				writeError(w, http.StatusForbidden, "CSRF_FAILED", "非法请求来源")
				return
			}
			originHost := strings.ToLower(u.Hostname())
			reqHost := strings.ToLower(r.Host)
			if h2, _, err := net.SplitHostPort(reqHost); err == nil {
				reqHost = h2
			}
			if originHost != reqHost && originHost != h.cfg.PublicHost {
				writeError(w, http.StatusForbidden, "CSRF_FAILED", "跨站请求被拒绝")
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}
