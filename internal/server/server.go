package server

import (
	"context"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"runtime/debug"
	"strings"
	"time"

	gpmiddleware "github.com/bkcarlos/goparts/middleware"
	"github.com/go-chi/chi/v5"

	"vouch/internal/handler"
)

func NewRouter(h *handler.Handler, webFS fs.FS, logger *slog.Logger, mcpHandler ...http.Handler) http.Handler {
	r := chi.NewRouter()

	r.Use(adaptMiddleware(gpmiddleware.RequestID(false)))
	r.Use(adaptMiddleware(gpmiddleware.Recover(func(ctx context.Context, recovered any) {
		if logger != nil {
			logger.ErrorContext(ctx, "http handler panicked",
				"panic", recovered,
				"request_id", gpmiddleware.ID(ctx),
				"stack", string(debug.Stack()),
			)
		}
	})))
	r.Use(securityHeaders)
	r.Use(requestLogger(logger))

	// Health checks
	r.Get("/healthz", h.Healthz)
	r.Get("/readyz", h.Readyz)

	var spaFallback http.Handler
	if webFS != nil {
		spaFallback = spaHandler(webFS)
	}

	// OIDC 1.0 & OAuth 2.1 Discovery & Protocol Endpoints
	// (OpenID Connect Core/Discovery/RP-Initiated Logout + RFC 9728 / 8414 / 7591 / 8707 / 9068 / 7517 / 7009 / 6749)
	r.Get("/.well-known/oauth-protected-resource", h.OAuthProtectedResourceMetadata)
	r.Get("/.well-known/oauth-protected-resource/mcp", h.OAuthProtectedResourceMetadata)
	r.Options("/.well-known/oauth-protected-resource", h.OAuthCORSPreflight("GET, OPTIONS"))
	r.Options("/.well-known/oauth-protected-resource/mcp", h.OAuthCORSPreflight("GET, OPTIONS"))
	r.Get("/oauth/resource-metadata/{code}", h.OAuthAppProtectedResourceMetadata)
	r.Options("/oauth/resource-metadata/{code}", h.OAuthCORSPreflight("GET, OPTIONS"))
	r.Get("/.well-known/oauth-authorization-server", h.OAuthAuthorizationServerMetadata)
	r.Get("/.well-known/openid-configuration", h.OAuthAuthorizationServerMetadata)
	r.Get("/.well-known/jwks.json", h.OIDCJWKS)
	r.Options("/.well-known/openid-configuration", h.OAuthCORSPreflight("GET, OPTIONS"))
	r.Options("/.well-known/oauth-authorization-server", h.OAuthCORSPreflight("GET, OPTIONS"))
	r.Options("/.well-known/jwks.json", h.OAuthCORSPreflight("GET, OPTIONS"))

	r.Get("/oauth/authorize", h.OAuthAuthorize(spaFallback))
	r.Post("/oauth/authorize", h.OAuthAuthorize(spaFallback))
	r.Post("/oauth/register", h.OAuthRegister)
	r.Options("/oauth/register", h.OAuthCORSPreflight("POST, OPTIONS"))
	r.Post("/oauth/token", h.OAuthToken)
	r.Options("/oauth/token", h.OAuthCORSPreflight("POST, OPTIONS"))
	r.Get("/oauth/userinfo", h.OIDCUserInfo)
	r.Post("/oauth/userinfo", h.OIDCUserInfo)
	r.Options("/oauth/userinfo", h.OAuthCORSPreflight("GET, POST, OPTIONS"))
	r.Post("/oauth/revoke", h.OAuthRevoke)
	r.Options("/oauth/revoke", h.OAuthCORSPreflight("POST, OPTIONS"))
	r.Get("/oauth/logout", h.OIDCEndSession)
	r.Post("/oauth/logout", h.OIDCEndSession)

	// MCP Streamable HTTP endpoint (authenticated via user OAuth / personal Bearer token)
	if len(mcpHandler) > 0 && mcpHandler[0] != nil {
		r.With(adaptMiddleware(gpmiddleware.BodyLimit(2<<20))).Handle("/mcp", mcpHandler[0])
	}

	// API routes
	r.Route("/api", func(r chi.Router) {
		r.Use(adaptMiddleware(gpmiddleware.BodyLimit(1 << 20)))

		// Public auth routes
		r.With(h.RequireSameOrigin).Post("/auth/login", h.Login)

		// Headless MCP token login & logout (authenticated via credentials / Bearer token, not cookies)
		r.Post("/auth/mcp-token", h.ExchangeMCPToken)
		r.Delete("/auth/mcp-token", h.RevokeCurrentMCPToken)

		// Authenticated self-service routes
		r.Group(func(r chi.Router) {
			r.Use(h.RequireAuth)
			r.Use(h.RequireSameOrigin)

			r.Post("/auth/logout", h.Logout)
			r.Get("/auth/me", h.Me)
			r.Put("/auth/password", h.ChangePassword)
			r.Get("/auth/apps", h.PortalApps)
			r.Get("/auth/sessions", h.ListOwnSessions)
			r.Delete("/auth/sessions/{id}", h.RevokeOwnSession)
			r.Get("/auth/mcp-tokens", h.ListOwnMCPTokens)
			r.Post("/auth/mcp-tokens", h.CreateOwnMCPToken)
			r.Delete("/auth/mcp-tokens/{id}", h.RevokeOwnMCPToken)

			r.Get("/oauth/consent", h.OAuthConsentInfo)
			r.Post("/oauth/consent", h.OAuthConsentDecision)
			r.Get("/oauth/logout", h.OIDCLogoutInfo)
			r.Post("/oauth/logout", h.OIDCLogoutConfirm)
		})

		// Super Admin console routes
		r.Route("/admin", func(r chi.Router) {
			r.Use(h.RequireAuth)
			r.Use(h.RequireSuperAdmin)
			r.Use(h.RequireSameOrigin)

			r.Get("/users", h.AdminListUsers)
			r.Post("/users", h.AdminCreateUser)
			r.Get("/users/{id}", h.AdminGetUser)
			r.Put("/users/{id}", h.AdminUpdateUser)
			r.Post("/users/{id}/reset-password", h.AdminResetPassword)
			r.Delete("/users/{id}", h.AdminDeleteUser)
			r.Delete("/users/{id}/sessions", h.AdminRevokeUserSessions)
			r.Put("/users/{id}/roles", h.AdminSetUserRoles)

			r.Get("/roles", h.AdminListRoles)
			r.Post("/roles", h.AdminCreateRole)
			r.Get("/roles/{id}", h.AdminGetRole)
			r.Put("/roles/{id}", h.AdminUpdateRole)
			r.Delete("/roles/{id}", h.AdminDeleteRole)
			r.Put("/roles/{id}/apps", h.AdminSetRoleApps)
			r.Put("/roles/{id}/members", h.AdminSetRoleMembers)

			r.Get("/apps", h.AdminListApps)
			r.Post("/apps", h.AdminCreateApp)
			r.Put("/apps/{id}", h.AdminUpdateApp)
			r.Delete("/apps/{id}", h.AdminDeleteApp)
			r.Post("/apps/{id}/oidc/rotate-secret", h.AdminRotateAppOIDCSecret)
			r.Get("/oidc-info", h.AdminGetOIDCInfo)
			r.Post("/oidc-keys/rotate", h.AdminRotateOIDCSigningKey)
			r.Delete("/oidc-keys/{kid}", h.AdminRetireOIDCSigningKey)

			r.Get("/grants", h.AdminListGrants)
			r.Put("/grants", h.AdminUpsertGrant)
			r.Delete("/grants/{id}", h.AdminDeleteGrant)

			r.Get("/sessions", h.AdminListSessions)
			r.Delete("/sessions/{id}", h.AdminRevokeSession)

			r.Get("/audit-logs", h.AdminListAuditLogs)
		})
	})

	// Embedded Vue 3 SPA static files + History API fallback
	if spaFallback != nil {
		r.Handle("/*", spaFallback)
	}

	return r
}

func spaHandler(dist fs.FS) http.Handler {
	fileServer := http.FileServer(http.FS(dist))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/mcp" {
			http.NotFound(w, r)
			return
		}

		cleanPath := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if cleanPath == "" || cleanPath == "." {
			serveIndex(w, r, dist)
			return
		}

		f, err := dist.Open(cleanPath)
		if err == nil {
			stat, statErr := f.Stat()
			_ = f.Close()
			if statErr == nil && !stat.IsDir() {
				if strings.HasPrefix(cleanPath, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				fileServer.ServeHTTP(w, r)
				return
			}
		}

		// SPA fallback to index.html
		serveIndex(w, r, dist)
	})
}

func serveIndex(w http.ResponseWriter, r *http.Request, dist fs.FS) {
	data, err := fs.ReadFile(dist, "index.html")
	if err != nil {
		http.Error(w, "Vouch frontend assets not built (run `make build`)", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		next.ServeHTTP(w, r)
	})
}

func adaptMiddleware(m gpmiddleware.Middleware) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return m(next)
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (w *statusRecorder) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusRecorder) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusRecorder) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func requestLogger(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			ww := &statusRecorder{ResponseWriter: w}
			next.ServeHTTP(ww, r)
			if logger == nil {
				return
			}

			status := ww.status
			if status == 0 {
				status = http.StatusOK
			}

			// Keep health logs at debug level to avoid log noise.
			level := slog.LevelInfo
			if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
				level = slog.LevelDebug
			}
			logger.Log(r.Context(), level, "http request",
				"request_id", gpmiddleware.ID(r.Context()),
				"method", r.Method,
				"path", r.URL.Path,
				"status", status,
				"duration_ms", time.Since(start).Milliseconds(),
				"remote", r.RemoteAddr,
			)
		})
	}
}
