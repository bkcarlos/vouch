package server

import (
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"vouch/internal/handler"
)

func NewRouter(h *handler.Handler, webFS fs.FS, logger *slog.Logger, mcpHandler ...http.Handler) http.Handler {
	r := chi.NewRouter()

	r.Use(middleware.RequestID)
	r.Use(middleware.Recoverer)
	r.Use(securityHeaders)
	r.Use(requestLogger(logger))

	// Health checks
	r.Get("/healthz", h.Healthz)
	r.Get("/readyz", h.Readyz)

	// MCP OAuth 2.1 Discovery & Protocol Endpoints (RFC 9728 / RFC 8414 / RFC 7591 / RFC 6749)
	r.Get("/.well-known/oauth-protected-resource", h.OAuthProtectedResourceMetadata)
	r.Get("/.well-known/oauth-protected-resource/mcp", h.OAuthProtectedResourceMetadata)
	r.Get("/.well-known/oauth-authorization-server", h.OAuthAuthorizationServerMetadata)
	r.Get("/.well-known/openid-configuration", h.OAuthAuthorizationServerMetadata)
	r.Post("/oauth/register", h.OAuthRegister)
	r.Post("/oauth/token", h.OAuthToken)

	// MCP Streamable HTTP endpoint (authenticated via user OAuth / personal Bearer token)
	if len(mcpHandler) > 0 && mcpHandler[0] != nil {
		r.Handle("/mcp", mcpHandler[0])
	}

	// API routes
	r.Route("/api", func(r chi.Router) {
		// Forward Auth endpoint (called internally by Caddy / Nginx)
		r.Get("/auth/verify", h.Verify)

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

			r.Get("/grants", h.AdminListGrants)
			r.Put("/grants", h.AdminUpsertGrant)
			r.Delete("/grants/{id}", h.AdminDeleteGrant)

			r.Get("/sessions", h.AdminListSessions)
			r.Delete("/sessions/{id}", h.AdminRevokeSession)

			r.Get("/audit-logs", h.AdminListAuditLogs)
		})
	})

	// Embedded Vue 3 SPA static files + History API fallback
	if webFS != nil {
		r.Handle("/*", spaHandler(webFS))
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

func requestLogger(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			next.ServeHTTP(ww, r)

			// Keep verify/health logs at debug level to avoid log floods on high-traffic gateways.
			level := slog.LevelInfo
			if r.URL.Path == "/api/auth/verify" || r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
				level = slog.LevelDebug
			}
			logger.Log(r.Context(), level, "http request",
				"method", r.Method,
				"path", r.URL.Path,
				"status", ww.Status(),
				"duration_ms", time.Since(start).Milliseconds(),
				"remote", r.RemoteAddr,
			)
		})
	}
}
