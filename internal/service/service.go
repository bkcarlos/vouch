package service

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/bkcarlos/goparts/apperror"
	gpcache "github.com/bkcarlos/goparts/cache"
	"github.com/google/uuid"

	"vouch/internal/config"
	"vouch/internal/model"
	"vouch/internal/repository"
	"vouch/internal/security"
)

var (
	ErrInvalidCredentials = apperror.New("INVALID_CREDENTIALS", "用户名或密码错误")
	ErrUserDisabled       = apperror.New("USER_DISABLED", "账号已被禁用")
	ErrRateLimited        = apperror.New("RATE_LIMITED", "登录尝试过于频繁，请稍后再试")
	ErrValidation         = apperror.New("VALIDATION_ERROR", "参数校验失败")
	ErrForbiddenAction    = apperror.New("FORBIDDEN", "禁止执行该操作")
	ErrNoMCPPermission    = apperror.New("NO_MCP_PERMISSION", "当前账号未获得 vouch-mcp 调用权限")
	ErrNoAppPermission    = apperror.New("NO_APP_PERMISSION", "当前账号无权访问该应用")
	ErrInvalidMCPToken    = apperror.New("INVALID_MCP_TOKEN", "MCP Token 无效或已过期")

	usernameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{2,64}$`)
	appCodeRe  = regexp.MustCompile(`^[a-zA-Z0-9._-]{2,64}$`)
	clientIDRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{2,64}$`)
)

func validationErr(format string, args ...any) error {
	return apperror.New(ErrValidation.Code(), fmt.Sprintf(format, args...))
}

func forbiddenErr(format string, args ...any) error {
	return apperror.New(ErrForbiddenAction.Code(), fmt.Sprintf(format, args...))
}

const (
	sessionTouchInterval = 5 * time.Minute
	appCacheTTL          = 10 * time.Second
	appCacheKey          = "apps:all"
)

type Service struct {
	cfg    *config.Config
	repo   *repository.Repository
	logger *slog.Logger

	ipLimiter   *security.SlidingWindowLimiter
	userLimiter *security.SlidingWindowLimiter

	appCache *gpcache.Loader

	oidcMu           sync.RWMutex
	oidcSigningKey   *security.OIDCKeyPair
	oidcPublicKeys   map[string]*rsa.PublicKey
	oidcJWKS         []security.JWK
	oidcKeyMeta      []OIDCSigningKeySummary
	oidcKeysLoadedAt time.Time
}

func New(cfg *config.Config, repo *repository.Repository, logger *slog.Logger) *Service {
	appStore, _ := gpcache.NewMemory(8)
	return &Service{
		cfg:         cfg,
		repo:        repo,
		logger:      logger,
		ipLimiter:   security.NewSlidingWindowLimiter(25, 10*time.Minute),
		userLimiter: security.NewSlidingWindowLimiter(8, 10*time.Minute),
		appCache:    &gpcache.Loader{Store: appStore},
	}
}

func (s *Service) Ready(ctx context.Context) error {
	return s.repo.Ping(ctx)
}

// BootstrapAdmin creates the first super admin account if the users table is empty.
func (s *Service) BootstrapAdmin(ctx context.Context) error {
	count, err := s.repo.CountUsers(ctx)
	if err != nil {
		return fmt.Errorf("count users: %w", err)
	}
	if count > 0 {
		return nil
	}

	username := strings.TrimSpace(s.cfg.InitAdminUser)
	if !usernameRe.MatchString(username) {
		username = "admin"
	}

	password := s.cfg.InitAdminPassword
	generated := false
	if password == "" {
		password, err = security.GenerateRandomPassword(20)
		if err != nil {
			return fmt.Errorf("generate initial admin password: %w", err)
		}
		generated = true
	}

	hash, err := security.HashPassword(password)
	if err != nil {
		return fmt.Errorf("hash initial admin password: %w", err)
	}

	u := &model.User{
		Username:     username,
		DisplayName:  "Administrator",
		PasswordHash: hash,
		Status:       model.UserStatusActive,
	}
	if err := s.repo.CreateUser(ctx, u); err != nil {
		return fmt.Errorf("create initial admin: %w", err)
	}
	if err := s.repo.AddUserRoleByCode(ctx, u.ID, model.SystemRoleSuperAdmin); err != nil {
		return fmt.Errorf("assign super_admin role to initial admin: %w", err)
	}

	if generated {
		s.logger.Warn("initialized default super admin account (please change password immediately)",
			"username", username,
			"password", password,
		)
	} else {
		s.logger.Info("initialized default super admin account from environment", "username", username)
	}
	return nil
}

// StartBackgroundJobs runs periodic session cleanup and rate-limiter pruning until ctx is canceled.
func (s *Service) StartBackgroundJobs(ctx context.Context) {
	ticker := time.NewTicker(15 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			deleted, err := s.repo.CleanupExpiredSessions(ctx)
			if err != nil {
				s.logger.Error("cleanup expired sessions failed", "err", err)
			} else if deleted > 0 {
				s.logger.Info("cleaned up expired sessions", "deleted", deleted)
			}
			if deletedTokens, err := s.repo.CleanupExpiredMCPTokens(ctx); err != nil {
				s.logger.Error("cleanup expired MCP tokens failed", "err", err)
			} else if deletedTokens > 0 {
				s.logger.Info("cleaned up expired MCP tokens", "deleted", deletedTokens)
			}
			if err := s.repo.CleanupExpiredOAuthRecords(ctx); err != nil {
				s.logger.Error("cleanup expired OAuth records failed", "err", err)
			}
			s.ipLimiter.Cleanup()
			s.userLimiter.Cleanup()
		}
	}
}

// ---------- App Cache ----------

func (s *Service) getCachedApps(ctx context.Context) ([]model.App, error) {
	if s.appCache == nil || s.appCache.Store == nil {
		return s.repo.ListApps(ctx)
	}
	raw, err := s.appCache.LoadOrFetch(ctx, appCacheKey, appCacheTTL, func(fetchCtx context.Context) ([]byte, error) {
		apps, err := s.repo.ListApps(fetchCtx)
		if err != nil {
			return nil, err
		}
		return json.Marshal(apps)
	})
	if err != nil {
		return nil, err
	}
	var apps []model.App
	if err := json.Unmarshal(raw, &apps); err != nil {
		_ = s.appCache.Store.Delete(ctx, appCacheKey)
		return s.repo.ListApps(ctx)
	}
	return apps, nil
}

func (s *Service) invalidateAppCache() {
	if s.appCache != nil && s.appCache.Store != nil {
		_ = s.appCache.Store.Delete(context.Background(), appCacheKey)
	}
}

// ---------- Auth & Self-Service ----------

type LoginInput struct {
	Username  string
	Password  string
	Redirect  string
	IPAddress string
	UserAgent string
}

type LoginResult struct {
	User        model.User
	RawToken    string
	RedirectURL string
	ExpiresAt   time.Time
}

func (s *Service) Login(ctx context.Context, in LoginInput) (*LoginResult, error) {
	username := strings.TrimSpace(in.Username)
	if username == "" || in.Password == "" {
		return nil, ErrInvalidCredentials
	}

	userKey := strings.ToLower(in.IPAddress) + "|" + strings.ToLower(username)
	if !s.ipLimiter.Allow(in.IPAddress) || !s.userLimiter.Allow(userKey) {
		return nil, ErrRateLimited
	}

	user, err := s.repo.GetUserByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			security.DummyVerify(in.Password)
			s.ipLimiter.RecordFailure(in.IPAddress)
			s.userLimiter.RecordFailure(userKey)
			s.recordAudit(ctx, nil, username, "auth.login_failed", "user", username, in.IPAddress, in.UserAgent, map[string]any{"reason": "unknown_user"})
			return nil, ErrInvalidCredentials
		}
		return nil, err
	}

	ok, err := security.VerifyPassword(in.Password, user.PasswordHash)
	if err != nil || !ok {
		s.ipLimiter.RecordFailure(in.IPAddress)
		s.userLimiter.RecordFailure(userKey)
		s.recordAudit(ctx, &user.ID, user.Username, "auth.login_failed", "user", user.ID.String(), in.IPAddress, in.UserAgent, map[string]any{"reason": "bad_password"})
		return nil, ErrInvalidCredentials
	}

	if user.Status != model.UserStatusActive {
		s.recordAudit(ctx, &user.ID, user.Username, "auth.login_failed", "user", user.ID.String(), in.IPAddress, in.UserAgent, map[string]any{"reason": "disabled"})
		return nil, ErrUserDisabled
	}

	s.userLimiter.Reset(userKey)

	rawToken, err := security.GenerateSessionToken()
	if err != nil {
		return nil, fmt.Errorf("generate session token: %w", err)
	}
	expiresAt := time.Now().Add(s.cfg.SessionTTL)
	sess := &model.Session{
		TokenHash: security.HashToken(rawToken),
		UserID:    user.ID,
		IPAddress: in.IPAddress,
		UserAgent: in.UserAgent,
		ExpiresAt: expiresAt,
	}
	if err := s.repo.CreateSession(ctx, sess); err != nil {
		return nil, err
	}

	_ = s.repo.TouchUserLastLogin(ctx, user.ID)
	s.recordAudit(ctx, &user.ID, user.Username, "auth.login", "session", sess.ID.String(), in.IPAddress, in.UserAgent, nil)

	appHosts := s.collectEnabledAppHosts(ctx)
	redirectURL := security.ValidateRedirectURL(in.Redirect, s.cfg.AllowedRedirectDomains, appHosts, !s.cfg.CookieSecure, "/portal")

	return &LoginResult{
		User:        *user,
		RawToken:    rawToken,
		RedirectURL: redirectURL,
		ExpiresAt:   expiresAt,
	}, nil
}

func (s *Service) collectEnabledAppHosts(ctx context.Context) []string {
	apps, err := s.getCachedApps(ctx)
	if err != nil {
		return nil
	}
	hosts := make([]string, 0, len(apps))
	for _, a := range apps {
		if a.Enabled && a.MatchHost != "" && a.MatchHost != "*" {
			hosts = append(hosts, a.MatchHost)
		}
	}
	return hosts
}

func (s *Service) AuthenticateSession(ctx context.Context, rawToken string) (*model.SessionWithUser, string, error) {
	if strings.TrimSpace(rawToken) == "" {
		return nil, "unauthenticated", nil
	}

	swu, err := s.repo.GetActiveSessionWithUser(ctx, security.HashToken(rawToken))
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, "session_expired", nil
		}
		return nil, "", err
	}

	if swu.User.Status != model.UserStatusActive {
		return nil, "user_disabled", nil
	}

	// Throttled last_active_at & sliding TTL refresh to minimize PostgreSQL write load.
	if time.Since(swu.Session.LastActiveAt) > sessionTouchInterval {
		var nextExp *time.Time
		if s.cfg.SessionSliding {
			t := time.Now().Add(s.cfg.SessionTTL)
			nextExp = &t
		}
		sessID := swu.Session.ID
		go func() {
			tctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := s.repo.TouchSession(tctx, sessID, nextExp); err != nil {
				s.logger.Debug("touch session failed", "session_id", sessID, "err", err)
			}
		}()
	}

	return swu, "", nil
}

func (s *Service) Logout(ctx context.Context, swu *model.SessionWithUser, ip, ua string) error {
	if swu == nil {
		return nil
	}
	err := s.repo.RevokeSessionByID(ctx, swu.Session.ID)
	if err != nil && !errors.Is(err, repository.ErrNotFound) {
		return err
	}
	s.recordAudit(ctx, &swu.User.ID, swu.User.Username, "auth.logout", "session", swu.Session.ID.String(), ip, ua, nil)
	return nil
}

func (s *Service) ChangeOwnPassword(ctx context.Context, swu *model.SessionWithUser, currentPassword, newPassword, ip, ua string) error {
	if len(newPassword) < 8 {
		return validationErr("新密码长度不能少于 8 位")
	}
	ok, err := security.VerifyPassword(currentPassword, swu.User.PasswordHash)
	if err != nil || !ok {
		return ErrInvalidCredentials
	}
	hash, err := security.HashPassword(newPassword)
	if err != nil {
		return err
	}
	if err := s.repo.UpdateUserPassword(ctx, swu.User.ID, hash); err != nil {
		return err
	}
	_ = s.repo.RevokeAllUserSessions(ctx, swu.User.ID, &swu.Session.ID)
	s.recordAudit(ctx, &swu.User.ID, swu.User.Username, "auth.password_change", "user", swu.User.ID.String(), ip, ua, nil)
	return nil
}

func (s *Service) ListPortalApps(ctx context.Context, user *model.User) ([]model.PortalApp, error) {
	return s.repo.ListPortalAppsForUser(ctx, user, s.cfg.SuperAdminRole)
}

func (s *Service) ListOwnSessions(ctx context.Context, swu *model.SessionWithUser) ([]model.Session, error) {
	return s.repo.ListUserActiveSessions(ctx, swu.User.ID, swu.Session.ID)
}

func (s *Service) RevokeOwnSession(ctx context.Context, swu *model.SessionWithUser, sessionID uuid.UUID, ip, ua string) error {
	if err := s.repo.RevokeUserSessionByID(ctx, swu.User.ID, sessionID); err != nil {
		return err
	}
	s.recordAudit(ctx, &swu.User.ID, swu.User.Username, "auth.session_revoke", "session", sessionID.String(), ip, ua, nil)
	return nil
}

// ---------- Forward Auth Verification ----------

type VerifyResult struct {
	StatusCode int
	Reason     string
	AppCode    string
	User       *model.User
	Role       string
}

func (s *Service) VerifyForwardAuth(ctx context.Context, rawToken, host, uri string) (*VerifyResult, error) {
	apps, err := s.getCachedApps(ctx)
	if err != nil {
		return nil, err
	}

	matchedApp := security.MatchApp(apps, host, uri)
	swu, unauthReason, err := s.AuthenticateSession(ctx, rawToken)
	if err != nil {
		return nil, err
	}

	// If target app is explicitly public, allow anonymous access; inject identity if logged in.
	if matchedApp != nil && matchedApp.AccessMode == model.AccessModePublic {
		if swu == nil {
			return &VerifyResult{
				StatusCode: http.StatusOK,
				AppCode:    matchedApp.Code,
			}, nil
		}
		role, err := s.resolveUserRoleForApp(ctx, &swu.User, matchedApp)
		if err != nil {
			return nil, err
		}
		if role == "" {
			role = matchedApp.DefaultRole
		}
		return &VerifyResult{
			StatusCode: http.StatusOK,
			AppCode:    matchedApp.Code,
			User:       &swu.User,
			Role:       role,
		}, nil
	}

	// Non-public requests require a valid active session.
	if swu == nil {
		return &VerifyResult{
			StatusCode: http.StatusUnauthorized,
			Reason:     unauthReason,
		}, nil
	}

	// Fail-closed when no registered enabled app matches the target host/path.
	if matchedApp == nil {
		return &VerifyResult{
			StatusCode: http.StatusForbidden,
			Reason:     "app_not_registered",
			AppCode:    "unknown",
		}, nil
	}

	role, err := s.resolveUserRoleForApp(ctx, &swu.User, matchedApp)
	if err != nil {
		return nil, err
	}
	if role == "" {
		return &VerifyResult{
			StatusCode: http.StatusForbidden,
			Reason:     "no_app_permission",
			AppCode:    matchedApp.Code,
		}, nil
	}

	return &VerifyResult{
		StatusCode: http.StatusOK,
		AppCode:    matchedApp.Code,
		User:       &swu.User,
		Role:       role,
	}, nil
}

func (s *Service) resolveUserRoleForApp(ctx context.Context, user *model.User, app *model.App) (string, error) {
	// 1. Direct per-user app grant takes highest precedence (explicit override).
	grant, err := s.repo.GetGrant(ctx, user.ID, app.ID)
	if err != nil && !errors.Is(err, repository.ErrNotFound) {
		return "", err
	}
	if grant != nil {
		return grant.Role, nil
	}
	// 2. Super admin role has full access unless explicitly overridden by a direct grant above.
	if user.IsSuperAdmin() {
		return s.cfg.SuperAdminRole, nil
	}
	// 3. Role-based app grants inherited via user_roles -> role_app_grants.
	roleAppRoles, err := s.repo.GetUserRoleAppRoles(ctx, user.ID, app.ID)
	if err != nil {
		return "", err
	}
	if best := model.PickHighestAppRole(roleAppRoles); best != "" {
		return best, nil
	}
	// 4. Fallback for apps open to any authenticated user.
	if app.AccessMode == model.AccessModeAuthenticated {
		if app.DefaultRole != "" {
			return app.DefaultRole, nil
		}
		return "user", nil
	}
	return "", nil
}

// ---------- Admin Operations ----------

type CreateUserInput struct {
	Username    string
	Email       string
	DisplayName string
	Password    string
	RoleIDs     []uuid.UUID
}

func (s *Service) AdminListUsers(ctx context.Context, q, status string, page, pageSize int) ([]model.User, int64, error) {
	return s.repo.ListUsers(ctx, q, status, page, pageSize)
}

func (s *Service) AdminGetUser(ctx context.Context, id uuid.UUID) (*model.User, []model.GrantDetail, error) {
	u, err := s.repo.GetUserByID(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	grants, err := s.repo.ListGrants(ctx, &id, nil)
	if err != nil {
		return nil, nil, err
	}
	return u, grants, nil
}

func actorInfo(actor *model.User) (*uuid.UUID, string) {
	if actor == nil {
		return nil, "cli"
	}
	if actor.ID == uuid.Nil {
		name := actor.Username
		if name == "" {
			name = "system"
		}
		return nil, name
	}
	id := actor.ID
	return &id, actor.Username
}

func (s *Service) AdminGetUserByID(ctx context.Context, id uuid.UUID) (*model.User, error) {
	return s.repo.GetUserByID(ctx, id)
}

func (s *Service) AdminGetUserByUsername(ctx context.Context, username string) (*model.User, error) {
	return s.repo.GetUserByUsername(ctx, strings.TrimSpace(username))
}

func (s *Service) AdminCreateUser(ctx context.Context, actor *model.User, in CreateUserInput, ip, ua string) (*model.User, error) {
	in.Username = strings.TrimSpace(in.Username)
	in.Email = strings.TrimSpace(in.Email)
	in.DisplayName = strings.TrimSpace(in.DisplayName)
	if !usernameRe.MatchString(in.Username) {
		return nil, validationErr("用户名须为 2-64 位字母、数字或 ._-")
	}
	if len(in.Password) < 8 {
		return nil, validationErr("密码长度不能少于 8 位")
	}
	if in.DisplayName == "" {
		in.DisplayName = in.Username
	}

	hash, err := security.HashPassword(in.Password)
	if err != nil {
		return nil, err
	}
	u := &model.User{
		Username:     in.Username,
		Email:        in.Email,
		DisplayName:  in.DisplayName,
		PasswordHash: hash,
		Status:       model.UserStatusActive,
	}
	if err := s.repo.CreateUser(ctx, u); err != nil {
		return nil, err
	}
	if len(in.RoleIDs) > 0 {
		if err := s.repo.ReplaceUserRoles(ctx, u.ID, in.RoleIDs); err != nil {
			return nil, err
		}
		if loaded, err := s.repo.GetUserByID(ctx, u.ID); err == nil {
			u = loaded
		}
	}
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "user.create", "user", u.ID.String(), ip, ua, map[string]any{
		"username":   u.Username,
		"role_count": len(u.Roles),
	})
	return u, nil
}

type UpdateUserInput struct {
	Email       string
	DisplayName string
	Status      string
	RoleIDs     *[]uuid.UUID
}

func (s *Service) AdminUpdateUser(ctx context.Context, actor *model.User, targetID uuid.UUID, in UpdateUserInput, ip, ua string) (*model.User, error) {
	target, err := s.repo.GetUserByID(ctx, targetID)
	if err != nil {
		return nil, err
	}
	if in.Status != model.UserStatusActive && in.Status != model.UserStatusDisabled {
		return nil, validationErr("无效的用户状态")
	}

	willBeSuperAdmin := target.IsSuperAdmin()
	if in.RoleIDs != nil {
		hasSuper, err := s.containsSuperAdminRoleID(ctx, *in.RoleIDs)
		if err != nil {
			return nil, err
		}
		willBeSuperAdmin = hasSuper
	}

	// Prevent disabling or demoting the last active super admin.
	wasActiveAdmin := target.IsSuperAdmin() && target.Status == model.UserStatusActive
	willBeActiveAdmin := willBeSuperAdmin && in.Status == model.UserStatusActive
	if wasActiveAdmin && !willBeActiveAdmin {
		count, err := s.repo.CountActiveSuperAdmins(ctx)
		if err != nil {
			return nil, err
		}
		if count <= 1 {
			return nil, forbiddenErr("不能禁用或降级最后一个活跃的超级管理员")
		}
	}

	target.Email = strings.TrimSpace(in.Email)
	target.DisplayName = strings.TrimSpace(in.DisplayName)
	if target.DisplayName == "" {
		target.DisplayName = target.Username
	}
	target.Status = in.Status

	if err := s.repo.UpdateUser(ctx, target); err != nil {
		return nil, err
	}
	if in.RoleIDs != nil {
		if err := s.repo.ReplaceUserRoles(ctx, target.ID, *in.RoleIDs); err != nil {
			return nil, err
		}
	}
	if loaded, err := s.repo.GetUserByID(ctx, target.ID); err == nil {
		target = loaded
	}
	if target.Status == model.UserStatusDisabled {
		_ = s.repo.RevokeAllUserSessions(ctx, target.ID, nil)
		_ = s.repo.RevokeAllUserMCPTokens(ctx, target.ID)
		_ = s.repo.RevokeAllUserOAuthRefreshTokens(ctx, target.ID)
		_ = s.repo.RevokeAllUserOIDCAccessTokens(ctx, target.ID)
	}
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "user.update", "user", target.ID.String(), ip, ua, map[string]any{
		"status":     target.Status,
		"role_count": len(target.Roles),
	})
	return target, nil
}

func (s *Service) AdminResetPassword(ctx context.Context, actor *model.User, targetID uuid.UUID, newPassword, ip, ua string) error {
	if len(newPassword) < 8 {
		return validationErr("新密码长度不能少于 8 位")
	}
	hash, err := security.HashPassword(newPassword)
	if err != nil {
		return err
	}
	if err := s.repo.UpdateUserPassword(ctx, targetID, hash); err != nil {
		return err
	}
	_ = s.repo.RevokeAllUserSessions(ctx, targetID, nil)
	_ = s.repo.RevokeAllUserMCPTokens(ctx, targetID)
	_ = s.repo.RevokeAllUserOAuthRefreshTokens(ctx, targetID)
	_ = s.repo.RevokeAllUserOIDCAccessTokens(ctx, targetID)
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "user.reset_password", "user", targetID.String(), ip, ua, nil)
	return nil
}

func (s *Service) AdminDeleteUser(ctx context.Context, actor *model.User, targetID uuid.UUID, ip, ua string) error {
	if actor != nil && actor.ID == targetID {
		return forbiddenErr("不能删除当前登录账号")
	}
	target, err := s.repo.GetUserByID(ctx, targetID)
	if err != nil {
		return err
	}
	if target.IsSuperAdmin() && target.Status == model.UserStatusActive {
		count, err := s.repo.CountActiveSuperAdmins(ctx)
		if err != nil {
			return err
		}
		if count <= 1 {
			return forbiddenErr("不能删除最后一个超级管理员")
		}
	}
	if err := s.repo.DeleteUser(ctx, targetID); err != nil {
		return err
	}
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "user.delete", "user", targetID.String(), ip, ua, map[string]any{"username": target.Username})
	return nil
}

// ---------- Apps Admin ----------

type AppOIDCInput struct {
	Enabled                 bool
	ClientID                string
	RedirectURIs            []string
	PostLogoutRedirectURIs  []string
	AllowedScopes           []string
	GrantTypes              []string
	TokenEndpointAuthMethod string
	RequirePKCE             bool
	SkipConsent             bool
	IDTokenTTLSeconds       int
	AccessTokenTTLSeconds   int
	RefreshTokenTTLSeconds  int
}

type AppInput struct {
	Code            string
	Name            string
	Description     string
	MatchHost       string
	MatchPathPrefix string
	AccessMode      string
	DefaultRole     string
	HomeURL         string
	IconURL         string
	ShowInPortal    bool
	Enabled         bool
	SortOrder       int
	OIDC            *AppOIDCInput
}

func normalizeAppInput(in *AppInput, keepExistingOIDC bool) error {
	in.Code = strings.TrimSpace(in.Code)
	in.Name = strings.TrimSpace(in.Name)
	in.Description = strings.TrimSpace(in.Description)
	in.MatchHost = strings.ToLower(strings.TrimSpace(in.MatchHost))
	in.MatchPathPrefix = strings.TrimSpace(in.MatchPathPrefix)
	in.DefaultRole = strings.TrimSpace(in.DefaultRole)
	in.HomeURL = strings.TrimSpace(in.HomeURL)
	in.IconURL = strings.TrimSpace(in.IconURL)

	if !appCodeRe.MatchString(in.Code) {
		return validationErr("应用标识 code 须为 2-64 位字母、数字或 ._-")
	}
	if in.Name == "" {
		return validationErr("应用名称不能为空")
	}

	oidcEnabled := (in.OIDC != nil && in.OIDC.Enabled) || (in.OIDC == nil && keepExistingOIDC)
	if in.MatchHost == "" && !oidcEnabled {
		return validationErr("请至少配置一种接入方式：填写 Forward Auth 匹配域名，或启用 OIDC 单点登录")
	}
	if in.MatchPathPrefix == "" {
		in.MatchPathPrefix = "/"
	}
	if !strings.HasPrefix(in.MatchPathPrefix, "/") {
		return validationErr("路径前缀必须以 / 开头")
	}
	if in.MatchPathPrefix != "/" {
		in.MatchPathPrefix = strings.TrimRight(in.MatchPathPrefix, "/")
	}
	if in.AccessMode == "" {
		in.AccessMode = model.AccessModeRestricted
	}
	if in.AccessMode != model.AccessModeRestricted && in.AccessMode != model.AccessModeAuthenticated && in.AccessMode != model.AccessModePublic {
		return validationErr("无效的 access_mode")
	}
	if in.DefaultRole == "" {
		in.DefaultRole = "user"
	}
	if in.OIDC != nil && in.OIDC.Enabled {
		if err := normalizeAppOIDCInput(in.Code, in.OIDC); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) AdminListApps(ctx context.Context) ([]model.App, error) {
	return s.repo.ListApps(ctx)
}

func (s *Service) AdminCreateApp(ctx context.Context, actor *model.User, in AppInput, ip, ua string) (*model.App, error) {
	if err := normalizeAppInput(&in, false); err != nil {
		return nil, err
	}
	a := &model.App{
		Code:            in.Code,
		Name:            in.Name,
		Description:     in.Description,
		MatchHost:       in.MatchHost,
		MatchPathPrefix: in.MatchPathPrefix,
		AccessMode:      in.AccessMode,
		DefaultRole:     in.DefaultRole,
		HomeURL:         in.HomeURL,
		IconURL:         in.IconURL,
		ShowInPortal:    in.ShowInPortal,
		Enabled:         in.Enabled,
		SortOrder:       in.SortOrder,
	}
	if err := s.repo.CreateApp(ctx, a); err != nil {
		return nil, err
	}

	var generatedSecret string
	if in.OIDC != nil && in.OIDC.Enabled {
		secret, err := s.upsertAppOIDCClient(ctx, a, in.OIDC)
		if err != nil {
			_ = s.repo.DeleteApp(ctx, a.ID)
			return nil, err
		}
		generatedSecret = secret
	}

	if loaded, err := s.repo.GetAppByID(ctx, a.ID); err == nil {
		a = loaded
	}
	a.OIDCClientSecret = generatedSecret

	s.invalidateAppCache()
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "app.create", "app", a.ID.String(), ip, ua, map[string]any{
		"code":              a.Code,
		"match_host":        a.MatchHost,
		"match_path_prefix": a.MatchPathPrefix,
		"oidc_enabled":      a.OIDC != nil,
	})
	return a, nil
}

func (s *Service) AdminGetAppByID(ctx context.Context, id uuid.UUID) (*model.App, error) {
	return s.repo.GetAppByID(ctx, id)
}

func (s *Service) AdminGetAppByCode(ctx context.Context, code string) (*model.App, error) {
	return s.repo.GetAppByCode(ctx, strings.TrimSpace(code))
}

func (s *Service) AdminUpdateApp(ctx context.Context, actor *model.User, id uuid.UUID, in AppInput, ip, ua string) (*model.App, error) {
	existing, err := s.repo.GetAppByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := normalizeAppInput(&in, existing.OIDC != nil); err != nil {
		return nil, err
	}
	existing.Code = in.Code
	existing.Name = in.Name
	existing.Description = in.Description
	existing.MatchHost = in.MatchHost
	existing.MatchPathPrefix = in.MatchPathPrefix
	existing.AccessMode = in.AccessMode
	existing.DefaultRole = in.DefaultRole
	existing.HomeURL = in.HomeURL
	existing.IconURL = in.IconURL
	existing.ShowInPortal = in.ShowInPortal
	existing.Enabled = in.Enabled
	existing.SortOrder = in.SortOrder

	if err := s.repo.UpdateApp(ctx, existing); err != nil {
		return nil, err
	}

	var generatedSecret string
	if in.OIDC != nil {
		if in.OIDC.Enabled {
			secret, err := s.upsertAppOIDCClient(ctx, existing, in.OIDC)
			if err != nil {
				return nil, err
			}
			generatedSecret = secret
		} else {
			if err := s.repo.DeleteOIDCClientByAppID(ctx, existing.ID); err != nil {
				return nil, err
			}
		}
	} else if existing.OIDC != nil {
		// Legacy caller (e.g. MCP update_app) did not pass oidc config: keep OIDC client and sync name/enabled.
		if err := s.syncAppOIDCClientMetadata(ctx, existing); err != nil {
			return nil, err
		}
	}

	if loaded, err := s.repo.GetAppByID(ctx, existing.ID); err == nil {
		existing = loaded
	}
	existing.OIDCClientSecret = generatedSecret

	s.invalidateAppCache()
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "app.update", "app", existing.ID.String(), ip, ua, map[string]any{
		"code":         existing.Code,
		"enabled":      existing.Enabled,
		"oidc_enabled": existing.OIDC != nil,
	})
	return existing, nil
}

func (s *Service) AdminDeleteApp(ctx context.Context, actor *model.User, id uuid.UUID, ip, ua string) error {
	existing, err := s.repo.GetAppByID(ctx, id)
	if err != nil {
		return err
	}
	if err := s.repo.DeleteApp(ctx, id); err != nil {
		return err
	}
	s.invalidateAppCache()
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "app.delete", "app", id.String(), ip, ua, map[string]any{"code": existing.Code})
	return nil
}

// ---------- Grants Admin ----------

func (s *Service) AdminListGrants(ctx context.Context, userID, appID *uuid.UUID) ([]model.GrantDetail, error) {
	return s.repo.ListGrants(ctx, userID, appID)
}

func (s *Service) AdminUpsertGrant(ctx context.Context, actor *model.User, userID, appID uuid.UUID, role, ip, ua string) (*model.Grant, error) {
	role = strings.TrimSpace(role)
	if role == "" {
		role = "user"
	}
	if len(role) > 64 {
		return nil, validationErr("角色名过长")
	}
	g, err := s.repo.UpsertGrant(ctx, userID, appID, role)
	if err != nil {
		return nil, err
	}
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "grant.upsert", "grant", g.ID.String(), ip, ua, map[string]any{
		"user_id": userID.String(),
		"app_id":  appID.String(),
		"role":    role,
	})
	return g, nil
}

func (s *Service) AdminDeleteGrant(ctx context.Context, actor *model.User, id uuid.UUID, ip, ua string) error {
	if err := s.repo.DeleteGrant(ctx, id); err != nil {
		return err
	}
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "grant.delete", "grant", id.String(), ip, ua, nil)
	return nil
}

func (s *Service) AdminDeleteGrantByUserAndApp(ctx context.Context, actor *model.User, userID, appID uuid.UUID, ip, ua string) error {
	if err := s.repo.DeleteGrantByUserAndApp(ctx, userID, appID); err != nil {
		return err
	}
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "grant.delete", "grant", userID.String()+":"+appID.String(), ip, ua, map[string]any{
		"user_id": userID.String(),
		"app_id":  appID.String(),
	})
	return nil
}

// ---------- Sessions & Audit Admin ----------

func (s *Service) AdminListSessions(ctx context.Context, userID *uuid.UUID, page, pageSize int) ([]model.SessionDetail, int64, error) {
	return s.repo.ListActiveSessions(ctx, userID, page, pageSize)
}

func (s *Service) AdminRevokeSession(ctx context.Context, actor *model.User, sessionID uuid.UUID, ip, ua string) error {
	if err := s.repo.RevokeSessionByID(ctx, sessionID); err != nil {
		return err
	}
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "session.revoke", "session", sessionID.String(), ip, ua, nil)
	return nil
}

func (s *Service) AdminRevokeAllUserSessions(ctx context.Context, actor *model.User, userID uuid.UUID, ip, ua string) error {
	if err := s.repo.RevokeAllUserSessions(ctx, userID, nil); err != nil {
		return err
	}
	_ = s.repo.RevokeAllUserOIDCAccessTokens(ctx, userID)
	_ = s.repo.RevokeAllUserOAuthRefreshTokens(ctx, userID)
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "session.revoke_user", "user", userID.String(), ip, ua, nil)
	return nil
}

func (s *Service) AdminListAuditLogs(ctx context.Context, actorID *uuid.UUID, action string, page, pageSize int) ([]model.AuditLog, int64, error) {
	return s.repo.ListAuditLogs(ctx, actorID, action, page, pageSize)
}

func (s *Service) AdminListAuditLogsFiltered(ctx context.Context, actorID *uuid.UUID, actorUsername, action string, since *time.Time, page, pageSize int) ([]model.AuditLog, int64, error) {
	return s.repo.ListAuditLogsFiltered(ctx, actorID, actorUsername, action, since, page, pageSize)
}

func (s *Service) AdminSecurityAnomalyReport(ctx context.Context, windowHours, minFailures int) (*model.SecurityAnomalyReport, error) {
	return s.repo.GetSecurityAnomalyReport(ctx, windowHours, minFailures)
}

// ---------- MCP Permission & Token Management ----------

func NormalizeMCPRole(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "admin", "super_admin", "superadmin":
		return model.MCPRoleAdmin
	case "operator", "ops", "editor":
		return model.MCPRoleOperator
	case "auditor", "viewer", "read", "readonly", "user":
		return model.MCPRoleAuditor
	default:
		return ""
	}
}

func MCPRoleRank(role string) int {
	switch NormalizeMCPRole(role) {
	case model.MCPRoleAdmin:
		return 3
	case model.MCPRoleOperator:
		return 2
	case model.MCPRoleAuditor:
		return 1
	default:
		return 0
	}
}

func MinMCPRole(a, b string) string {
	ra, rb := MCPRoleRank(a), MCPRoleRank(b)
	if ra == 0 || rb == 0 {
		return ""
	}
	if ra <= rb {
		return NormalizeMCPRole(a)
	}
	return NormalizeMCPRole(b)
}

// ResolveUserMCPRole evaluates the user's current live MCP role based on the built-in `vouch-mcp` app.
func (s *Service) ResolveUserMCPRole(ctx context.Context, user *model.User) (string, error) {
	if user == nil || user.Status != model.UserStatusActive {
		return "", nil
	}

	app, err := s.repo.GetAppByCode(ctx, model.MCPAppCode)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			if user.IsSuperAdmin() {
				return model.MCPRoleAdmin, nil
			}
			return "", nil
		}
		return "", err
	}

	if !app.Enabled {
		if user.IsSuperAdmin() {
			return model.MCPRoleAdmin, nil
		}
		return "", nil
	}

	if user.IsSuperAdmin() {
		return model.MCPRoleAdmin, nil
	}

	grant, err := s.repo.GetGrant(ctx, user.ID, app.ID)
	if err != nil && !errors.Is(err, repository.ErrNotFound) {
		return "", err
	}
	if grant != nil {
		return NormalizeMCPRole(grant.Role), nil
	}
	roleAppRoles, err := s.repo.GetUserRoleAppRoles(ctx, user.ID, app.ID)
	if err != nil {
		return "", err
	}
	bestMCP := ""
	for _, r := range roleAppRoles {
		norm := NormalizeMCPRole(r)
		if MCPRoleRank(norm) > MCPRoleRank(bestMCP) {
			bestMCP = norm
		}
	}
	if bestMCP != "" {
		return bestMCP, nil
	}
	if app.AccessMode == model.AccessModeAuthenticated {
		return NormalizeMCPRole(app.DefaultRole), nil
	}
	return "", nil
}

type IssueMCPTokenInput struct {
	Username  string
	Password  string
	Name      string
	Role      string
	TTLHours  int
	IPAddress string
	UserAgent string
}

type IssueMCPTokenResult struct {
	Token     string         `json:"token"`
	Role      string         `json:"role"`
	ExpiresAt time.Time      `json:"expires_at"`
	User      model.User     `json:"user"`
	Record    model.MCPToken `json:"record"`
}

// IssueMCPTokenByCredentials performs headless username/password login to exchange for an MCP Bearer token.
func (s *Service) IssueMCPTokenByCredentials(ctx context.Context, in IssueMCPTokenInput) (*IssueMCPTokenResult, error) {
	username := strings.TrimSpace(in.Username)
	if username == "" || in.Password == "" {
		return nil, ErrInvalidCredentials
	}

	userKey := strings.ToLower(in.IPAddress) + "|" + strings.ToLower(username)
	if !s.ipLimiter.Allow(in.IPAddress) || !s.userLimiter.Allow(userKey) {
		return nil, ErrRateLimited
	}

	user, err := s.repo.GetUserByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			security.DummyVerify(in.Password)
			s.ipLimiter.RecordFailure(in.IPAddress)
			s.userLimiter.RecordFailure(userKey)
			s.recordAudit(ctx, nil, username, "auth.login_failed", "mcp_token", username, in.IPAddress, in.UserAgent, map[string]any{"reason": "unknown_user", "via": "mcp_token_exchange"})
			return nil, ErrInvalidCredentials
		}
		return nil, err
	}

	ok, err := security.VerifyPassword(in.Password, user.PasswordHash)
	if err != nil || !ok {
		s.ipLimiter.RecordFailure(in.IPAddress)
		s.userLimiter.RecordFailure(userKey)
		s.recordAudit(ctx, &user.ID, user.Username, "auth.login_failed", "mcp_token", user.ID.String(), in.IPAddress, in.UserAgent, map[string]any{"reason": "bad_password", "via": "mcp_token_exchange"})
		return nil, ErrInvalidCredentials
	}

	if user.Status != model.UserStatusActive {
		return nil, ErrUserDisabled
	}

	s.userLimiter.Reset(userKey)
	return s.issueMCPTokenForVerifiedUser(ctx, user, in.Name, in.Role, in.TTLHours, in.IPAddress, in.UserAgent)
}

// IssueMCPTokenForUser issues an MCP token for an already-authenticated Web session user.
func (s *Service) IssueMCPTokenForUser(ctx context.Context, user *model.User, name, requestedRole string, ttlHours int, ip, ua string) (*IssueMCPTokenResult, error) {
	return s.issueMCPTokenForVerifiedUser(ctx, user, name, requestedRole, ttlHours, ip, ua)
}

func (s *Service) issueMCPTokenForVerifiedUser(ctx context.Context, user *model.User, name, requestedRole string, ttlHours int, ip, ua string) (*IssueMCPTokenResult, error) {
	grantedRole, err := s.ResolveUserMCPRole(ctx, user)
	if err != nil {
		return nil, err
	}
	if grantedRole == "" {
		s.recordAudit(ctx, &user.ID, user.Username, "mcp.token_denied", "app", model.MCPAppCode, ip, ua, map[string]any{"reason": "no_mcp_permission"})
		return nil, ErrNoMCPPermission
	}

	effectiveRole := grantedRole
	if strings.TrimSpace(requestedRole) != "" {
		norm := NormalizeMCPRole(requestedRole)
		if norm == "" {
			return nil, validationErr("无效的 MCP 角色（支持 auditor / operator / admin）")
		}
		effectiveRole = MinMCPRole(grantedRole, norm)
	}

	if ttlHours <= 0 {
		ttlHours = 168 // 7 days default
	}
	if ttlHours > 2160 {
		ttlHours = 2160 // 90 days max
	}

	rawToken, err := security.GenerateMCPToken()
	if err != nil {
		return nil, fmt.Errorf("generate mcp token: %w", err)
	}

	tokenName := strings.TrimSpace(name)
	if tokenName == "" {
		tokenName = "mcp-client"
	}
	if len(tokenName) > 120 {
		tokenName = tokenName[:120]
	}

	prefix := rawToken
	if len(prefix) > 14 {
		prefix = prefix[:14]
	}

	rec := &model.MCPToken{
		TokenHash:   security.HashToken(rawToken),
		TokenPrefix: prefix,
		UserID:      user.ID,
		Name:        tokenName,
		MaxRole:     effectiveRole,
		IPAddress:   ip,
		UserAgent:   ua,
		ExpiresAt:   time.Now().Add(time.Duration(ttlHours) * time.Hour),
	}
	if err := s.repo.CreateMCPToken(ctx, rec); err != nil {
		return nil, err
	}

	s.recordAudit(ctx, &user.ID, user.Username, "mcp.token_issue", "mcp_token", rec.ID.String(), ip, ua, map[string]any{
		"name":      rec.Name,
		"max_role":  rec.MaxRole,
		"ttl_hours": ttlHours,
	})

	return &IssueMCPTokenResult{
		Token:     rawToken,
		Role:      effectiveRole,
		ExpiresAt: rec.ExpiresAt,
		User:      *user,
		Record:    *rec,
	}, nil
}

// AuthenticateMCPToken verifies a DB-backed user MCP token, enforcing live user status
// and current `vouch-mcp` grant role on every call.
func (s *Service) AuthenticateMCPToken(ctx context.Context, rawToken string) (*model.MCPAuthContext, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, ErrInvalidMCPToken
	}

	twu, err := s.repo.GetActiveMCPTokenWithUser(ctx, security.HashToken(rawToken))
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, ErrInvalidMCPToken
		}
		return nil, err
	}

	if twu.User.Status != model.UserStatusActive {
		return nil, ErrUserDisabled
	}

	liveRole, err := s.ResolveUserMCPRole(ctx, &twu.User)
	if err != nil {
		return nil, err
	}
	if liveRole == "" {
		return nil, ErrNoMCPPermission
	}

	effective := MinMCPRole(liveRole, twu.Token.MaxRole)
	if s.cfg.MCPReadOnly {
		effective = MinMCPRole(effective, model.MCPRoleAuditor)
	}
	if effective == "" {
		return nil, ErrNoMCPPermission
	}

	// Throttled async last_used_at refresh.
	if twu.Token.LastUsedAt == nil || time.Since(*twu.Token.LastUsedAt) > sessionTouchInterval {
		tokenID := twu.Token.ID
		go func() {
			tctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = s.repo.TouchMCPToken(tctx, tokenID)
		}()
	}

	idCopy := twu.Token.ID
	userCopy := twu.User
	return &model.MCPAuthContext{
		User:          &userCopy,
		EffectiveRole: effective,
		TokenID:       &idCopy,
		TokenName:     twu.Token.Name,
	}, nil
}

func (s *Service) ListOwnMCPTokens(ctx context.Context, user *model.User) ([]model.MCPToken, string, error) {
	role, err := s.ResolveUserMCPRole(ctx, user)
	if err != nil {
		return nil, "", err
	}
	tokens, err := s.repo.ListUserActiveMCPTokens(ctx, user.ID)
	if err != nil {
		return nil, "", err
	}
	return tokens, role, nil
}

func (s *Service) RevokeOwnMCPToken(ctx context.Context, user *model.User, tokenID uuid.UUID, ip, ua string) error {
	if err := s.repo.RevokeUserMCPTokenByID(ctx, user.ID, tokenID); err != nil {
		return err
	}
	s.recordAudit(ctx, &user.ID, user.Username, "mcp.token_revoke", "mcp_token", tokenID.String(), ip, ua, nil)
	return nil
}

func (s *Service) RevokeMCPTokenByRawValue(ctx context.Context, rawToken, ip, ua string) error {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return ErrInvalidMCPToken
	}
	twu, err := s.repo.RevokeMCPTokenByHash(ctx, security.HashToken(rawToken))
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return ErrInvalidMCPToken
		}
		return err
	}
	s.recordAudit(ctx, &twu.User.ID, twu.User.Username, "mcp.token_revoke", "mcp_token", twu.Token.ID.String(), ip, ua, map[string]any{"name": twu.Token.Name})
	return nil
}

func (s *Service) recordAudit(ctx context.Context, actorID *uuid.UUID, actorUsername, action, targetType, targetID, ip, ua string, meta map[string]any) {
	entry := &model.AuditLog{
		ActorID:       actorID,
		ActorUsername: actorUsername,
		Action:        action,
		TargetType:    targetType,
		TargetID:      targetID,
		IPAddress:     ip,
		UserAgent:     ua,
		Metadata:      meta,
	}
	if err := s.repo.CreateAuditLog(ctx, entry); err != nil {
		s.logger.Warn("write audit log failed", "action", action, "err", err)
	}
}
