package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bkcarlos/goparts/apperror"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"vouch/internal/model"
)

var (
	ErrNotFound = apperror.New("NOT_FOUND", "资源不存在")
	ErrConflict = apperror.New("CONFLICT", "数据已存在（唯一标识或规则冲突）")
)

type Repository struct {
	pool *pgxpool.Pool
}

func New(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool}
}

func (r *Repository) Ping(ctx context.Context) error {
	return r.pool.Ping(ctx)
}

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return ErrConflict
		case "23503":
			return ErrNotFound
		}
	}
	return err
}

// ---------- Users ----------

const userRolesSubquery = `
	COALESCE(
		(SELECT json_agg(
			json_build_object('id', r.id, 'code', r.code, 'name', r.name, 'is_system', r.is_system)
			ORDER BY r.is_system DESC, r.created_at ASC, r.name ASC
		)
		FROM user_roles ur
		JOIN roles r ON r.id = ur.role_id
		WHERE ur.user_id = u.id),
		'[]'::json
	)`

func decodeUserRoles(raw []byte) ([]model.RoleSummary, error) {
	if len(raw) == 0 {
		return []model.RoleSummary{}, nil
	}
	var roles []model.RoleSummary
	if err := json.Unmarshal(raw, &roles); err != nil {
		return nil, err
	}
	if roles == nil {
		roles = []model.RoleSummary{}
	}
	return roles, nil
}

func (r *Repository) CountUsers(ctx context.Context) (int64, error) {
	var n int64
	err := r.pool.QueryRow(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

func (r *Repository) CountActiveSuperAdmins(ctx context.Context) (int64, error) {
	var n int64
	err := r.pool.QueryRow(ctx, `
		SELECT COUNT(DISTINCT u.id)
		FROM users u
		JOIN user_roles ur ON ur.user_id = u.id
		JOIN roles r ON r.id = ur.role_id
		WHERE LOWER(r.code) = LOWER($1) AND u.status = 'active'`,
		model.SystemRoleSuperAdmin,
	).Scan(&n)
	return n, err
}

func (r *Repository) CountActiveUsersInIDs(ctx context.Context, userIDs []uuid.UUID) (int64, error) {
	if len(userIDs) == 0 {
		return 0, nil
	}
	var n int64
	err := r.pool.QueryRow(ctx, `SELECT COUNT(*) FROM users WHERE id = ANY($1) AND status = 'active'`, userIDs).Scan(&n)
	return n, err
}

func (r *Repository) CreateUser(ctx context.Context, u *model.User) error {
	query := `
		INSERT INTO users (username, email, display_name, password_hash, status)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id, created_at, updated_at`
	err := r.pool.QueryRow(ctx, query,
		u.Username, u.Email, u.DisplayName, u.PasswordHash, u.Status,
	).Scan(&u.ID, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return mapErr(err)
	}
	if u.Roles == nil {
		u.Roles = []model.RoleSummary{}
	}
	return nil
}

func (r *Repository) GetUserByUsername(ctx context.Context, username string) (*model.User, error) {
	query := `
		SELECT u.id, u.username, u.email, u.display_name, u.password_hash, u.status,
		       ` + userRolesSubquery + `,
		       u.last_login_at, u.created_at, u.updated_at
		FROM users u
		WHERE LOWER(u.username) = LOWER($1)`
	u := &model.User{}
	var rawRoles []byte
	err := r.pool.QueryRow(ctx, query, username).Scan(
		&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.PasswordHash,
		&u.Status, &rawRoles, &u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	roles, err := decodeUserRoles(rawRoles)
	if err != nil {
		return nil, err
	}
	u.Roles = roles
	return u, nil
}

func (r *Repository) GetUserByID(ctx context.Context, id uuid.UUID) (*model.User, error) {
	query := `
		SELECT u.id, u.username, u.email, u.display_name, u.password_hash, u.status,
		       ` + userRolesSubquery + `,
		       u.last_login_at, u.created_at, u.updated_at
		FROM users u
		WHERE u.id = $1`
	u := &model.User{}
	var rawRoles []byte
	err := r.pool.QueryRow(ctx, query, id).Scan(
		&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.PasswordHash,
		&u.Status, &rawRoles, &u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	roles, err := decodeUserRoles(rawRoles)
	if err != nil {
		return nil, err
	}
	u.Roles = roles
	return u, nil
}

func (r *Repository) ListUsers(ctx context.Context, q, status string, page, pageSize int) ([]model.User, int64, error) {
	where := []string{"1=1"}
	args := []any{}
	idx := 1

	if strings.TrimSpace(q) != "" {
		like := "%" + strings.TrimSpace(q) + "%"
		where = append(where, fmt.Sprintf("(u.username ILIKE $%d OR u.display_name ILIKE $%d OR u.email ILIKE $%d)", idx, idx, idx))
		args = append(args, like)
		idx++
	}
	if status == model.UserStatusActive || status == model.UserStatusDisabled {
		where = append(where, fmt.Sprintf("u.status = $%d", idx))
		args = append(args, status)
		idx++
	}

	whereClause := strings.Join(where, " AND ")
	var total int64
	if err := r.pool.QueryRow(ctx, "SELECT COUNT(*) FROM users u WHERE "+whereClause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	offset := (page - 1) * pageSize
	args = append(args, pageSize, offset)
	query := fmt.Sprintf(`
		SELECT u.id, u.username, u.email, u.display_name, u.password_hash, u.status,
		       %s,
		       u.last_login_at, u.created_at, u.updated_at
		FROM users u
		WHERE %s
		ORDER BY u.created_at DESC
		LIMIT $%d OFFSET $%d`, userRolesSubquery, whereClause, idx, idx+1)

	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var users []model.User
	for rows.Next() {
		var u model.User
		var rawRoles []byte
		if err := rows.Scan(
			&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.PasswordHash,
			&u.Status, &rawRoles, &u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt,
		); err != nil {
			return nil, 0, err
		}
		roles, err := decodeUserRoles(rawRoles)
		if err != nil {
			return nil, 0, err
		}
		u.Roles = roles
		users = append(users, u)
	}
	if users == nil {
		users = []model.User{}
	}
	return users, total, rows.Err()
}

func (r *Repository) UpdateUser(ctx context.Context, u *model.User) error {
	query := `
		UPDATE users
		SET email = $2, display_name = $3, status = $4, updated_at = NOW()
		WHERE id = $1
		RETURNING updated_at`
	err := r.pool.QueryRow(ctx, query, u.ID, u.Email, u.DisplayName, u.Status).Scan(&u.UpdatedAt)
	return mapErr(err)
}

func (r *Repository) UpdateUserPassword(ctx context.Context, userID uuid.UUID, hash string) error {
	tag, err := r.pool.Exec(ctx, `UPDATE users SET password_hash = $2, updated_at = NOW() WHERE id = $1`, userID, hash)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Repository) TouchUserLastLogin(ctx context.Context, userID uuid.UUID) error {
	_, err := r.pool.Exec(ctx, `UPDATE users SET last_login_at = NOW() WHERE id = $1`, userID)
	return err
}

func (r *Repository) DeleteUser(ctx context.Context, id uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------- Apps ----------

const appSelectCols = `
	a.id, a.code, a.name, a.description,
	a.access_mode, a.default_role, a.home_url, a.icon_url,
	a.show_in_portal, a.enabled, a.sort_order,
	a.resource_uri, a.resource_scopes, a.resource_skip_consent,
	a.created_at, a.updated_at,
	c.client_id, c.client_secret_prefix,
	c.redirect_uris, c.post_logout_redirect_uris, c.allowed_scopes, c.grant_types,
	c.token_endpoint_auth_method, c.require_pkce, c.skip_consent,
	c.id_token_ttl_seconds, c.access_token_ttl_seconds, c.refresh_token_ttl_seconds`

const appFromClause = `
	FROM apps a
	LEFT JOIN oauth_clients c ON c.app_id = a.id AND c.client_type = 'oidc'`

func scanApp(row pgx.Row) (*model.App, error) {
	a := &model.App{}
	var (
		clientID      *string
		secretPrefix  *string
		redirectURIs  []string
		logoutURIs    []string
		allowedScopes []string
		grantTypes    []string
		authMethod    *string
		requirePKCE   *bool
		skipConsent   *bool
		idTTL         *int
		accessTTL     *int
		refreshTTL    *int
	)
	err := row.Scan(
		&a.ID, &a.Code, &a.Name, &a.Description,
		&a.AccessMode, &a.DefaultRole, &a.HomeURL, &a.IconURL,
		&a.ShowInPortal, &a.Enabled, &a.SortOrder,
		&a.ResourceURI, &a.ResourceScopes, &a.ResourceSkipConsent,
		&a.CreatedAt, &a.UpdatedAt,
		&clientID, &secretPrefix,
		&redirectURIs, &logoutURIs, &allowedScopes, &grantTypes,
		&authMethod, &requirePKCE, &skipConsent,
		&idTTL, &accessTTL, &refreshTTL,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	if a.ResourceScopes == nil {
		a.ResourceScopes = []string{}
	}
	if clientID != nil && *clientID != "" {
		if redirectURIs == nil {
			redirectURIs = []string{}
		}
		if logoutURIs == nil {
			logoutURIs = []string{}
		}
		if allowedScopes == nil {
			allowedScopes = []string{}
		}
		if grantTypes == nil {
			grantTypes = []string{}
		}
		cfg := &model.AppOIDCConfig{
			ClientID:               *clientID,
			RedirectURIs:           redirectURIs,
			PostLogoutRedirectURIs: logoutURIs,
			AllowedScopes:          allowedScopes,
			GrantTypes:             grantTypes,
		}
		if secretPrefix != nil {
			cfg.ClientSecretPrefix = *secretPrefix
		}
		if authMethod != nil {
			cfg.TokenEndpointAuthMethod = *authMethod
		}
		if requirePKCE != nil {
			cfg.RequirePKCE = *requirePKCE
		}
		if skipConsent != nil {
			cfg.SkipConsent = *skipConsent
		}
		if idTTL != nil {
			cfg.IDTokenTTLSeconds = *idTTL
		}
		if accessTTL != nil {
			cfg.AccessTokenTTLSeconds = *accessTTL
		}
		if refreshTTL != nil {
			cfg.RefreshTokenTTLSeconds = *refreshTTL
		}
		a.OIDC = cfg
	}
	return a, nil
}

func (r *Repository) ListApps(ctx context.Context) ([]model.App, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT `+appSelectCols+appFromClause+`
		ORDER BY a.sort_order ASC, a.created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var apps []model.App
	for rows.Next() {
		a, err := scanApp(rows)
		if err != nil {
			return nil, err
		}
		apps = append(apps, *a)
	}
	if apps == nil {
		apps = []model.App{}
	}
	return apps, rows.Err()
}

func (r *Repository) GetAppByID(ctx context.Context, id uuid.UUID) (*model.App, error) {
	row := r.pool.QueryRow(ctx, `SELECT `+appSelectCols+appFromClause+` WHERE a.id = $1`, id)
	return scanApp(row)
}

func (r *Repository) GetAppByCode(ctx context.Context, code string) (*model.App, error) {
	row := r.pool.QueryRow(ctx, `SELECT `+appSelectCols+appFromClause+` WHERE LOWER(a.code) = LOWER($1)`, code)
	return scanApp(row)
}

func (r *Repository) GetAppByResourceURI(ctx context.Context, resourceURI string) (*model.App, error) {
	row := r.pool.QueryRow(ctx, `SELECT `+appSelectCols+appFromClause+` WHERE a.resource_uri = $1 AND a.resource_uri <> ''`, resourceURI)
	return scanApp(row)
}

func (r *Repository) CreateApp(ctx context.Context, a *model.App) error {
	if a.ResourceScopes == nil {
		a.ResourceScopes = []string{}
	}
	query := `
		INSERT INTO apps (code, name, description, access_mode, default_role,
		                  home_url, icon_url, show_in_portal, enabled, sort_order,
		                  resource_uri, resource_scopes, resource_skip_consent)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
		RETURNING id, created_at, updated_at`
	err := r.pool.QueryRow(ctx, query,
		a.Code, a.Name, a.Description,
		a.AccessMode, a.DefaultRole, a.HomeURL, a.IconURL,
		a.ShowInPortal, a.Enabled, a.SortOrder,
		a.ResourceURI, a.ResourceScopes, a.ResourceSkipConsent,
	).Scan(&a.ID, &a.CreatedAt, &a.UpdatedAt)
	return mapErr(err)
}

func (r *Repository) UpdateApp(ctx context.Context, a *model.App) error {
	if a.ResourceScopes == nil {
		a.ResourceScopes = []string{}
	}
	query := `
		UPDATE apps
		SET code = $2, name = $3, description = $4,
		    access_mode = $5, default_role = $6, home_url = $7, icon_url = $8,
		    show_in_portal = $9, enabled = $10, sort_order = $11,
		    resource_uri = $12, resource_scopes = $13, resource_skip_consent = $14,
		    updated_at = NOW()
		WHERE id = $1
		RETURNING updated_at`
	err := r.pool.QueryRow(ctx, query,
		a.ID, a.Code, a.Name, a.Description,
		a.AccessMode, a.DefaultRole, a.HomeURL, a.IconURL,
		a.ShowInPortal, a.Enabled, a.SortOrder,
		a.ResourceURI, a.ResourceScopes, a.ResourceSkipConsent,
	).Scan(&a.UpdatedAt)
	return mapErr(err)
}

func (r *Repository) DeleteApp(ctx context.Context, id uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM apps WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------- Grants ----------

func (r *Repository) GetGrant(ctx context.Context, userID, appID uuid.UUID) (*model.Grant, error) {
	g := &model.Grant{}
	err := r.pool.QueryRow(ctx, `
		SELECT id, user_id, app_id, role, created_at, updated_at
		FROM user_app_grants
		WHERE user_id = $1 AND app_id = $2`, userID, appID).Scan(
		&g.ID, &g.UserID, &g.AppID, &g.Role, &g.CreatedAt, &g.UpdatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	return g, nil
}

func (r *Repository) ListGrants(ctx context.Context, userID, appID *uuid.UUID) ([]model.GrantDetail, error) {
	where := []string{"1=1"}
	args := []any{}
	idx := 1
	if userID != nil {
		where = append(where, fmt.Sprintf("g.user_id = $%d", idx))
		args = append(args, *userID)
		idx++
	}
	if appID != nil {
		where = append(where, fmt.Sprintf("g.app_id = $%d", idx))
		args = append(args, *appID)
		idx++
	}

	query := fmt.Sprintf(`
		SELECT g.id, g.user_id, g.app_id, g.role, g.created_at, g.updated_at,
		       u.username, u.display_name, a.code, a.name
		FROM user_app_grants g
		JOIN users u ON u.id = g.user_id
		JOIN apps a  ON a.id = g.app_id
		WHERE %s
		ORDER BY a.sort_order ASC, u.username ASC`, strings.Join(where, " AND "))

	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var grants []model.GrantDetail
	for rows.Next() {
		var gd model.GrantDetail
		if err := rows.Scan(
			&gd.ID, &gd.UserID, &gd.AppID, &gd.Role, &gd.CreatedAt, &gd.UpdatedAt,
			&gd.Username, &gd.DisplayName, &gd.AppCode, &gd.AppName,
		); err != nil {
			return nil, err
		}
		grants = append(grants, gd)
	}
	if grants == nil {
		grants = []model.GrantDetail{}
	}
	return grants, rows.Err()
}

func (r *Repository) UpsertGrant(ctx context.Context, userID, appID uuid.UUID, role string) (*model.Grant, error) {
	g := &model.Grant{}
	err := r.pool.QueryRow(ctx, `
		INSERT INTO user_app_grants (user_id, app_id, role)
		VALUES ($1, $2, $3)
		ON CONFLICT (user_id, app_id) DO UPDATE
		SET role = EXCLUDED.role, updated_at = NOW()
		RETURNING id, user_id, app_id, role, created_at, updated_at`,
		userID, appID, role,
	).Scan(&g.ID, &g.UserID, &g.AppID, &g.Role, &g.CreatedAt, &g.UpdatedAt)
	if err != nil {
		return nil, mapErr(err)
	}
	return g, nil
}

func (r *Repository) DeleteGrant(ctx context.Context, id uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM user_app_grants WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Repository) DeleteGrantByUserAndApp(ctx context.Context, userID, appID uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM user_app_grants WHERE user_id = $1 AND app_id = $2`, userID, appID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Repository) ListPortalAppsForUser(ctx context.Context, user *model.User, superAdminRole string) ([]model.PortalApp, error) {
	if user.IsSuperAdmin() {
		rows, err := r.pool.Query(ctx, `
			SELECT a.id, a.code, a.name, a.description, a.home_url, a.icon_url,
			       COALESCE(g.role, $2) AS role
			FROM apps a
			LEFT JOIN user_app_grants g ON g.app_id = a.id AND g.user_id = $1
			WHERE a.enabled = TRUE AND a.show_in_portal = TRUE
			ORDER BY a.sort_order ASC, a.created_at ASC`, user.ID, superAdminRole)
		if err != nil {
			return nil, err
		}
		defer rows.Close()

		var list []model.PortalApp
		for rows.Next() {
			var p model.PortalApp
			if err := rows.Scan(&p.ID, &p.Code, &p.Name, &p.Description, &p.HomeURL, &p.IconURL, &p.Role); err != nil {
				return nil, err
			}
			list = append(list, p)
		}
		if list == nil {
			list = []model.PortalApp{}
		}
		return list, rows.Err()
	}

	rows, err := r.pool.Query(ctx, `
		WITH role_grants AS (
			SELECT rag.app_id, ARRAY_AGG(rag.app_role) AS app_roles
			FROM user_roles ur
			JOIN role_app_grants rag ON rag.role_id = ur.role_id
			WHERE ur.user_id = $1
			GROUP BY rag.app_id
		)
		SELECT a.id, a.code, a.name, a.description, a.home_url, a.icon_url,
		       a.default_role,
		       COALESCE(g.role, '') AS direct_role,
		       COALESCE(rg.app_roles, '{}'::text[]) AS role_app_roles
		FROM apps a
		LEFT JOIN user_app_grants g ON g.app_id = a.id AND g.user_id = $1
		LEFT JOIN role_grants rg ON rg.app_id = a.id
		WHERE a.enabled = TRUE
		  AND a.show_in_portal = TRUE
		  AND (g.id IS NOT NULL OR rg.app_id IS NOT NULL OR a.access_mode IN ('authenticated', 'public'))
		ORDER BY a.sort_order ASC, a.created_at ASC`, user.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []model.PortalApp
	for rows.Next() {
		var p model.PortalApp
		var defaultRole, directRole string
		var roleAppRoles []string
		if err := rows.Scan(
			&p.ID, &p.Code, &p.Name, &p.Description, &p.HomeURL, &p.IconURL,
			&defaultRole, &directRole, &roleAppRoles,
		); err != nil {
			return nil, err
		}
		switch {
		case directRole != "":
			p.Role = directRole
		case len(roleAppRoles) > 0:
			p.Role = model.PickHighestAppRole(roleAppRoles)
		default:
			p.Role = defaultRole
		}
		if p.Role == "" {
			p.Role = "user"
		}
		list = append(list, p)
	}
	if list == nil {
		list = []model.PortalApp{}
	}
	return list, rows.Err()
}

// ---------- Sessions ----------

func (r *Repository) CreateSession(ctx context.Context, s *model.Session) error {
	query := `
		INSERT INTO sessions (token_hash, user_id, ip_address, user_agent, expires_at)
		VALUES ($1, $2, NULLIF($3, '')::inet, $4, $5)
		RETURNING id, last_active_at, created_at`
	return r.pool.QueryRow(ctx, query,
		s.TokenHash, s.UserID, s.IPAddress, s.UserAgent, s.ExpiresAt,
	).Scan(&s.ID, &s.LastActiveAt, &s.CreatedAt)
}

func (r *Repository) GetActiveSessionWithUser(ctx context.Context, tokenHash string) (*model.SessionWithUser, error) {
	query := `
		SELECT s.id, s.token_hash, s.user_id, COALESCE(HOST(s.ip_address), ''), s.user_agent,
		       s.expires_at, s.last_active_at, s.revoked_at, s.created_at,
		       u.id, u.username, u.email, u.display_name, u.password_hash,
		       u.status, ` + userRolesSubquery + `, u.last_login_at, u.created_at, u.updated_at
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.token_hash = $1
		  AND s.revoked_at IS NULL
		  AND s.expires_at > NOW()`

	res := &model.SessionWithUser{}
	var rawRoles []byte
	err := r.pool.QueryRow(ctx, query, tokenHash).Scan(
		&res.Session.ID, &res.Session.TokenHash, &res.Session.UserID, &res.Session.IPAddress,
		&res.Session.UserAgent, &res.Session.ExpiresAt, &res.Session.LastActiveAt,
		&res.Session.RevokedAt, &res.Session.CreatedAt,
		&res.User.ID, &res.User.Username, &res.User.Email, &res.User.DisplayName,
		&res.User.PasswordHash, &res.User.Status, &rawRoles,
		&res.User.LastLoginAt, &res.User.CreatedAt, &res.User.UpdatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	roles, err := decodeUserRoles(rawRoles)
	if err != nil {
		return nil, err
	}
	res.User.Roles = roles
	return res, nil
}

func (r *Repository) TouchSession(ctx context.Context, sessionID uuid.UUID, newExpiresAt *time.Time) error {
	if newExpiresAt != nil {
		_, err := r.pool.Exec(ctx, `UPDATE sessions SET last_active_at = NOW(), expires_at = $2 WHERE id = $1`, sessionID, *newExpiresAt)
		return err
	}
	_, err := r.pool.Exec(ctx, `UPDATE sessions SET last_active_at = NOW() WHERE id = $1`, sessionID)
	return err
}

func (r *Repository) RevokeSessionByID(ctx context.Context, sessionID uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `UPDATE sessions SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL`, sessionID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Repository) RevokeUserSessionByID(ctx context.Context, userID, sessionID uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `UPDATE sessions SET revoked_at = NOW() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`, sessionID, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Repository) RevokeAllUserSessions(ctx context.Context, userID uuid.UUID, exceptSessionID *uuid.UUID) error {
	if exceptSessionID != nil {
		_, err := r.pool.Exec(ctx, `
			UPDATE sessions SET revoked_at = NOW()
			WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL`, userID, *exceptSessionID)
		return err
	}
	_, err := r.pool.Exec(ctx, `UPDATE sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, userID)
	return err
}

func (r *Repository) ListUserActiveSessions(ctx context.Context, userID uuid.UUID, currentSessionID uuid.UUID) ([]model.Session, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id, user_id, COALESCE(HOST(ip_address), ''), user_agent, expires_at, last_active_at, created_at
		FROM sessions
		WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > NOW()
		ORDER BY last_active_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []model.Session
	for rows.Next() {
		var s model.Session
		if err := rows.Scan(&s.ID, &s.UserID, &s.IPAddress, &s.UserAgent, &s.ExpiresAt, &s.LastActiveAt, &s.CreatedAt); err != nil {
			return nil, err
		}
		s.IsCurrent = s.ID == currentSessionID
		list = append(list, s)
	}
	if list == nil {
		list = []model.Session{}
	}
	return list, rows.Err()
}

func (r *Repository) ListActiveSessions(ctx context.Context, userID *uuid.UUID, page, pageSize int) ([]model.SessionDetail, int64, error) {
	where := "s.revoked_at IS NULL AND s.expires_at > NOW()"
	args := []any{}
	idx := 1
	if userID != nil {
		where += fmt.Sprintf(" AND s.user_id = $%d", idx)
		args = append(args, *userID)
		idx++
	}

	var total int64
	if err := r.pool.QueryRow(ctx, "SELECT COUNT(*) FROM sessions s WHERE "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	offset := (page - 1) * pageSize
	args = append(args, pageSize, offset)
	query := fmt.Sprintf(`
		SELECT s.id, s.user_id, COALESCE(HOST(s.ip_address), ''), s.user_agent,
		       s.expires_at, s.last_active_at, s.created_at,
		       u.username, u.display_name
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		WHERE %s
		ORDER BY s.last_active_at DESC
		LIMIT $%d OFFSET $%d`, where, idx, idx+1)

	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var list []model.SessionDetail
	for rows.Next() {
		var sd model.SessionDetail
		if err := rows.Scan(
			&sd.ID, &sd.UserID, &sd.IPAddress, &sd.UserAgent,
			&sd.ExpiresAt, &sd.LastActiveAt, &sd.CreatedAt,
			&sd.Username, &sd.DisplayName,
		); err != nil {
			return nil, 0, err
		}
		list = append(list, sd)
	}
	if list == nil {
		list = []model.SessionDetail{}
	}
	return list, total, rows.Err()
}

func (r *Repository) CleanupExpiredSessions(ctx context.Context) (int64, error) {
	tag, err := r.pool.Exec(ctx, `
		DELETE FROM sessions
		WHERE expires_at < NOW() - INTERVAL '1 hour'
		   OR (revoked_at IS NOT NULL AND revoked_at < NOW() - INTERVAL '24 hours')`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// ---------- Audit Logs ----------

func (r *Repository) CreateAuditLog(ctx context.Context, entry *model.AuditLog) error {
	metaBytes := []byte("{}")
	if len(entry.Metadata) > 0 {
		if b, err := json.Marshal(entry.Metadata); err == nil {
			metaBytes = b
		}
	}
	_, err := r.pool.Exec(ctx, `
		INSERT INTO audit_logs (actor_id, actor_username, action, target_type, target_id, ip_address, user_agent, metadata)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, '')::inet, $7, $8::jsonb)`,
		entry.ActorID, entry.ActorUsername, entry.Action, entry.TargetType, entry.TargetID,
		entry.IPAddress, entry.UserAgent, string(metaBytes),
	)
	return err
}

func (r *Repository) ListAuditLogs(ctx context.Context, actorID *uuid.UUID, action string, page, pageSize int) ([]model.AuditLog, int64, error) {
	return r.ListAuditLogsFiltered(ctx, actorID, "", action, nil, page, pageSize)
}

func (r *Repository) ListAuditLogsFiltered(ctx context.Context, actorID *uuid.UUID, actorUsername, action string, since *time.Time, page, pageSize int) ([]model.AuditLog, int64, error) {
	where := []string{"1=1"}
	args := []any{}
	idx := 1

	if actorID != nil {
		where = append(where, fmt.Sprintf("actor_id = $%d", idx))
		args = append(args, *actorID)
		idx++
	}
	if strings.TrimSpace(actorUsername) != "" {
		where = append(where, fmt.Sprintf("LOWER(actor_username) = LOWER($%d)", idx))
		args = append(args, strings.TrimSpace(actorUsername))
		idx++
	}
	if strings.TrimSpace(action) != "" {
		where = append(where, fmt.Sprintf("action ILIKE $%d", idx))
		args = append(args, "%"+strings.TrimSpace(action)+"%")
		idx++
	}
	if since != nil {
		where = append(where, fmt.Sprintf("created_at >= $%d", idx))
		args = append(args, *since)
		idx++
	}

	whereClause := strings.Join(where, " AND ")
	var total int64
	if err := r.pool.QueryRow(ctx, "SELECT COUNT(*) FROM audit_logs WHERE "+whereClause, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	offset := (page - 1) * pageSize
	args = append(args, pageSize, offset)
	query := fmt.Sprintf(`
		SELECT id, actor_id, actor_username, action, target_type, target_id,
		       COALESCE(HOST(ip_address), ''), user_agent, metadata, created_at
		FROM audit_logs
		WHERE %s
		ORDER BY created_at DESC
		LIMIT $%d OFFSET $%d`, whereClause, idx, idx+1)

	rows, err := r.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var logs []model.AuditLog
	for rows.Next() {
		var l model.AuditLog
		var rawMeta []byte
		if err := rows.Scan(
			&l.ID, &l.ActorID, &l.ActorUsername, &l.Action, &l.TargetType, &l.TargetID,
			&l.IPAddress, &l.UserAgent, &rawMeta, &l.CreatedAt,
		); err != nil {
			return nil, 0, err
		}
		if len(rawMeta) > 0 {
			_ = json.Unmarshal(rawMeta, &l.Metadata)
		}
		if l.Metadata == nil {
			l.Metadata = map[string]any{}
		}
		logs = append(logs, l)
	}
	if logs == nil {
		logs = []model.AuditLog{}
	}
	return logs, total, rows.Err()
}

// GetSecurityAnomalyReport aggregates suspicious login patterns, multi-IP sessions, and recent admin actions.
func (r *Repository) GetSecurityAnomalyReport(ctx context.Context, windowHours int, minFailures int) (*model.SecurityAnomalyReport, error) {
	if windowHours <= 0 {
		windowHours = 24
	}
	if windowHours > 720 {
		windowHours = 720
	}
	if minFailures <= 0 {
		minFailures = 3
	}

	since := time.Now().Add(-time.Duration(windowHours) * time.Hour)
	report := &model.SecurityAnomalyReport{
		WindowHours:        windowHours,
		GeneratedAt:        time.Now().UTC(),
		FailedLoginsByIP:   []model.FailedLoginByIP{},
		FailedLoginsByUser: []model.FailedLoginByUser{},
		MultiIPActiveUsers: []model.MultiIPSessionUser{},
		RecentAdminActions: []model.AuditLog{},
	}

	// 1. Summary stats
	if err := r.pool.QueryRow(ctx, `
		SELECT
			(SELECT COUNT(*) FROM users),
			(SELECT COUNT(*) FROM users WHERE status = 'active'),
			(SELECT COUNT(*) FROM users WHERE status = 'disabled'),
			(SELECT COUNT(DISTINCT u.id)
			 FROM users u
			 JOIN user_roles ur ON ur.user_id = u.id
			 JOIN roles r ON r.id = ur.role_id
			 WHERE LOWER(r.code) = 'super_admin' AND u.status = 'active'),
			(SELECT COUNT(*) FROM sessions WHERE revoked_at IS NULL AND expires_at > NOW()),
			(SELECT COUNT(*) FROM audit_logs WHERE action = 'auth.login' AND created_at >= $1),
			(SELECT COUNT(*) FROM audit_logs WHERE action = 'auth.login_failed' AND created_at >= $1)
	`, since).Scan(
		&report.Summary.TotalUsers,
		&report.Summary.ActiveUsers,
		&report.Summary.DisabledUsers,
		&report.Summary.SuperAdmins,
		&report.Summary.ActiveSessions,
		&report.Summary.LoginsInWindow,
		&report.Summary.FailedInWindow,
	); err != nil {
		return nil, err
	}

	// 2. Failed login bursts grouped by source IP
	ipRows, err := r.pool.Query(ctx, `
		SELECT COALESCE(HOST(ip_address), 'unknown') AS ip,
		       COUNT(*) AS attempts,
		       ARRAY_AGG(DISTINCT actor_username) FILTER (WHERE actor_username <> '') AS usernames,
		       MIN(created_at),
		       MAX(created_at)
		FROM audit_logs
		WHERE action = 'auth.login_failed' AND created_at >= $1
		GROUP BY ip
		HAVING COUNT(*) >= $2
		ORDER BY attempts DESC, MAX(created_at) DESC
		LIMIT 50`, since, minFailures)
	if err != nil {
		return nil, err
	}
	for ipRows.Next() {
		var item model.FailedLoginByIP
		if err := ipRows.Scan(&item.IPAddress, &item.Attempts, &item.Usernames, &item.FirstSeenAt, &item.LastSeenAt); err != nil {
			ipRows.Close()
			return nil, err
		}
		if item.Usernames == nil {
			item.Usernames = []string{}
		}
		report.FailedLoginsByIP = append(report.FailedLoginsByIP, item)
	}
	ipRows.Close()
	if err := ipRows.Err(); err != nil {
		return nil, err
	}

	// 3. Failed login bursts grouped by username
	userRows, err := r.pool.Query(ctx, `
		SELECT actor_username,
		       COUNT(*) AS attempts,
		       ARRAY_AGG(DISTINCT COALESCE(HOST(ip_address), 'unknown')) AS ips,
		       MIN(created_at),
		       MAX(created_at)
		FROM audit_logs
		WHERE action = 'auth.login_failed' AND created_at >= $1 AND actor_username <> ''
		GROUP BY actor_username
		HAVING COUNT(*) >= $2
		ORDER BY attempts DESC, MAX(created_at) DESC
		LIMIT 50`, since, minFailures)
	if err != nil {
		return nil, err
	}
	for userRows.Next() {
		var item model.FailedLoginByUser
		if err := userRows.Scan(&item.Username, &item.Attempts, &item.IPAddresses, &item.FirstSeenAt, &item.LastSeenAt); err != nil {
			userRows.Close()
			return nil, err
		}
		if item.IPAddresses == nil {
			item.IPAddresses = []string{}
		}
		report.FailedLoginsByUser = append(report.FailedLoginsByUser, item)
	}
	userRows.Close()
	if err := userRows.Err(); err != nil {
		return nil, err
	}

	// 4. Users with active sessions from multiple distinct IPs
	multiRows, err := r.pool.Query(ctx, `
		SELECT u.id, u.username, u.display_name,
		       COUNT(DISTINCT COALESCE(HOST(s.ip_address), 'unknown')) AS distinct_ips,
		       COUNT(*) AS session_count,
		       ARRAY_AGG(DISTINCT COALESCE(HOST(s.ip_address), 'unknown')) AS ips,
		       MAX(s.last_active_at)
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		WHERE s.revoked_at IS NULL AND s.expires_at > NOW()
		GROUP BY u.id, u.username, u.display_name
		HAVING COUNT(DISTINCT COALESCE(HOST(s.ip_address), 'unknown')) >= 2
		ORDER BY distinct_ips DESC, MAX(s.last_active_at) DESC
		LIMIT 50`)
	if err != nil {
		return nil, err
	}
	for multiRows.Next() {
		var item model.MultiIPSessionUser
		if err := multiRows.Scan(
			&item.UserID, &item.Username, &item.DisplayName,
			&item.DistinctIPs, &item.SessionCount, &item.IPAddresses, &item.LastActiveAt,
		); err != nil {
			multiRows.Close()
			return nil, err
		}
		if item.IPAddresses == nil {
			item.IPAddresses = []string{}
		}
		report.MultiIPActiveUsers = append(report.MultiIPActiveUsers, item)
	}
	multiRows.Close()
	if err := multiRows.Err(); err != nil {
		return nil, err
	}

	// 5. Recent sensitive admin / management actions
	adminRows, err := r.pool.Query(ctx, `
		SELECT id, actor_id, actor_username, action, target_type, target_id,
		       COALESCE(HOST(ip_address), ''), user_agent, metadata, created_at
		FROM audit_logs
		WHERE created_at >= $1
		  AND action NOT IN ('auth.login', 'auth.logout', 'auth.login_failed')
		ORDER BY created_at DESC
		LIMIT 30`, since)
	if err != nil {
		return nil, err
	}
	for adminRows.Next() {
		var l model.AuditLog
		var rawMeta []byte
		if err := adminRows.Scan(
			&l.ID, &l.ActorID, &l.ActorUsername, &l.Action, &l.TargetType, &l.TargetID,
			&l.IPAddress, &l.UserAgent, &rawMeta, &l.CreatedAt,
		); err != nil {
			adminRows.Close()
			return nil, err
		}
		if len(rawMeta) > 0 {
			_ = json.Unmarshal(rawMeta, &l.Metadata)
		}
		if l.Metadata == nil {
			l.Metadata = map[string]any{}
		}
		report.RecentAdminActions = append(report.RecentAdminActions, l)
	}
	adminRows.Close()
	return report, adminRows.Err()
}

// ---------- MCP Tokens ----------

func (r *Repository) CreateMCPToken(ctx context.Context, t *model.MCPToken) error {
	query := `
		INSERT INTO mcp_tokens (token_hash, token_prefix, user_id, name, max_role, ip_address, user_agent, expires_at, grant_id)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, '')::inet, $7, $8, $9)
		RETURNING id, created_at`
	return r.pool.QueryRow(ctx, query,
		t.TokenHash, t.TokenPrefix, t.UserID, t.Name, t.MaxRole, t.IPAddress, t.UserAgent, t.ExpiresAt, t.GrantID,
	).Scan(&t.ID, &t.CreatedAt)
}

func (r *Repository) GetActiveMCPTokenWithUser(ctx context.Context, tokenHash string) (*model.MCPTokenWithUser, error) {
	query := `
		SELECT t.id, t.token_hash, t.token_prefix, t.user_id, t.name, t.max_role,
		       COALESCE(HOST(t.ip_address), ''), t.user_agent, t.expires_at, t.last_used_at, t.revoked_at, t.created_at,
		       u.id, u.username, u.email, u.display_name, u.password_hash,
		       u.status, ` + userRolesSubquery + `, u.last_login_at, u.created_at, u.updated_at
		FROM mcp_tokens t
		JOIN users u ON u.id = t.user_id
		WHERE t.token_hash = $1
		  AND t.revoked_at IS NULL
		  AND t.expires_at > NOW()`

	res := &model.MCPTokenWithUser{}
	var rawRoles []byte
	err := r.pool.QueryRow(ctx, query, tokenHash).Scan(
		&res.Token.ID, &res.Token.TokenHash, &res.Token.TokenPrefix, &res.Token.UserID,
		&res.Token.Name, &res.Token.MaxRole, &res.Token.IPAddress, &res.Token.UserAgent,
		&res.Token.ExpiresAt, &res.Token.LastUsedAt, &res.Token.RevokedAt, &res.Token.CreatedAt,
		&res.User.ID, &res.User.Username, &res.User.Email, &res.User.DisplayName,
		&res.User.PasswordHash, &res.User.Status, &rawRoles,
		&res.User.LastLoginAt, &res.User.CreatedAt, &res.User.UpdatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	roles, err := decodeUserRoles(rawRoles)
	if err != nil {
		return nil, err
	}
	res.User.Roles = roles
	return res, nil
}

func (r *Repository) TouchMCPToken(ctx context.Context, tokenID uuid.UUID) error {
	_, err := r.pool.Exec(ctx, `UPDATE mcp_tokens SET last_used_at = NOW() WHERE id = $1`, tokenID)
	return err
}

func (r *Repository) ListUserActiveMCPTokens(ctx context.Context, userID uuid.UUID) ([]model.MCPToken, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id, token_prefix, user_id, name, max_role,
		       COALESCE(HOST(ip_address), ''), user_agent, expires_at, last_used_at, created_at
		FROM mcp_tokens
		WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > NOW()
		ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []model.MCPToken
	for rows.Next() {
		var t model.MCPToken
		if err := rows.Scan(
			&t.ID, &t.TokenPrefix, &t.UserID, &t.Name, &t.MaxRole,
			&t.IPAddress, &t.UserAgent, &t.ExpiresAt, &t.LastUsedAt, &t.CreatedAt,
		); err != nil {
			return nil, err
		}
		list = append(list, t)
	}
	if list == nil {
		list = []model.MCPToken{}
	}
	return list, rows.Err()
}

func (r *Repository) RevokeMCPTokenByHash(ctx context.Context, tokenHash string) (*model.MCPTokenWithUser, error) {
	twu, err := r.GetActiveMCPTokenWithUser(ctx, tokenHash)
	if err != nil {
		return nil, err
	}
	_, err = r.pool.Exec(ctx, `UPDATE mcp_tokens SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL`, twu.Token.ID)
	if err != nil {
		return nil, err
	}
	return twu, nil
}

func (r *Repository) RevokeUserMCPTokenByID(ctx context.Context, userID, tokenID uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `UPDATE mcp_tokens SET revoked_at = NOW() WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`, tokenID, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Repository) RevokeAllUserMCPTokens(ctx context.Context, userID uuid.UUID) error {
	_, err := r.pool.Exec(ctx, `UPDATE mcp_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, userID)
	return err
}

func (r *Repository) CleanupExpiredMCPTokens(ctx context.Context) (int64, error) {
	tag, err := r.pool.Exec(ctx, `
		DELETE FROM mcp_tokens
		WHERE expires_at < NOW() - INTERVAL '1 hour'
		   OR (revoked_at IS NOT NULL AND revoked_at < NOW() - INTERVAL '24 hours')`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// ---------- OAuth 2.1 / OIDC Core ----------

const oauthClientSelectCols = `
	c.client_id, c.client_type, c.client_name,
	c.client_secret_hash, c.client_secret_prefix,
	c.app_id, COALESCE(a.code, ''), COALESCE(a.name, ''),
	c.redirect_uris, c.post_logout_redirect_uris, c.allowed_scopes, c.grant_types,
	c.token_endpoint_auth_method, c.require_pkce, c.skip_consent, c.enabled,
	c.id_token_ttl_seconds, c.access_token_ttl_seconds, c.refresh_token_ttl_seconds,
	c.created_at, c.updated_at`

func scanOAuthClient(row pgx.Row) (*model.OAuthClient, error) {
	c := &model.OAuthClient{}
	err := row.Scan(
		&c.ClientID, &c.ClientType, &c.ClientName,
		&c.ClientSecretHash, &c.ClientSecretPrefix,
		&c.AppID, &c.AppCode, &c.AppName,
		&c.RedirectURIs, &c.PostLogoutRedirectURIs, &c.AllowedScopes, &c.GrantTypes,
		&c.TokenEndpointAuthMethod, &c.RequirePKCE, &c.SkipConsent, &c.Enabled,
		&c.IDTokenTTLSeconds, &c.AccessTokenTTLSeconds, &c.RefreshTokenTTLSeconds,
		&c.CreatedAt, &c.UpdatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	if c.RedirectURIs == nil {
		c.RedirectURIs = []string{}
	}
	if c.PostLogoutRedirectURIs == nil {
		c.PostLogoutRedirectURIs = []string{}
	}
	if c.AllowedScopes == nil {
		c.AllowedScopes = []string{}
	}
	if c.GrantTypes == nil {
		c.GrantTypes = []string{}
	}
	return c, nil
}

func (r *Repository) CreateOAuthClient(ctx context.Context, c *model.OAuthClient) error {
	if c.ClientType == "" {
		c.ClientType = model.OAuthClientTypeMCP
	}
	if c.RedirectURIs == nil {
		c.RedirectURIs = []string{}
	}
	if c.PostLogoutRedirectURIs == nil {
		c.PostLogoutRedirectURIs = []string{}
	}
	if len(c.AllowedScopes) == 0 {
		c.AllowedScopes = []string{"openid", "profile", "email", "roles", "offline_access"}
	}
	if len(c.GrantTypes) == 0 {
		c.GrantTypes = []string{"authorization_code", "refresh_token"}
	}
	if c.IDTokenTTLSeconds <= 0 {
		c.IDTokenTTLSeconds = 3600
	}
	if c.AccessTokenTTLSeconds <= 0 {
		c.AccessTokenTTLSeconds = 3600
	}
	if c.RefreshTokenTTLSeconds <= 0 {
		c.RefreshTokenTTLSeconds = 2592000
	}
	return r.pool.QueryRow(ctx, `
		INSERT INTO oauth_clients (
			client_id, client_type, client_name,
			client_secret_hash, client_secret_prefix,
			app_id, redirect_uris, post_logout_redirect_uris,
			allowed_scopes, grant_types, token_endpoint_auth_method,
			require_pkce, skip_consent, enabled,
			id_token_ttl_seconds, access_token_ttl_seconds, refresh_token_ttl_seconds
		)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
		RETURNING created_at, updated_at`,
		c.ClientID, c.ClientType, c.ClientName,
		c.ClientSecretHash, c.ClientSecretPrefix,
		c.AppID, c.RedirectURIs, c.PostLogoutRedirectURIs,
		c.AllowedScopes, c.GrantTypes, c.TokenEndpointAuthMethod,
		c.RequirePKCE, c.SkipConsent, c.Enabled,
		c.IDTokenTTLSeconds, c.AccessTokenTTLSeconds, c.RefreshTokenTTLSeconds,
	).Scan(&c.CreatedAt, &c.UpdatedAt)
}

func (r *Repository) GetOAuthClient(ctx context.Context, clientID string) (*model.OAuthClient, error) {
	row := r.pool.QueryRow(ctx, `
		SELECT `+oauthClientSelectCols+`
		FROM oauth_clients c
		LEFT JOIN apps a ON a.id = c.app_id
		WHERE c.client_id = $1`, clientID)
	return scanOAuthClient(row)
}

func (r *Repository) GetOIDCClientByAppID(ctx context.Context, appID uuid.UUID) (*model.OAuthClient, error) {
	row := r.pool.QueryRow(ctx, `
		SELECT `+oauthClientSelectCols+`
		FROM oauth_clients c
		LEFT JOIN apps a ON a.id = c.app_id
		WHERE c.app_id = $1 AND c.client_type = 'oidc'`, appID)
	return scanOAuthClient(row)
}

func (r *Repository) DeleteOIDCClientByAppID(ctx context.Context, appID uuid.UUID) error {
	_, err := r.pool.Exec(ctx, `DELETE FROM oauth_clients WHERE app_id = $1 AND client_type = 'oidc'`, appID)
	return err
}

func (r *Repository) ListOAuthClients(ctx context.Context, clientType string) ([]model.OAuthClient, error) {
	var (
		rows pgx.Rows
		err  error
	)
	if clientType != "" {
		rows, err = r.pool.Query(ctx, `
			SELECT `+oauthClientSelectCols+`
			FROM oauth_clients c
			LEFT JOIN apps a ON a.id = c.app_id
			WHERE c.client_type = $1
			ORDER BY c.created_at DESC`, clientType)
	} else {
		rows, err = r.pool.Query(ctx, `
			SELECT `+oauthClientSelectCols+`
			FROM oauth_clients c
			LEFT JOIN apps a ON a.id = c.app_id
			ORDER BY c.created_at DESC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []model.OAuthClient
	for rows.Next() {
		c, err := scanOAuthClient(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, *c)
	}
	if list == nil {
		list = []model.OAuthClient{}
	}
	return list, rows.Err()
}

func (r *Repository) UpdateOAuthClient(ctx context.Context, c *model.OAuthClient) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE oauth_clients
		SET client_name = $2,
		    app_id = $3,
		    redirect_uris = $4,
		    post_logout_redirect_uris = $5,
		    allowed_scopes = $6,
		    grant_types = $7,
		    token_endpoint_auth_method = $8,
		    require_pkce = $9,
		    skip_consent = $10,
		    enabled = $11,
		    id_token_ttl_seconds = $12,
		    access_token_ttl_seconds = $13,
		    refresh_token_ttl_seconds = $14,
		    client_secret_hash = $15,
		    client_secret_prefix = $16,
		    updated_at = NOW()
		WHERE client_id = $1`,
		c.ClientID, c.ClientName, c.AppID,
		c.RedirectURIs, c.PostLogoutRedirectURIs,
		c.AllowedScopes, c.GrantTypes, c.TokenEndpointAuthMethod,
		c.RequirePKCE, c.SkipConsent, c.Enabled,
		c.IDTokenTTLSeconds, c.AccessTokenTTLSeconds, c.RefreshTokenTTLSeconds,
		c.ClientSecretHash, c.ClientSecretPrefix,
	)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Repository) UpdateOAuthClientSecret(ctx context.Context, clientID, secretHash, secretPrefix string) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE oauth_clients
		SET client_secret_hash = $2,
		    client_secret_prefix = $3,
		    updated_at = NOW()
		WHERE client_id = $1`,
		clientID, secretHash, secretPrefix,
	)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Repository) DeleteOAuthClient(ctx context.Context, clientID string) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM oauth_clients WHERE client_id = $1`, clientID)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Repository) CreateOAuthCode(ctx context.Context, code *model.OAuthCode) error {
	authTime := code.AuthTime
	if authTime.IsZero() {
		authTime = time.Now()
	}
	return r.pool.QueryRow(ctx, `
		INSERT INTO oauth_codes (
			code_hash, client_id, user_id, redirect_uri,
			code_challenge, code_challenge_method,
			max_role, scope, nonce, auth_time, resource, expires_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		RETURNING id, created_at`,
		code.CodeHash, code.ClientID, code.UserID, code.RedirectURI,
		code.CodeChallenge, code.CodeChallengeMethod,
		code.MaxRole, code.Scope, code.Nonce, authTime, code.Resource, code.ExpiresAt,
	).Scan(&code.ID, &code.CreatedAt)
}

const oauthCodeColumns = `id, code_hash, client_id, user_id, redirect_uri,
		          code_challenge, code_challenge_method,
		          max_role, scope, nonce, auth_time, resource, expires_at, used_at, created_at`

func scanOAuthCode(row pgx.Row) (*model.OAuthCode, error) {
	c := &model.OAuthCode{}
	err := row.Scan(
		&c.ID, &c.CodeHash, &c.ClientID, &c.UserID, &c.RedirectURI,
		&c.CodeChallenge, &c.CodeChallengeMethod,
		&c.MaxRole, &c.Scope, &c.Nonce, &c.AuthTime, &c.Resource,
		&c.ExpiresAt, &c.UsedAt, &c.CreatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	return c, nil
}

// GetOAuthCodeByHash returns an authorization code record regardless of its used/expired state
// (used for client authentication before consumption and for replay detection).
func (r *Repository) GetOAuthCodeByHash(ctx context.Context, codeHash string) (*model.OAuthCode, error) {
	return scanOAuthCode(r.pool.QueryRow(ctx, `SELECT `+oauthCodeColumns+` FROM oauth_codes WHERE code_hash = $1`, codeHash))
}

// ConsumeOAuthCode atomically marks a valid, unused authorization code as used and returns it.
func (r *Repository) ConsumeOAuthCode(ctx context.Context, codeHash string) (*model.OAuthCode, error) {
	return scanOAuthCode(r.pool.QueryRow(ctx, `
		UPDATE oauth_codes
		SET used_at = NOW()
		WHERE code_hash = $1 AND used_at IS NULL AND expires_at > NOW()
		RETURNING `+oauthCodeColumns,
		codeHash,
	))
}

func (r *Repository) CreateOAuthRefreshToken(ctx context.Context, rt *model.OAuthRefreshToken) error {
	authTime := rt.AuthTime
	if authTime.IsZero() {
		authTime = time.Now()
	}
	return r.pool.QueryRow(ctx, `
		INSERT INTO oauth_refresh_tokens (token_hash, client_id, user_id, grant_id, max_role, scope, auth_time, resource, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING id, created_at`,
		rt.TokenHash, rt.ClientID, rt.UserID, rt.GrantID, rt.MaxRole, rt.Scope, authTime, rt.Resource, rt.ExpiresAt,
	).Scan(&rt.ID, &rt.CreatedAt)
}

const oauthRefreshTokenColumns = `id, token_hash, client_id, user_id, grant_id, max_role, scope, auth_time, resource, expires_at, revoked_at, created_at`

func scanOAuthRefreshToken(row pgx.Row) (*model.OAuthRefreshToken, error) {
	rt := &model.OAuthRefreshToken{}
	err := row.Scan(
		&rt.ID, &rt.TokenHash, &rt.ClientID, &rt.UserID, &rt.GrantID, &rt.MaxRole, &rt.Scope, &rt.AuthTime, &rt.Resource,
		&rt.ExpiresAt, &rt.RevokedAt, &rt.CreatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	return rt, nil
}

// GetOAuthRefreshTokenByHash returns a refresh token record regardless of its revoked/expired state.
func (r *Repository) GetOAuthRefreshTokenByHash(ctx context.Context, tokenHash string) (*model.OAuthRefreshToken, error) {
	return scanOAuthRefreshToken(r.pool.QueryRow(ctx, `SELECT `+oauthRefreshTokenColumns+` FROM oauth_refresh_tokens WHERE token_hash = $1`, tokenHash))
}

func (r *Repository) ConsumeOAuthRefreshToken(ctx context.Context, tokenHash string) (*model.OAuthRefreshToken, error) {
	return scanOAuthRefreshToken(r.pool.QueryRow(ctx, `
		UPDATE oauth_refresh_tokens
		SET revoked_at = NOW()
		WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > NOW()
		RETURNING `+oauthRefreshTokenColumns,
		tokenHash,
	))
}

// RevokeOAuthGrant revokes every access token (OIDC + MCP) and refresh token issued from one authorization grant.
func (r *Repository) RevokeOAuthGrant(ctx context.Context, grantID uuid.UUID) error {
	if _, err := r.pool.Exec(ctx, `UPDATE oidc_access_tokens SET revoked_at = NOW() WHERE grant_id = $1 AND revoked_at IS NULL`, grantID); err != nil {
		return err
	}
	if _, err := r.pool.Exec(ctx, `UPDATE mcp_tokens SET revoked_at = NOW() WHERE grant_id = $1 AND revoked_at IS NULL`, grantID); err != nil {
		return err
	}
	_, err := r.pool.Exec(ctx, `UPDATE oauth_refresh_tokens SET revoked_at = NOW() WHERE grant_id = $1 AND revoked_at IS NULL`, grantID)
	return err
}

func (r *Repository) RevokeOAuthRefreshTokenByHash(ctx context.Context, tokenHash, clientID string) error {
	if clientID != "" {
		_, err := r.pool.Exec(ctx, `
			UPDATE oauth_refresh_tokens
			SET revoked_at = NOW()
			WHERE token_hash = $1 AND client_id = $2 AND revoked_at IS NULL`,
			tokenHash, clientID,
		)
		return err
	}
	_, err := r.pool.Exec(ctx, `
		UPDATE oauth_refresh_tokens
		SET revoked_at = NOW()
		WHERE token_hash = $1 AND revoked_at IS NULL`,
		tokenHash,
	)
	return err
}

func (r *Repository) RevokeAllUserOAuthRefreshTokens(ctx context.Context, userID uuid.UUID) error {
	_, err := r.pool.Exec(ctx, `UPDATE oauth_refresh_tokens SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`, userID)
	return err
}

// CleanupExpiredOAuthRecords purges stale OAuth artifacts. Used authorization codes and revoked refresh tokens are
// retained for a while so that replay / reuse can still be detected and the whole grant revoked.
func (r *Repository) CleanupExpiredOAuthRecords(ctx context.Context) error {
	_, _ = r.pool.Exec(ctx, `DELETE FROM oauth_codes WHERE expires_at < NOW() - INTERVAL '24 hours'`)
	_, _ = r.pool.Exec(ctx, `DELETE FROM oidc_access_tokens WHERE expires_at < NOW() - INTERVAL '1 hour' OR (revoked_at IS NOT NULL AND revoked_at < NOW() - INTERVAL '24 hours')`)
	_, err := r.pool.Exec(ctx, `DELETE FROM oauth_refresh_tokens WHERE expires_at < NOW() - INTERVAL '1 hour' OR (revoked_at IS NOT NULL AND revoked_at < NOW() - INTERVAL '7 days')`)
	return err
}
