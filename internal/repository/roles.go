package repository

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"vouch/internal/model"
)

// ---------- Roles ----------

func (r *Repository) ListRoles(ctx context.Context) ([]model.RoleDetail, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id, code, name, description, is_system, created_at, updated_at
		FROM roles
		ORDER BY is_system DESC, created_at ASC, name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var roles []model.RoleDetail
	indexByID := make(map[uuid.UUID]int)
	for rows.Next() {
		var rd model.RoleDetail
		if err := rows.Scan(&rd.ID, &rd.Code, &rd.Name, &rd.Description, &rd.IsSystem, &rd.CreatedAt, &rd.UpdatedAt); err != nil {
			return nil, err
		}
		rd.Apps = []model.RoleAppGrant{}
		rd.Members = []model.RoleMember{}
		indexByID[rd.ID] = len(roles)
		roles = append(roles, rd)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(roles) == 0 {
		return []model.RoleDetail{}, nil
	}

	// Load all role app grants in one query.
	appRows, err := r.pool.Query(ctx, `
		SELECT rag.role_id, rag.app_id, a.code, a.name, rag.app_role
		FROM role_app_grants rag
		JOIN apps a ON a.id = rag.app_id
		ORDER BY a.sort_order ASC, a.name ASC`)
	if err != nil {
		return nil, err
	}
	defer appRows.Close()

	for appRows.Next() {
		var roleID uuid.UUID
		var g model.RoleAppGrant
		if err := appRows.Scan(&roleID, &g.AppID, &g.AppCode, &g.AppName, &g.AppRole); err != nil {
			return nil, err
		}
		if idx, ok := indexByID[roleID]; ok {
			roles[idx].Apps = append(roles[idx].Apps, g)
		}
	}
	if err := appRows.Err(); err != nil {
		return nil, err
	}

	// Load all role members in one query.
	memRows, err := r.pool.Query(ctx, `
		SELECT ur.role_id, u.id, u.username, u.display_name, u.status
		FROM user_roles ur
		JOIN users u ON u.id = ur.user_id
		ORDER BY u.username ASC`)
	if err != nil {
		return nil, err
	}
	defer memRows.Close()

	for memRows.Next() {
		var roleID uuid.UUID
		var m model.RoleMember
		if err := memRows.Scan(&roleID, &m.UserID, &m.Username, &m.DisplayName, &m.Status); err != nil {
			return nil, err
		}
		if idx, ok := indexByID[roleID]; ok {
			roles[idx].Members = append(roles[idx].Members, m)
		}
	}
	if err := memRows.Err(); err != nil {
		return nil, err
	}

	for i := range roles {
		roles[i].AppCount = len(roles[i].Apps)
		roles[i].MemberCount = len(roles[i].Members)
	}

	return roles, nil
}

func (r *Repository) GetRoleByID(ctx context.Context, id uuid.UUID) (*model.RoleDetail, error) {
	rd := &model.RoleDetail{
		Apps:    []model.RoleAppGrant{},
		Members: []model.RoleMember{},
	}
	err := r.pool.QueryRow(ctx, `
		SELECT id, code, name, description, is_system, created_at, updated_at
		FROM roles
		WHERE id = $1`, id).Scan(
		&rd.ID, &rd.Code, &rd.Name, &rd.Description, &rd.IsSystem, &rd.CreatedAt, &rd.UpdatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	if err := r.hydrateRoleDetail(ctx, rd); err != nil {
		return nil, err
	}
	return rd, nil
}

func (r *Repository) GetRoleByCode(ctx context.Context, code string) (*model.RoleDetail, error) {
	rd := &model.RoleDetail{
		Apps:    []model.RoleAppGrant{},
		Members: []model.RoleMember{},
	}
	err := r.pool.QueryRow(ctx, `
		SELECT id, code, name, description, is_system, created_at, updated_at
		FROM roles
		WHERE LOWER(code) = LOWER($1)`, code).Scan(
		&rd.ID, &rd.Code, &rd.Name, &rd.Description, &rd.IsSystem, &rd.CreatedAt, &rd.UpdatedAt,
	)
	if err != nil {
		return nil, mapErr(err)
	}
	if err := r.hydrateRoleDetail(ctx, rd); err != nil {
		return nil, err
	}
	return rd, nil
}

func (r *Repository) hydrateRoleDetail(ctx context.Context, rd *model.RoleDetail) error {
	appRows, err := r.pool.Query(ctx, `
		SELECT rag.app_id, a.code, a.name, rag.app_role
		FROM role_app_grants rag
		JOIN apps a ON a.id = rag.app_id
		WHERE rag.role_id = $1
		ORDER BY a.sort_order ASC, a.name ASC`, rd.ID)
	if err != nil {
		return err
	}
	defer appRows.Close()

	for appRows.Next() {
		var g model.RoleAppGrant
		if err := appRows.Scan(&g.AppID, &g.AppCode, &g.AppName, &g.AppRole); err != nil {
			return err
		}
		rd.Apps = append(rd.Apps, g)
	}
	if err := appRows.Err(); err != nil {
		return err
	}

	memRows, err := r.pool.Query(ctx, `
		SELECT u.id, u.username, u.display_name, u.status
		FROM user_roles ur
		JOIN users u ON u.id = ur.user_id
		WHERE ur.role_id = $1
		ORDER BY u.username ASC`, rd.ID)
	if err != nil {
		return err
	}
	defer memRows.Close()

	for memRows.Next() {
		var m model.RoleMember
		if err := memRows.Scan(&m.UserID, &m.Username, &m.DisplayName, &m.Status); err != nil {
			return err
		}
		rd.Members = append(rd.Members, m)
	}
	if err := memRows.Err(); err != nil {
		return err
	}

	rd.AppCount = len(rd.Apps)
	rd.MemberCount = len(rd.Members)
	return nil
}

func (r *Repository) CreateRole(ctx context.Context, role *model.Role, apps []model.RoleAppGrant, userIDs []uuid.UUID) error {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	err = tx.QueryRow(ctx, `
		INSERT INTO roles (code, name, description)
		VALUES ($1, $2, $3)
		RETURNING id, created_at, updated_at`,
		role.Code, role.Name, role.Description,
	).Scan(&role.ID, &role.CreatedAt, &role.UpdatedAt)
	if err != nil {
		return mapErr(err)
	}

	if err := replaceRoleAppsTx(ctx, tx, role.ID, apps); err != nil {
		return mapErr(err)
	}
	if err := replaceRoleMembersTx(ctx, tx, role.ID, userIDs); err != nil {
		return mapErr(err)
	}

	return tx.Commit(ctx)
}

func (r *Repository) UpdateRole(ctx context.Context, role *model.Role, apps *[]model.RoleAppGrant, userIDs *[]uuid.UUID) error {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	err = tx.QueryRow(ctx, `
		UPDATE roles
		SET code = $2, name = $3, description = $4, updated_at = NOW()
		WHERE id = $1
		RETURNING updated_at`,
		role.ID, role.Code, role.Name, role.Description,
	).Scan(&role.UpdatedAt)
	if err != nil {
		return mapErr(err)
	}

	if apps != nil {
		if err := replaceRoleAppsTx(ctx, tx, role.ID, *apps); err != nil {
			return mapErr(err)
		}
	}
	if userIDs != nil {
		if err := replaceRoleMembersTx(ctx, tx, role.ID, *userIDs); err != nil {
			return mapErr(err)
		}
	}

	return tx.Commit(ctx)
}

func (r *Repository) DeleteRole(ctx context.Context, id uuid.UUID) error {
	tag, err := r.pool.Exec(ctx, `DELETE FROM roles WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *Repository) ReplaceRoleApps(ctx context.Context, roleID uuid.UUID, apps []model.RoleAppGrant) error {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM roles WHERE id = $1)`, roleID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}

	if err := replaceRoleAppsTx(ctx, tx, roleID, apps); err != nil {
		return mapErr(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE roles SET updated_at = NOW() WHERE id = $1`, roleID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *Repository) ReplaceRoleMembers(ctx context.Context, roleID uuid.UUID, userIDs []uuid.UUID) error {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM roles WHERE id = $1)`, roleID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}

	if err := replaceRoleMembersTx(ctx, tx, roleID, userIDs); err != nil {
		return mapErr(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE roles SET updated_at = NOW() WHERE id = $1`, roleID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *Repository) ReplaceUserRoles(ctx context.Context, userID uuid.UUID, roleIDs []uuid.UUID) error {
	tx, err := r.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE id = $1)`, userID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}

	if _, err := tx.Exec(ctx, `DELETE FROM user_roles WHERE user_id = $1`, userID); err != nil {
		return err
	}

	seen := make(map[uuid.UUID]struct{}, len(roleIDs))
	for _, rid := range roleIDs {
		if _, dup := seen[rid]; dup {
			continue
		}
		seen[rid] = struct{}{}
		if _, err := tx.Exec(ctx, `INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)`, userID, rid); err != nil {
			return mapErr(err)
		}
	}

	return tx.Commit(ctx)
}

func (r *Repository) AddUserRoleByCode(ctx context.Context, userID uuid.UUID, roleCode string) error {
	tag, err := r.pool.Exec(ctx, `
		INSERT INTO user_roles (user_id, role_id)
		SELECT $1, id FROM roles WHERE LOWER(code) = LOWER($2)
		ON CONFLICT (user_id, role_id) DO NOTHING`, userID, roleCode)
	if err != nil {
		return mapErr(err)
	}
	_ = tag
	return nil
}

func (r *Repository) RemoveUserRoleByCode(ctx context.Context, userID uuid.UUID, roleCode string) error {
	_, err := r.pool.Exec(ctx, `
		DELETE FROM user_roles
		WHERE user_id = $1
		  AND role_id IN (SELECT id FROM roles WHERE LOWER(code) = LOWER($2))`, userID, roleCode)
	return err
}

func (r *Repository) ListRolesForUsers(ctx context.Context, userIDs []uuid.UUID) (map[uuid.UUID][]model.RoleSummary, error) {
	result := make(map[uuid.UUID][]model.RoleSummary, len(userIDs))
	if len(userIDs) == 0 {
		return result, nil
	}

	rows, err := r.pool.Query(ctx, `
		SELECT ur.user_id, r.id, r.code, r.name, r.is_system
		FROM user_roles ur
		JOIN roles r ON r.id = ur.role_id
		WHERE ur.user_id = ANY($1)
		ORDER BY r.is_system DESC, r.created_at ASC, r.name ASC`, userIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var uid uuid.UUID
		var rs model.RoleSummary
		if err := rows.Scan(&uid, &rs.ID, &rs.Code, &rs.Name, &rs.IsSystem); err != nil {
			return nil, err
		}
		result[uid] = append(result[uid], rs)
	}
	return result, rows.Err()
}

// GetUserRoleAppRoles returns all app_role values inherited by a user for a given app via roles.
func (r *Repository) GetUserRoleAppRoles(ctx context.Context, userID, appID uuid.UUID) ([]string, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT rag.app_role
		FROM user_roles ur
		JOIN role_app_grants rag ON rag.role_id = ur.role_id
		WHERE ur.user_id = $1 AND rag.app_id = $2`, userID, appID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var roles []string
	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			return nil, err
		}
		roles = append(roles, role)
	}
	return roles, rows.Err()
}

func replaceRoleAppsTx(ctx context.Context, tx pgx.Tx, roleID uuid.UUID, apps []model.RoleAppGrant) error {
	if _, err := tx.Exec(ctx, `DELETE FROM role_app_grants WHERE role_id = $1`, roleID); err != nil {
		return err
	}
	seen := make(map[uuid.UUID]struct{}, len(apps))
	for _, a := range apps {
		if _, dup := seen[a.AppID]; dup {
			continue
		}
		seen[a.AppID] = struct{}{}
		appRole := a.AppRole
		if appRole == "" {
			appRole = "user"
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO role_app_grants (role_id, app_id, app_role)
			VALUES ($1, $2, $3)`, roleID, a.AppID, appRole); err != nil {
			return err
		}
	}
	return nil
}

func replaceRoleMembersTx(ctx context.Context, tx pgx.Tx, roleID uuid.UUID, userIDs []uuid.UUID) error {
	if _, err := tx.Exec(ctx, `DELETE FROM user_roles WHERE role_id = $1`, roleID); err != nil {
		return err
	}
	seen := make(map[uuid.UUID]struct{}, len(userIDs))
	for _, uid := range userIDs {
		if _, dup := seen[uid]; dup {
			continue
		}
		seen[uid] = struct{}{}
		if _, err := tx.Exec(ctx, `
			INSERT INTO user_roles (user_id, role_id)
			VALUES ($1, $2)`, uid, roleID); err != nil {
			return err
		}
	}
	return nil
}
