package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"vouch/internal/model"
	"vouch/internal/repository"
)

type RoleInput struct {
	Code        string
	Name        string
	Description string
	Apps        *[]model.RoleAppGrant
	UserIDs     *[]uuid.UUID
}

func normalizeRoleInput(in *RoleInput) error {
	in.Code = strings.TrimSpace(in.Code)
	in.Name = strings.TrimSpace(in.Name)
	in.Description = strings.TrimSpace(in.Description)

	if !appCodeRe.MatchString(in.Code) {
		return fmt.Errorf("%w: 角色标识 code 须为 2-64 位字母、数字或 ._-", ErrValidation)
	}
	if in.Name == "" {
		return fmt.Errorf("%w: 角色名称不能为空", ErrValidation)
	}
	if len(in.Name) > 128 {
		return fmt.Errorf("%w: 角色名称过长", ErrValidation)
	}
	if in.Apps != nil {
		normalized, err := normalizeRoleApps(*in.Apps)
		if err != nil {
			return err
		}
		in.Apps = &normalized
	}
	return nil
}

func normalizeRoleApps(apps []model.RoleAppGrant) ([]model.RoleAppGrant, error) {
	out := make([]model.RoleAppGrant, 0, len(apps))
	seen := make(map[uuid.UUID]struct{}, len(apps))
	for _, item := range apps {
		if item.AppID == uuid.Nil {
			return nil, fmt.Errorf("%w: 无效的应用 ID", ErrValidation)
		}
		if _, dup := seen[item.AppID]; dup {
			continue
		}
		seen[item.AppID] = struct{}{}
		role := strings.TrimSpace(item.AppRole)
		if role == "" {
			role = "user"
		}
		if len(role) > 64 {
			return nil, fmt.Errorf("%w: 应用内角色名过长", ErrValidation)
		}
		out = append(out, model.RoleAppGrant{
			AppID:   item.AppID,
			AppRole: role,
		})
	}
	return out, nil
}

func (s *Service) AdminListRoles(ctx context.Context) ([]model.RoleDetail, error) {
	return s.repo.ListRoles(ctx)
}

func (s *Service) AdminGetRole(ctx context.Context, id uuid.UUID) (*model.RoleDetail, error) {
	return s.repo.GetRoleByID(ctx, id)
}

func (s *Service) AdminGetRoleByCode(ctx context.Context, code string) (*model.RoleDetail, error) {
	return s.repo.GetRoleByCode(ctx, strings.TrimSpace(code))
}

func (s *Service) AdminCreateRole(ctx context.Context, actor *model.User, in RoleInput, ip, ua string) (*model.RoleDetail, error) {
	if err := normalizeRoleInput(&in); err != nil {
		return nil, err
	}
	if strings.EqualFold(in.Code, model.SystemRoleSuperAdmin) {
		return nil, fmt.Errorf("%w: %s 为系统保留角色标识", ErrForbiddenAction, model.SystemRoleSuperAdmin)
	}

	var apps []model.RoleAppGrant
	if in.Apps != nil {
		apps = *in.Apps
	}
	var userIDs []uuid.UUID
	if in.UserIDs != nil {
		userIDs = *in.UserIDs
	}

	role := &model.Role{
		Code:        in.Code,
		Name:        in.Name,
		Description: in.Description,
	}
	if err := s.repo.CreateRole(ctx, role, apps, userIDs); err != nil {
		return nil, err
	}

	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "role.create", "role", role.ID.String(), ip, ua, map[string]any{
		"code":         role.Code,
		"name":         role.Name,
		"app_count":    len(apps),
		"member_count": len(userIDs),
	})
	return s.repo.GetRoleByID(ctx, role.ID)
}

func (s *Service) AdminUpdateRole(ctx context.Context, actor *model.User, id uuid.UUID, in RoleInput, ip, ua string) (*model.RoleDetail, error) {
	if err := normalizeRoleInput(&in); err != nil {
		return nil, err
	}

	existing, err := s.repo.GetRoleByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if existing.IsSystem {
		if !strings.EqualFold(in.Code, existing.Code) {
			return nil, fmt.Errorf("%w: 系统内置角色不能修改标识 code", ErrForbiddenAction)
		}
		in.Code = existing.Code
		// System super_admin role has implicit wildcard app access; do not persist per-app rows.
		in.Apps = nil
		if in.UserIDs != nil && strings.EqualFold(existing.Code, model.SystemRoleSuperAdmin) {
			activeCount, err := s.repo.CountActiveUsersInIDs(ctx, *in.UserIDs)
			if err != nil {
				return nil, err
			}
			if activeCount < 1 {
				return nil, fmt.Errorf("%w: 至少需要保留一个活跃的超级管理员", ErrForbiddenAction)
			}
		}
	} else if strings.EqualFold(in.Code, model.SystemRoleSuperAdmin) {
		return nil, fmt.Errorf("%w: %s 为系统保留角色标识", ErrForbiddenAction, model.SystemRoleSuperAdmin)
	}

	role := &model.Role{
		ID:          existing.ID,
		Code:        in.Code,
		Name:        in.Name,
		Description: in.Description,
		IsSystem:    existing.IsSystem,
	}
	if err := s.repo.UpdateRole(ctx, role, in.Apps, in.UserIDs); err != nil {
		return nil, err
	}

	meta := map[string]any{
		"code": role.Code,
		"name": role.Name,
	}
	if in.Apps != nil {
		meta["app_count"] = len(*in.Apps)
	}
	if in.UserIDs != nil {
		meta["member_count"] = len(*in.UserIDs)
	}
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "role.update", "role", role.ID.String(), ip, ua, meta)
	return s.repo.GetRoleByID(ctx, role.ID)
}

func (s *Service) AdminDeleteRole(ctx context.Context, actor *model.User, id uuid.UUID, ip, ua string) error {
	existing, err := s.repo.GetRoleByID(ctx, id)
	if err != nil {
		return err
	}
	if existing.IsSystem {
		return fmt.Errorf("%w: 不能删除系统内置角色", ErrForbiddenAction)
	}
	if err := s.repo.DeleteRole(ctx, id); err != nil {
		return err
	}
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "role.delete", "role", id.String(), ip, ua, map[string]any{
		"code": existing.Code,
		"name": existing.Name,
	})
	return nil
}

func (s *Service) AdminSetRoleApps(ctx context.Context, actor *model.User, roleID uuid.UUID, apps []model.RoleAppGrant, ip, ua string) (*model.RoleDetail, error) {
	existing, err := s.repo.GetRoleByID(ctx, roleID)
	if err != nil {
		return nil, err
	}
	if existing.IsSystem {
		return nil, fmt.Errorf("%w: 系统内置角色默认拥有全部应用权限，无需手动配置应用", ErrForbiddenAction)
	}
	normalized, err := normalizeRoleApps(apps)
	if err != nil {
		return nil, err
	}
	if err := s.repo.ReplaceRoleApps(ctx, roleID, normalized); err != nil {
		return nil, err
	}
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "role.apps_update", "role", roleID.String(), ip, ua, map[string]any{
		"app_count": len(normalized),
	})
	return s.repo.GetRoleByID(ctx, roleID)
}

func (s *Service) AdminSetRoleMembers(ctx context.Context, actor *model.User, roleID uuid.UUID, userIDs []uuid.UUID, ip, ua string) (*model.RoleDetail, error) {
	existing, err := s.repo.GetRoleByID(ctx, roleID)
	if err != nil {
		return nil, err
	}
	if existing.IsSystem && strings.EqualFold(existing.Code, model.SystemRoleSuperAdmin) {
		activeCount, err := s.repo.CountActiveUsersInIDs(ctx, userIDs)
		if err != nil {
			return nil, err
		}
		if activeCount < 1 {
			return nil, fmt.Errorf("%w: 至少需要保留一个活跃的超级管理员", ErrForbiddenAction)
		}
	}
	if err := s.repo.ReplaceRoleMembers(ctx, roleID, userIDs); err != nil {
		return nil, err
	}
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "role.members_update", "role", roleID.String(), ip, ua, map[string]any{
		"member_count": len(userIDs),
	})
	return s.repo.GetRoleByID(ctx, roleID)
}

func (s *Service) AdminSetUserRoles(ctx context.Context, actor *model.User, userID uuid.UUID, roleIDs []uuid.UUID, ip, ua string) ([]model.RoleSummary, error) {
	target, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	willBeSuperAdmin, err := s.containsSuperAdminRoleID(ctx, roleIDs)
	if err != nil {
		return nil, err
	}
	if target.IsSuperAdmin() && target.Status == model.UserStatusActive && !willBeSuperAdmin {
		count, err := s.repo.CountActiveSuperAdmins(ctx)
		if err != nil {
			return nil, err
		}
		if count <= 1 {
			return nil, fmt.Errorf("%w: 不能降级最后一个活跃的超级管理员", ErrForbiddenAction)
		}
	}
	if err := s.repo.ReplaceUserRoles(ctx, userID, roleIDs); err != nil {
		return nil, err
	}
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "user.roles_update", "user", userID.String(), ip, ua, map[string]any{
		"role_count": len(roleIDs),
	})
	roleMap, err := s.repo.ListRolesForUsers(ctx, []uuid.UUID{userID})
	if err != nil {
		return nil, err
	}
	roles := roleMap[userID]
	if roles == nil {
		roles = []model.RoleSummary{}
	}
	return roles, nil
}

func (s *Service) AdminSetUserSuperAdminRole(ctx context.Context, actor *model.User, userID uuid.UUID, grant bool, ip, ua string) (*model.User, error) {
	target, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !grant && target.IsSuperAdmin() && target.Status == model.UserStatusActive {
		count, err := s.repo.CountActiveSuperAdmins(ctx)
		if err != nil {
			return nil, err
		}
		if count <= 1 {
			return nil, fmt.Errorf("%w: 不能降级最后一个活跃的超级管理员", ErrForbiddenAction)
		}
	}
	if grant {
		if err := s.repo.AddUserRoleByCode(ctx, userID, model.SystemRoleSuperAdmin); err != nil {
			return nil, err
		}
	} else {
		if err := s.repo.RemoveUserRoleByCode(ctx, userID, model.SystemRoleSuperAdmin); err != nil {
			return nil, err
		}
	}
	actorID, actorName := actorInfo(actor)
	s.recordAudit(ctx, actorID, actorName, "user.roles_update", "user", userID.String(), ip, ua, map[string]any{
		"role":  model.SystemRoleSuperAdmin,
		"grant": grant,
	})
	return s.repo.GetUserByID(ctx, userID)
}

func (s *Service) getSuperAdminRoleID(ctx context.Context) (uuid.UUID, bool, error) {
	role, err := s.repo.GetRoleByCode(ctx, model.SystemRoleSuperAdmin)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return uuid.Nil, false, nil
		}
		return uuid.Nil, false, err
	}
	return role.ID, true, nil
}

func (s *Service) containsSuperAdminRoleID(ctx context.Context, roleIDs []uuid.UUID) (bool, error) {
	superID, ok, err := s.getSuperAdminRoleID(ctx)
	if err != nil || !ok {
		return false, err
	}
	for _, id := range roleIDs {
		if id == superID {
			return true, nil
		}
	}
	return false, nil
}
