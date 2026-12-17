package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"vouch/internal/model"
	"vouch/internal/repository"
	"vouch/internal/security"
	"vouch/internal/service"
)

func auditUA(authCtx *model.MCPAuthContext) string {
	if authCtx != nil && authCtx.TokenName != "" {
		return mcpUserAgent + "/" + authCtx.TokenName
	}
	return mcpUserAgent
}

func (s *Server) registerPrompts() {
	s.prompts = []promptSpec{
		{
			def: promptDef{
				Name:        "security-anomaly-audit",
				Description: "对 Vouch 近期认证日志与在线会话执行异常分析，输出风险等级与可执行的账号/权限处置方案",
				Arguments: []promptArg{
					{Name: "window_hours", Description: "分析时间窗口（小时，默认 24）", Required: false},
				},
			},
			build: func(args map[string]string) string {
				hours := strings.TrimSpace(args["window_hours"])
				if hours == "" {
					hours = "24"
				}
				return fmt.Sprintf(`请对 Vouch 认证中心最近 %s 小时内的安全状态执行异常分析：
1. 调用 analyze_security_anomalies(window_hours=%s) 获取总体概览、高频登录失败 IP/账号、多 IP 并发在线会话以及高危管理操作。
2. 对发现的异常账号或 IP，调用 list_audit_logs 和 get_user_detail 深入核查上下文（登录时间、User-Agent、当前权限范围）。
3. 按风险等级（高/中/低）总结发现，并给出明确、最小影响的处置建议（例如 kick_user_sessions、update_user 禁用账号、revoke_app_access 收缩权限或 reset_user_password）。
4. 除非用户明确授权自动处置，否则先汇报分析结论和拟执行动作，等待确认后再调用变更类工具。`, hours, hours)
			},
		},
		{
			def: promptDef{
				Name:        "permission-review",
				Description: "巡检全站用户、受保护应用与权限授权，识别过度授权与潜在暴露面",
			},
			build: func(_ map[string]string) string {
				return `请对 Vouch 当前的账号与权限配置进行最小权限原则（Least Privilege）审查：
1. 调用 list_users、list_apps 和 list_grants 获取全部用户、应用及授权关系。
2. 检查是否存在：过多的超级管理员账号、配置为 public 或 authenticated 的敏感应用、已禁用但仍保留授权的账号、长期未登录账号。
3. 输出结构化巡检报告，并列出建议调整的权限变更清单。`
			},
		},
	}
}

func (s *Server) registerTools() {
	s.tools = []toolSpec{
		// ==================== A. 异常分析与安全巡检（auditor） ====================
		{
			requiredRole: model.MCPRoleAuditor,
			def: toolDef{
				Name:        "analyze_security_anomalies",
				Description: "[角色: auditor+] 生成 Vouch 安全异常分析报告：聚合时间窗口内的高频登录失败 IP/账号（爆破/撞库）、多 IP 同时在线账号（疑似会话劫持或共享）、近期敏感管理变更以及全局统计指标。",
				InputSchema: objSchema(map[string]any{
					"window_hours": map[string]any{"type": "integer", "description": "分析时间窗口（小时），默认 24，最大 720"},
					"min_failures": map[string]any{"type": "integer", "description": "判定为高频登录失败的最小次数阈值，默认 3"},
				}),
				Annotations: toolAnnotations{ReadOnlyHint: true, IdempotentHint: true},
			},
			handler: func(ctx context.Context, _ *model.MCPAuthContext, raw json.RawMessage, _ string) (any, error) {
				var in struct {
					WindowHours int `json:"window_hours"`
					MinFailures int `json:"min_failures"`
				}
				_ = json.Unmarshal(raw, &in)
				return s.svc.AdminSecurityAnomalyReport(ctx, in.WindowHours, in.MinFailures)
			},
		},
		{
			requiredRole: model.MCPRoleAuditor,
			def: toolDef{
				Name:        "list_audit_logs",
				Description: "[角色: auditor+] 查询审计日志明细，支持按操作人用户名、动作关键词（如 auth.login_failed / user.update / grant.upsert）和最近小时数筛选，用于异常溯源。",
				InputSchema: objSchema(map[string]any{
					"actor_username": map[string]any{"type": "string", "description": "按操作人/尝试登录用户名精确过滤"},
					"action":         map[string]any{"type": "string", "description": "按动作模糊匹配，如 auth.login_failed"},
					"since_hours":    map[string]any{"type": "integer", "description": "仅查询最近 N 小时内的日志"},
					"limit":          map[string]any{"type": "integer", "description": "返回条数上限（默认 50，最大 100）"},
				}),
				Annotations: toolAnnotations{ReadOnlyHint: true, IdempotentHint: true},
			},
			handler: func(ctx context.Context, _ *model.MCPAuthContext, raw json.RawMessage, _ string) (any, error) {
				var in struct {
					ActorUsername string `json:"actor_username"`
					Action        string `json:"action"`
					SinceHours    int    `json:"since_hours"`
					Limit         int    `json:"limit"`
				}
				_ = json.Unmarshal(raw, &in)
				if in.Limit <= 0 || in.Limit > 100 {
					in.Limit = 50
				}
				var since *time.Time
				if in.SinceHours > 0 {
					t := time.Now().Add(-time.Duration(in.SinceHours) * time.Hour)
					since = &t
				}
				logs, total, err := s.svc.AdminListAuditLogsFiltered(ctx, nil, in.ActorUsername, in.Action, since, 1, in.Limit)
				if err != nil {
					return nil, err
				}
				return map[string]any{"total": total, "logs": logs}, nil
			},
		},
		{
			requiredRole: model.MCPRoleAuditor,
			def: toolDef{
				Name:        "list_active_sessions",
				Description: "[角色: auditor+] 查看当前活跃在线会话（包含来源 IP、User-Agent、最近活跃时间与过期时间），可按用户名过滤。",
				InputSchema: objSchema(map[string]any{
					"username": map[string]any{"type": "string", "description": "可选，仅查看指定用户的在线会话"},
					"limit":    map[string]any{"type": "integer", "description": "返回条数上限，默认 50"},
				}),
				Annotations: toolAnnotations{ReadOnlyHint: true, IdempotentHint: true},
			},
			handler: func(ctx context.Context, _ *model.MCPAuthContext, raw json.RawMessage, _ string) (any, error) {
				var in struct {
					Username string `json:"username"`
					Limit    int    `json:"limit"`
				}
				_ = json.Unmarshal(raw, &in)
				if in.Limit <= 0 || in.Limit > 100 {
					in.Limit = 50
				}
				var uid *uuid.UUID
				if strings.TrimSpace(in.Username) != "" {
					u, err := s.resolveUser(ctx, in.Username)
					if err != nil {
						return nil, err
					}
					uid = &u.ID
				}
				sessions, total, err := s.svc.AdminListSessions(ctx, uid, 1, in.Limit)
				if err != nil {
					return nil, err
				}
				return map[string]any{"total": total, "sessions": sessions}, nil
			},
		},
		{
			requiredRole: model.MCPRoleAuditor,
			def: toolDef{
				Name:        "list_users",
				Description: "[角色: auditor+] 列出或搜索 Vouch 用户账号列表，可按关键词与状态（active/disabled）筛选。",
				InputSchema: objSchema(map[string]any{
					"q":      map[string]any{"type": "string", "description": "搜索用户名、显示名或邮箱"},
					"status": map[string]any{"type": "string", "enum": []string{"active", "disabled"}, "description": "账号状态过滤"},
					"limit":  map[string]any{"type": "integer", "description": "返回条数上限，默认 50"},
				}),
				Annotations: toolAnnotations{ReadOnlyHint: true, IdempotentHint: true},
			},
			handler: func(ctx context.Context, _ *model.MCPAuthContext, raw json.RawMessage, _ string) (any, error) {
				var in struct {
					Q      string `json:"q"`
					Status string `json:"status"`
					Limit  int    `json:"limit"`
				}
				_ = json.Unmarshal(raw, &in)
				if in.Limit <= 0 || in.Limit > 100 {
					in.Limit = 50
				}
				users, total, err := s.svc.AdminListUsers(ctx, in.Q, in.Status, 1, in.Limit)
				if err != nil {
					return nil, err
				}
				return map[string]any{"total": total, "users": users}, nil
			},
		},
		{
			requiredRole: model.MCPRoleAuditor,
			def: toolDef{
				Name:        "get_user_detail",
				Description: "[角色: auditor+] 查看指定用户的完整档案、所有应用授权以及当前活跃在线会话。",
				InputSchema: objSchema(map[string]any{
					"username": map[string]any{"type": "string", "description": "用户名或用户 UUID"},
				}, "username"),
				Annotations: toolAnnotations{ReadOnlyHint: true, IdempotentHint: true},
			},
			handler: func(ctx context.Context, _ *model.MCPAuthContext, raw json.RawMessage, _ string) (any, error) {
				var in struct {
					Username string `json:"username"`
				}
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
				u, err := s.resolveUser(ctx, in.Username)
				if err != nil {
					return nil, err
				}
				fullUser, grants, err := s.svc.AdminGetUser(ctx, u.ID)
				if err != nil {
					return nil, err
				}
				sessions, _, err := s.svc.AdminListSessions(ctx, &u.ID, 1, 50)
				if err != nil {
					return nil, err
				}
				return map[string]any{
					"user":            fullUser,
					"grants":          grants,
					"active_sessions": sessions,
				}, nil
			},
		},
		{
			requiredRole: model.MCPRoleAuditor,
			def: toolDef{
				Name:        "list_apps",
				Description: "[角色: auditor+] 列出所有受保护的业务应用及其域名/路径匹配规则、访问策略（restricted/authenticated/public）和启用状态。",
				InputSchema: objSchema(map[string]any{}),
				Annotations: toolAnnotations{ReadOnlyHint: true, IdempotentHint: true},
			},
			handler: func(ctx context.Context, _ *model.MCPAuthContext, _ json.RawMessage, _ string) (any, error) {
				apps, err := s.svc.AdminListApps(ctx)
				if err != nil {
					return nil, err
				}
				return map[string]any{"apps": apps}, nil
			},
		},
		{
			requiredRole: model.MCPRoleAuditor,
			def: toolDef{
				Name:        "list_grants",
				Description: "[角色: auditor+] 查询用户与应用的权限映射列表，支持按 username 和/或 app_code 过滤。",
				InputSchema: objSchema(map[string]any{
					"username": map[string]any{"type": "string", "description": "可选，用户名或 UUID"},
					"app_code": map[string]any{"type": "string", "description": "可选，应用 code 或 UUID"},
				}),
				Annotations: toolAnnotations{ReadOnlyHint: true, IdempotentHint: true},
			},
			handler: func(ctx context.Context, _ *model.MCPAuthContext, raw json.RawMessage, _ string) (any, error) {
				var in struct {
					Username string `json:"username"`
					AppCode  string `json:"app_code"`
				}
				_ = json.Unmarshal(raw, &in)
				var uid, aid *uuid.UUID
				if strings.TrimSpace(in.Username) != "" {
					u, err := s.resolveUser(ctx, in.Username)
					if err != nil {
						return nil, err
					}
					uid = &u.ID
				}
				if strings.TrimSpace(in.AppCode) != "" {
					a, err := s.resolveApp(ctx, in.AppCode)
					if err != nil {
						return nil, err
					}
					aid = &a.ID
				}
				grants, err := s.svc.AdminListGrants(ctx, uid, aid)
				if err != nil {
					return nil, err
				}
				return map[string]any{"grants": grants}, nil
			},
		},

		// ==================== B. 应急处置与权限调整（operator） ====================
		{
			requiredRole: model.MCPRoleOperator,
			def: toolDef{
				Name:        "kick_user_sessions",
				Description: "[角色: operator+] 强制下线指定用户的全部在线会话（不禁用账号），适用于多 IP 异常登录或会话泄露的快速止损。",
				InputSchema: objSchema(map[string]any{
					"username": map[string]any{"type": "string", "description": "目标用户名或 UUID"},
				}, "username"),
				Annotations: toolAnnotations{ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: true},
			},
			handler: func(ctx context.Context, authCtx *model.MCPAuthContext, raw json.RawMessage, ip string) (any, error) {
				var in struct {
					Username string `json:"username"`
				}
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
				target, err := s.resolveUser(ctx, in.Username)
				if err != nil {
					return nil, err
				}
				if authCtx.EffectiveRole != model.MCPRoleAdmin && target.IsSuperAdmin() {
					return nil, errors.New("权限不足：operator 角色不能操作超级管理员账号")
				}
				if err := s.svc.AdminRevokeAllUserSessions(ctx, authCtx.User, target.ID, ip, auditUA(authCtx)); err != nil {
					return nil, err
				}
				return map[string]any{"username": target.Username, "revoked": "all_active_sessions"}, nil
			},
		},
		{
			requiredRole: model.MCPRoleOperator,
			def: toolDef{
				Name:        "revoke_session",
				Description: "[角色: operator+] 按 session_id 精准吊销单个可疑在线会话。",
				InputSchema: objSchema(map[string]any{
					"session_id": map[string]any{"type": "string", "description": "要下线的会话 UUID"},
				}, "session_id"),
				Annotations: toolAnnotations{ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: true},
			},
			handler: func(ctx context.Context, authCtx *model.MCPAuthContext, raw json.RawMessage, ip string) (any, error) {
				var in struct {
					SessionID string `json:"session_id"`
				}
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
				sid, err := uuid.Parse(strings.TrimSpace(in.SessionID))
				if err != nil {
					return nil, errors.New("无效的 session_id")
				}
				if err := s.svc.AdminRevokeSession(ctx, authCtx.User, sid, ip, auditUA(authCtx)); err != nil {
					return nil, err
				}
				return map[string]any{"session_id": sid.String(), "revoked": true}, nil
			},
		},
		{
			requiredRole: model.MCPRoleOperator,
			def: toolDef{
				Name:        "update_user",
				Description: "[角色: operator+] 更新用户信息或启用/禁用账号（禁用立即踢出全部会话与 MCP Token），也可传入 role_codes 更新角色。注：仅 admin 角色可操作超级管理员账号或分配系统内置角色。",
				InputSchema: objSchema(map[string]any{
					"username":     map[string]any{"type": "string", "description": "目标用户名或 UUID"},
					"display_name": map[string]any{"type": "string", "description": "可选，新的显示名"},
					"email":        map[string]any{"type": "string", "description": "可选，新的邮箱"},
					"status":       map[string]any{"type": "string", "enum": []string{"active", "disabled"}, "description": "可选，active 或 disabled"},
					"role_codes":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选，全量替换所属角色 code/UUID（分配 super_admin 需 admin 角色）"},
				}, "username"),
				Annotations: toolAnnotations{ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: true},
			},
			handler: func(ctx context.Context, authCtx *model.MCPAuthContext, raw json.RawMessage, ip string) (any, error) {
				var in struct {
					Username    string    `json:"username"`
					DisplayName *string   `json:"display_name"`
					Email       *string   `json:"email"`
					Status      *string   `json:"status"`
					RoleCodes   *[]string `json:"role_codes"`
				}
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
				target, err := s.resolveUser(ctx, in.Username)
				if err != nil {
					return nil, err
				}
				if authCtx.EffectiveRole != model.MCPRoleAdmin && target.IsSuperAdmin() {
					return nil, errors.New("权限不足：operator 角色不能修改超级管理员账号")
				}
				upd := service.UpdateUserInput{
					DisplayName: target.DisplayName,
					Email:       target.Email,
					Status:      target.Status,
				}
				if in.DisplayName != nil {
					upd.DisplayName = *in.DisplayName
				}
				if in.Email != nil {
					upd.Email = *in.Email
				}
				if in.Status != nil {
					upd.Status = *in.Status
				}
				if in.RoleCodes != nil {
					ids := make([]uuid.UUID, 0, len(*in.RoleCodes))
					for _, ref := range *in.RoleCodes {
						role, err := s.resolveRole(ctx, ref)
						if err != nil {
							return nil, err
						}
						if authCtx.EffectiveRole != model.MCPRoleAdmin && role.IsSystem {
							return nil, fmt.Errorf("权限不足：仅 admin 角色可分配系统内置角色 %q", role.Code)
						}
						ids = append(ids, role.ID)
					}
					upd.RoleIDs = &ids
				}
				return s.svc.AdminUpdateUser(ctx, authCtx.User, target.ID, upd, ip, auditUA(authCtx))
			},
		},
		{
			requiredRole: model.MCPRoleOperator,
			def: toolDef{
				Name:        "grant_app_access",
				Description: "[角色: operator+] 为用户授予或更新指定应用的访问权限与角色（注入 OIDC ID Token / UserInfo 的 app_role）。注：修改 vouch-mcp 自身权限需要 admin 角色。",
				InputSchema: objSchema(map[string]any{
					"username": map[string]any{"type": "string", "description": "用户名或用户 UUID"},
					"app_code": map[string]any{"type": "string", "description": "应用 code 或应用 UUID"},
					"role":     map[string]any{"type": "string", "description": "应用内角色，如 admin / editor / user / viewer（默认 user）"},
				}, "username", "app_code"),
				Annotations: toolAnnotations{ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: true},
			},
			handler: func(ctx context.Context, authCtx *model.MCPAuthContext, raw json.RawMessage, ip string) (any, error) {
				var in struct {
					Username string `json:"username"`
					AppCode  string `json:"app_code"`
					Role     string `json:"role"`
				}
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
				u, err := s.resolveUser(ctx, in.Username)
				if err != nil {
					return nil, err
				}
				a, err := s.resolveApp(ctx, in.AppCode)
				if err != nil {
					return nil, err
				}
				// Prevent privilege escalation by operators modifying vouch-mcp grants.
				if strings.EqualFold(a.Code, model.MCPAppCode) && authCtx.EffectiveRole != model.MCPRoleAdmin {
					return nil, errors.New("权限不足：仅 admin 角色可修改 vouch-mcp 的权限授权")
				}
				g, err := s.svc.AdminUpsertGrant(ctx, authCtx.User, u.ID, a.ID, in.Role, ip, auditUA(authCtx))
				if err != nil {
					return nil, err
				}
				return map[string]any{
					"grant":    g,
					"username": u.Username,
					"app_code": a.Code,
				}, nil
			},
		},
		{
			requiredRole: model.MCPRoleOperator,
			def: toolDef{
				Name:        "revoke_app_access",
				Description: "[角色: operator+] 撤销用户对指定应用的访问权限（支持按 username + app_code 或 grant_id 撤销）。注：撤销 vouch-mcp 权限需要 admin 角色。",
				InputSchema: objSchema(map[string]any{
					"username": map[string]any{"type": "string", "description": "用户名或 UUID（与 app_code 配合使用）"},
					"app_code": map[string]any{"type": "string", "description": "应用 code 或 UUID（与 username 配合使用）"},
					"grant_id": map[string]any{"type": "string", "description": "可选，直接指定授权记录 UUID"},
				}),
				Annotations: toolAnnotations{ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: true},
			},
			handler: func(ctx context.Context, authCtx *model.MCPAuthContext, raw json.RawMessage, ip string) (any, error) {
				var in struct {
					Username string `json:"username"`
					AppCode  string `json:"app_code"`
					GrantID  string `json:"grant_id"`
				}
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
				if strings.TrimSpace(in.GrantID) != "" {
					if authCtx.EffectiveRole != model.MCPRoleAdmin {
						return nil, errors.New("operator 角色请通过 username + app_code 指定撤销对象")
					}
					gid, err := uuid.Parse(strings.TrimSpace(in.GrantID))
					if err != nil {
						return nil, errors.New("无效的 grant_id")
					}
					if err := s.svc.AdminDeleteGrant(ctx, authCtx.User, gid, ip, auditUA(authCtx)); err != nil {
						return nil, err
					}
					return map[string]any{"revoked": true, "grant_id": gid.String()}, nil
				}
				if strings.TrimSpace(in.Username) == "" || strings.TrimSpace(in.AppCode) == "" {
					return nil, errors.New("请提供 grant_id，或同时提供 username 与 app_code")
				}
				u, err := s.resolveUser(ctx, in.Username)
				if err != nil {
					return nil, err
				}
				a, err := s.resolveApp(ctx, in.AppCode)
				if err != nil {
					return nil, err
				}
				if strings.EqualFold(a.Code, model.MCPAppCode) && authCtx.EffectiveRole != model.MCPRoleAdmin {
					return nil, errors.New("权限不足：仅 admin 角色可撤销 vouch-mcp 的权限授权")
				}
				if err := s.svc.AdminDeleteGrantByUserAndApp(ctx, authCtx.User, u.ID, a.ID, ip, auditUA(authCtx)); err != nil {
					return nil, err
				}
				return map[string]any{"revoked": true, "username": u.Username, "app_code": a.Code}, nil
			},
		},

		// ==================== C. 高危管理操作（admin） ====================
		{
			requiredRole: model.MCPRoleAdmin,
			def: toolDef{
				Name:        "create_user",
				Description: "[角色: admin] 创建新的 Vouch 用户账号。支持手动指定密码或设置 generate_password=true 自动生成高强度随机密码，并可通过 role_codes 指定初始角色（如 super_admin / family / guest）。",
				InputSchema: objSchema(map[string]any{
					"username":          map[string]any{"type": "string", "description": "用户名（2-64位字母、数字、._-）"},
					"display_name":      map[string]any{"type": "string", "description": "显示名称"},
					"email":             map[string]any{"type": "string", "description": "邮箱地址"},
					"password":          map[string]any{"type": "string", "description": "初始密码（至少8位）；留空且 generate_password=true 时自动生成"},
					"generate_password": map[string]any{"type": "boolean", "description": "是否自动生成随机强密码"},
					"role_codes":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选，初始角色 code/UUID 列表（如 [\"family\"] 或 [\"super_admin\"]）"},
				}, "username"),
				Annotations: toolAnnotations{ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: false},
			},
			handler: func(ctx context.Context, authCtx *model.MCPAuthContext, raw json.RawMessage, ip string) (any, error) {
				var in struct {
					Username         string   `json:"username"`
					DisplayName      string   `json:"display_name"`
					Email            string   `json:"email"`
					Password         string   `json:"password"`
					GeneratePassword bool     `json:"generate_password"`
					RoleCodes        []string `json:"role_codes"`
				}
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
				pwd := in.Password
				generated := false
				if pwd == "" && in.GeneratePassword {
					var err error
					pwd, err = security.GenerateRandomPassword(20)
					if err != nil {
						return nil, err
					}
					generated = true
				}
				roleIDs := make([]uuid.UUID, 0, len(in.RoleCodes))
				for _, ref := range in.RoleCodes {
					role, err := s.resolveRole(ctx, ref)
					if err != nil {
						return nil, err
					}
					roleIDs = append(roleIDs, role.ID)
				}
				u, err := s.svc.AdminCreateUser(ctx, authCtx.User, service.CreateUserInput{
					Username:    in.Username,
					DisplayName: in.DisplayName,
					Email:       in.Email,
					Password:    pwd,
					RoleIDs:     roleIDs,
				}, ip, auditUA(authCtx))
				if err != nil {
					return nil, err
				}
				res := map[string]any{"user": u}
				if generated {
					res["generated_password"] = pwd
				}
				return res, nil
			},
		},
		{
			requiredRole: model.MCPRoleAdmin,
			def: toolDef{
				Name:        "reset_user_password",
				Description: "[角色: admin] 重置指定用户的密码，并立即踢出其所有在线会话与 MCP Token。",
				InputSchema: objSchema(map[string]any{
					"username":          map[string]any{"type": "string", "description": "目标用户名或 UUID"},
					"new_password":      map[string]any{"type": "string", "description": "新密码（至少8位）"},
					"generate_password": map[string]any{"type": "boolean", "description": "是否自动生成随机强密码"},
				}, "username"),
				Annotations: toolAnnotations{ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false},
			},
			handler: func(ctx context.Context, authCtx *model.MCPAuthContext, raw json.RawMessage, ip string) (any, error) {
				var in struct {
					Username         string `json:"username"`
					NewPassword      string `json:"new_password"`
					GeneratePassword bool   `json:"generate_password"`
				}
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
				target, err := s.resolveUser(ctx, in.Username)
				if err != nil {
					return nil, err
				}
				pwd := in.NewPassword
				generated := false
				if pwd == "" && in.GeneratePassword {
					pwd, err = security.GenerateRandomPassword(20)
					if err != nil {
						return nil, err
					}
					generated = true
				}
				if err := s.svc.AdminResetPassword(ctx, authCtx.User, target.ID, pwd, ip, auditUA(authCtx)); err != nil {
					return nil, err
				}
				res := map[string]any{
					"username":         target.Username,
					"sessions_revoked": true,
				}
				if generated {
					res["generated_password"] = pwd
				}
				return res, nil
			},
		},
		{
			requiredRole: model.MCPRoleAdmin,
			def: toolDef{
				Name:        "delete_user",
				Description: "[角色: admin] 永久删除指定用户账号及其所有会话、MCP Token 与应用授权（禁止删除最后一个活跃超级管理员）。",
				InputSchema: objSchema(map[string]any{
					"username": map[string]any{"type": "string", "description": "要删除的用户名或 UUID"},
				}, "username"),
				Annotations: toolAnnotations{ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false},
			},
			handler: func(ctx context.Context, authCtx *model.MCPAuthContext, raw json.RawMessage, ip string) (any, error) {
				var in struct {
					Username string `json:"username"`
				}
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
				target, err := s.resolveUser(ctx, in.Username)
				if err != nil {
					return nil, err
				}
				if err := s.svc.AdminDeleteUser(ctx, authCtx.User, target.ID, ip, auditUA(authCtx)); err != nil {
					return nil, err
				}
				return map[string]any{"deleted_username": target.Username, "deleted_id": target.ID.String()}, nil
			},
		},
		{
			requiredRole: model.MCPRoleAdmin,
			def: toolDef{
				Name:        "create_app",
				Description: "[角色: admin] 注册一个新的应用到 Vouch（支持完整 OIDC 配置与外部 MCP/OAuth 2.1 资源服务器 RFC 8707/9728/9068 配置；启用机密 OIDC 客户端时响应中的 oidc_client_secret 仅返回这一次）。",
				InputSchema: objSchema(map[string]any{
					"code":                       map[string]any{"type": "string", "description": "应用唯一标识（默认同时作为 OIDC client_id），如 grafana / agent"},
					"name":                       map[string]any{"type": "string", "description": "应用展示名称"},
					"access_mode":                map[string]any{"type": "string", "enum": []string{"restricted", "authenticated", "public"}, "description": "访问模式，默认 restricted"},
					"default_role":               map[string]any{"type": "string", "description": "默认应用角色（注入 app_role），默认 user"},
					"home_url":                   map[string]any{"type": "string", "description": "门户入口 URL"},
					"icon_url":                   map[string]any{"type": "string", "description": "应用图标 URL（可选）"},
					"description":                map[string]any{"type": "string", "description": "应用描述"},
					"show_in_portal":             map[string]any{"type": "boolean", "description": "是否在应用门户展示，默认 true"},
					"enabled":                    map[string]any{"type": "boolean", "description": "是否启用，默认 true"},
					"sort_order":                 map[string]any{"type": "integer", "description": "门户排序权重，默认 100"},
					"resource_uri":               map[string]any{"type": "string", "description": "外部 MCP / OAuth 2.1 资源服务器规范 URI（RFC 8707 / RFC 9728），如 https://agent.yourdomain.com/mcp；设置后允许 DCR 客户端换取 aud 绑定的 RS256 at+jwt 令牌"},
					"resource_scopes":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "外部资源服务器允许的 Scopes（留空默认支持 openid/profile/email/roles/groups/offline_access）"},
					"resource_skip_consent":      map[string]any{"type": "boolean", "description": "外部 MCP 资源服务器是否跳过授权确认页（默认 true，实现无感 OAuth 登录）"},
					"oidc_enabled":               map[string]any{"type": "boolean", "description": "是否启用 OIDC（省略时，若提供 redirect_uris 则自动启用）"},
					"client_id":                  map[string]any{"type": "string", "description": "自定义 OIDC Client ID（留空默认复用应用 code）"},
					"redirect_uris":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "OIDC 回调地址列表；提供后自动启用 OIDC 登录"},
					"post_logout_redirect_uris":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "OIDC 登出回调地址列表（可选）"},
					"allowed_scopes":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "允许的 OIDC Scopes（默认 openid/profile/email/roles/groups/offline_access）"},
					"grant_types":                map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "允许的授权类型（authorization_code、refresh_token）"},
					"token_endpoint_auth_method": map[string]any{"type": "string", "enum": []string{"client_secret_basic", "client_secret_post", "none"}, "description": "OIDC 认证方式，默认 client_secret_basic"},
					"require_pkce":               map[string]any{"type": "boolean", "description": "是否强制 PKCE (S256)；认证方式为 none 时自动强制开启"},
					"skip_consent":               map[string]any{"type": "boolean", "description": "是否跳过授权确认页（内部应用无感 SSO），默认 true"},
					"id_token_ttl_seconds":       map[string]any{"type": "integer", "description": "ID Token 有效期（秒，默认 3600）"},
					"access_token_ttl_seconds":   map[string]any{"type": "integer", "description": "Access Token 有效期（秒，默认 3600）"},
					"refresh_token_ttl_seconds":  map[string]any{"type": "integer", "description": "Refresh Token 有效期（秒，默认 2592000）"},
				}, "code", "name"),
				Annotations: toolAnnotations{ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: false},
			},
			handler: func(ctx context.Context, authCtx *model.MCPAuthContext, raw json.RawMessage, ip string) (any, error) {
				var in struct {
					Code                    string   `json:"code"`
					Name                    string   `json:"name"`
					Description             string   `json:"description"`
					AccessMode              string   `json:"access_mode"`
					DefaultRole             string   `json:"default_role"`
					HomeURL                 string   `json:"home_url"`
					IconURL                 string   `json:"icon_url"`
					ShowInPortal            *bool    `json:"show_in_portal"`
					Enabled                 *bool    `json:"enabled"`
					SortOrder               *int     `json:"sort_order"`
					ResourceURI             string   `json:"resource_uri"`
					ResourceScopes          []string `json:"resource_scopes"`
					ResourceSkipConsent     *bool    `json:"resource_skip_consent"`
					OIDCEnabled             *bool    `json:"oidc_enabled"`
					ClientID                string   `json:"client_id"`
					RedirectURIs            []string `json:"redirect_uris"`
					PostLogoutRedirectURIs  []string `json:"post_logout_redirect_uris"`
					AllowedScopes           []string `json:"allowed_scopes"`
					GrantTypes              []string `json:"grant_types"`
					TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
					RequirePKCE             bool     `json:"require_pkce"`
					SkipConsent             *bool    `json:"skip_consent"`
					IDTokenTTLSeconds       int      `json:"id_token_ttl_seconds"`
					AccessTokenTTLSeconds   int      `json:"access_token_ttl_seconds"`
					RefreshTokenTTLSeconds  int      `json:"refresh_token_ttl_seconds"`
				}
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
				showPortal := true
				if in.ShowInPortal != nil {
					showPortal = *in.ShowInPortal
				}
				enabled := true
				if in.Enabled != nil {
					enabled = *in.Enabled
				}
				sortOrder := 100
				if in.SortOrder != nil {
					sortOrder = *in.SortOrder
				}
				resSkipConsent := true
				if in.ResourceSkipConsent != nil {
					resSkipConsent = *in.ResourceSkipConsent
				}
				enableOIDC := len(in.RedirectURIs) > 0
				if in.OIDCEnabled != nil {
					enableOIDC = *in.OIDCEnabled
				}
				var oidcIn *service.AppOIDCInput
				if enableOIDC {
					skipConsent := true
					if in.SkipConsent != nil {
						skipConsent = *in.SkipConsent
					}
					oidcIn = &service.AppOIDCInput{
						Enabled:                 true,
						ClientID:                in.ClientID,
						RedirectURIs:            in.RedirectURIs,
						PostLogoutRedirectURIs:  in.PostLogoutRedirectURIs,
						AllowedScopes:           in.AllowedScopes,
						GrantTypes:              in.GrantTypes,
						TokenEndpointAuthMethod: in.TokenEndpointAuthMethod,
						RequirePKCE:             in.RequirePKCE,
						SkipConsent:             skipConsent,
						IDTokenTTLSeconds:       in.IDTokenTTLSeconds,
						AccessTokenTTLSeconds:   in.AccessTokenTTLSeconds,
						RefreshTokenTTLSeconds:  in.RefreshTokenTTLSeconds,
					}
				}
				return s.svc.AdminCreateApp(ctx, authCtx.User, service.AppInput{
					Code:                in.Code,
					Name:                in.Name,
					Description:         in.Description,
					AccessMode:          in.AccessMode,
					DefaultRole:         in.DefaultRole,
					HomeURL:             in.HomeURL,
					IconURL:             in.IconURL,
					ShowInPortal:        showPortal,
					Enabled:             enabled,
					SortOrder:           sortOrder,
					ResourceURI:         in.ResourceURI,
					ResourceScopes:      in.ResourceScopes,
					ResourceSkipConsent: resSkipConsent,
					OIDC:                oidcIn,
				}, ip, auditUA(authCtx))
			},
		},
		{
			requiredRole: model.MCPRoleAdmin,
			def: toolDef{
				Name:        "update_app",
				Description: "[角色: admin] 修改应用的访问策略、启停状态、门户信息、外部 MCP 资源服务器配置（resource_uri/resource_scopes/resource_skip_consent）或完整 OIDC 配置。",
				InputSchema: objSchema(map[string]any{
					"app_code":                   map[string]any{"type": "string", "description": "目标应用 code 或 UUID"},
					"name":                       map[string]any{"type": "string"},
					"description":                map[string]any{"type": "string"},
					"access_mode":                map[string]any{"type": "string", "enum": []string{"restricted", "authenticated", "public"}},
					"default_role":               map[string]any{"type": "string"},
					"home_url":                   map[string]any{"type": "string"},
					"icon_url":                   map[string]any{"type": "string"},
					"show_in_portal":             map[string]any{"type": "boolean"},
					"enabled":                    map[string]any{"type": "boolean"},
					"sort_order":                 map[string]any{"type": "integer"},
					"resource_uri":               map[string]any{"type": "string", "description": "外部 MCP / OAuth 2.1 资源服务器规范 URI（传空字符串可关闭外部资源服务器支持）"},
					"resource_scopes":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "外部资源服务器允许的 Scopes"},
					"resource_skip_consent":      map[string]any{"type": "boolean", "description": "外部 MCP 资源服务器是否跳过授权确认页"},
					"oidc_enabled":               map[string]any{"type": "boolean", "description": "显式设为 false 可关闭并移除该应用的 OIDC 客户端配置；设为 true 可开启 OIDC"},
					"client_id":                  map[string]any{"type": "string", "description": "仅在首次为应用开启 OIDC 时生效（留空复用 code）；已有 OIDC 配置的 client_id 保持锁定"},
					"redirect_uris":              map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"post_logout_redirect_uris":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"allowed_scopes":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"grant_types":                map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"token_endpoint_auth_method": map[string]any{"type": "string", "enum": []string{"client_secret_basic", "client_secret_post", "none"}},
					"require_pkce":               map[string]any{"type": "boolean"},
					"skip_consent":               map[string]any{"type": "boolean"},
					"id_token_ttl_seconds":       map[string]any{"type": "integer"},
					"access_token_ttl_seconds":   map[string]any{"type": "integer"},
					"refresh_token_ttl_seconds":  map[string]any{"type": "integer"},
				}, "app_code"),
				Annotations: toolAnnotations{ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: true},
			},
			handler: func(ctx context.Context, authCtx *model.MCPAuthContext, raw json.RawMessage, ip string) (any, error) {
				var in struct {
					AppCode                 string    `json:"app_code"`
					Name                    *string   `json:"name"`
					Description             *string   `json:"description"`
					AccessMode              *string   `json:"access_mode"`
					DefaultRole             *string   `json:"default_role"`
					HomeURL                 *string   `json:"home_url"`
					IconURL                 *string   `json:"icon_url"`
					ShowInPortal            *bool     `json:"show_in_portal"`
					Enabled                 *bool     `json:"enabled"`
					SortOrder               *int      `json:"sort_order"`
					ResourceURI             *string   `json:"resource_uri"`
					ResourceScopes          *[]string `json:"resource_scopes"`
					ResourceSkipConsent     *bool     `json:"resource_skip_consent"`
					OIDCEnabled             *bool     `json:"oidc_enabled"`
					ClientID                *string   `json:"client_id"`
					RedirectURIs            *[]string `json:"redirect_uris"`
					PostLogoutRedirectURIs  *[]string `json:"post_logout_redirect_uris"`
					AllowedScopes           *[]string `json:"allowed_scopes"`
					GrantTypes              *[]string `json:"grant_types"`
					TokenEndpointAuthMethod *string   `json:"token_endpoint_auth_method"`
					RequirePKCE             *bool     `json:"require_pkce"`
					SkipConsent             *bool     `json:"skip_consent"`
					IDTokenTTLSeconds       *int      `json:"id_token_ttl_seconds"`
					AccessTokenTTLSeconds   *int      `json:"access_token_ttl_seconds"`
					RefreshTokenTTLSeconds  *int      `json:"refresh_token_ttl_seconds"`
				}
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
				existing, err := s.resolveApp(ctx, in.AppCode)
				if err != nil {
					return nil, err
				}
				upd := service.AppInput{
					Code:                existing.Code,
					Name:                existing.Name,
					Description:         existing.Description,
					AccessMode:          existing.AccessMode,
					DefaultRole:         existing.DefaultRole,
					HomeURL:             existing.HomeURL,
					IconURL:             existing.IconURL,
					ShowInPortal:        existing.ShowInPortal,
					Enabled:             existing.Enabled,
					SortOrder:           existing.SortOrder,
					ResourceURI:         existing.ResourceURI,
					ResourceScopes:      existing.ResourceScopes,
					ResourceSkipConsent: existing.ResourceSkipConsent,
				}
				if in.Name != nil {
					upd.Name = *in.Name
				}
				if in.Description != nil {
					upd.Description = *in.Description
				}
				if in.AccessMode != nil {
					upd.AccessMode = *in.AccessMode
				}
				if in.DefaultRole != nil {
					upd.DefaultRole = *in.DefaultRole
				}
				if in.HomeURL != nil {
					upd.HomeURL = *in.HomeURL
				}
				if in.IconURL != nil {
					upd.IconURL = *in.IconURL
				}
				if in.ShowInPortal != nil {
					upd.ShowInPortal = *in.ShowInPortal
				}
				if in.Enabled != nil {
					upd.Enabled = *in.Enabled
				}
				if in.SortOrder != nil {
					upd.SortOrder = *in.SortOrder
				}
				if in.ResourceURI != nil {
					upd.ResourceURI = *in.ResourceURI
				}
				if in.ResourceScopes != nil {
					upd.ResourceScopes = *in.ResourceScopes
				}
				if in.ResourceSkipConsent != nil {
					upd.ResourceSkipConsent = *in.ResourceSkipConsent
				}
				hasOIDCField := in.OIDCEnabled != nil ||
					in.ClientID != nil ||
					in.RedirectURIs != nil ||
					in.PostLogoutRedirectURIs != nil ||
					in.AllowedScopes != nil ||
					in.GrantTypes != nil ||
					in.TokenEndpointAuthMethod != nil ||
					in.RequirePKCE != nil ||
					in.SkipConsent != nil ||
					in.IDTokenTTLSeconds != nil ||
					in.AccessTokenTTLSeconds != nil ||
					in.RefreshTokenTTLSeconds != nil
				if in.OIDCEnabled != nil && !*in.OIDCEnabled {
					upd.OIDC = &service.AppOIDCInput{Enabled: false}
				} else if hasOIDCField {
					oidcUpd := &service.AppOIDCInput{Enabled: true, SkipConsent: true}
					if existing.OIDC != nil {
						oidcUpd.ClientID = existing.OIDC.ClientID
						oidcUpd.RedirectURIs = existing.OIDC.RedirectURIs
						oidcUpd.PostLogoutRedirectURIs = existing.OIDC.PostLogoutRedirectURIs
						oidcUpd.AllowedScopes = existing.OIDC.AllowedScopes
						oidcUpd.GrantTypes = existing.OIDC.GrantTypes
						oidcUpd.TokenEndpointAuthMethod = existing.OIDC.TokenEndpointAuthMethod
						oidcUpd.RequirePKCE = existing.OIDC.RequirePKCE
						oidcUpd.SkipConsent = existing.OIDC.SkipConsent
						oidcUpd.IDTokenTTLSeconds = existing.OIDC.IDTokenTTLSeconds
						oidcUpd.AccessTokenTTLSeconds = existing.OIDC.AccessTokenTTLSeconds
						oidcUpd.RefreshTokenTTLSeconds = existing.OIDC.RefreshTokenTTLSeconds
					}
					if in.ClientID != nil && existing.OIDC == nil {
						oidcUpd.ClientID = *in.ClientID
					}
					if in.RedirectURIs != nil {
						oidcUpd.RedirectURIs = *in.RedirectURIs
					}
					if in.PostLogoutRedirectURIs != nil {
						oidcUpd.PostLogoutRedirectURIs = *in.PostLogoutRedirectURIs
					}
					if in.AllowedScopes != nil {
						oidcUpd.AllowedScopes = *in.AllowedScopes
					}
					if in.GrantTypes != nil {
						oidcUpd.GrantTypes = *in.GrantTypes
					}
					if in.TokenEndpointAuthMethod != nil {
						oidcUpd.TokenEndpointAuthMethod = *in.TokenEndpointAuthMethod
					}
					if in.RequirePKCE != nil {
						oidcUpd.RequirePKCE = *in.RequirePKCE
					}
					if in.SkipConsent != nil {
						oidcUpd.SkipConsent = *in.SkipConsent
					}
					if in.IDTokenTTLSeconds != nil {
						oidcUpd.IDTokenTTLSeconds = *in.IDTokenTTLSeconds
					}
					if in.AccessTokenTTLSeconds != nil {
						oidcUpd.AccessTokenTTLSeconds = *in.AccessTokenTTLSeconds
					}
					if in.RefreshTokenTTLSeconds != nil {
						oidcUpd.RefreshTokenTTLSeconds = *in.RefreshTokenTTLSeconds
					}
					upd.OIDC = oidcUpd
				}
				return s.svc.AdminUpdateApp(ctx, authCtx.User, existing.ID, upd, ip, auditUA(authCtx))
			},
		},
		{
			requiredRole: model.MCPRoleAdmin,
			def: toolDef{
				Name:        "delete_app",
				Description: "[角色: admin] 删除指定应用，并级联清理其 OIDC 客户端配置、相关令牌与授权记录（禁止删除内置 vouch-mcp）。",
				InputSchema: objSchema(map[string]any{
					"app_code": map[string]any{"type": "string", "description": "目标应用 code 或 UUID"},
				}, "app_code"),
				Annotations: toolAnnotations{ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false},
			},
			handler: func(ctx context.Context, authCtx *model.MCPAuthContext, raw json.RawMessage, ip string) (any, error) {
				var in struct {
					AppCode string `json:"app_code"`
				}
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
				existing, err := s.resolveApp(ctx, in.AppCode)
				if err != nil {
					return nil, err
				}
				if strings.EqualFold(existing.Code, model.MCPAppCode) {
					return nil, errors.New("不能删除内置应用 vouch-mcp")
				}
				if err := s.svc.AdminDeleteApp(ctx, authCtx.User, existing.ID, ip, auditUA(authCtx)); err != nil {
					return nil, err
				}
				return map[string]any{"deleted": true, "app_code": existing.Code, "app_id": existing.ID.String()}, nil
			},
		},
		{
			requiredRole: model.MCPRoleAdmin,
			def: toolDef{
				Name:        "rotate_app_oidc_secret",
				Description: "[角色: admin] 轮换指定应用的 OIDC Client Secret（旧密钥立即失效，响应中的 oidc_client_secret 仅返回这一次）。",
				InputSchema: objSchema(map[string]any{
					"app_code": map[string]any{"type": "string", "description": "目标应用 code 或 UUID"},
				}, "app_code"),
				Annotations: toolAnnotations{ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: false},
			},
			handler: func(ctx context.Context, authCtx *model.MCPAuthContext, raw json.RawMessage, ip string) (any, error) {
				var in struct {
					AppCode string `json:"app_code"`
				}
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
				existing, err := s.resolveApp(ctx, in.AppCode)
				if err != nil {
					return nil, err
				}
				return s.svc.AdminRotateAppOIDCSecret(ctx, authCtx.User, existing.ID, ip, auditUA(authCtx))
			},
		},

		// ==================== D. OIDC Provider 与签名密钥管理（auditor / admin） ====================
		{
			requiredRole: model.MCPRoleAuditor,
			def: toolDef{
				Name:        "get_oidc_info",
				Description: "[角色: auditor+] 查看 Vouch OIDC Provider 接入端点（Issuer/Discovery/JWKS/Token/UserInfo/EndSession）与当前活跃签名密钥（kid、来源、是否主密钥、是否落盘加密）状态。",
				InputSchema: objSchema(map[string]any{}),
				Annotations: toolAnnotations{ReadOnlyHint: true, IdempotentHint: true},
			},
			handler: func(ctx context.Context, _ *model.MCPAuthContext, _ json.RawMessage, _ string) (any, error) {
				return s.svc.GetOIDCProviderInfo(ctx)
			},
		},
		{
			requiredRole: model.MCPRoleAdmin,
			def: toolDef{
				Name:        "rotate_oidc_signing_key",
				Description: "[角色: admin] 生成新的 RS256 OIDC 主签名密钥（旧密钥保留在 JWKS 中用于平滑验证已签发令牌，直到手动停用）。",
				InputSchema: objSchema(map[string]any{}),
				Annotations: toolAnnotations{ReadOnlyHint: false, DestructiveHint: false, IdempotentHint: false},
			},
			handler: func(ctx context.Context, authCtx *model.MCPAuthContext, _ json.RawMessage, ip string) (any, error) {
				return s.svc.RotateOIDCSigningKey(ctx, authCtx.User, ip, auditUA(authCtx))
			},
		},
		{
			requiredRole: model.MCPRoleAdmin,
			def: toolDef{
				Name:        "retire_oidc_signing_key",
				Description: "[角色: admin] 从 JWKS 停用并移除指定的非主签名密钥（停用后该密钥签发且尚未过期的令牌将无法再通过验签）。",
				InputSchema: objSchema(map[string]any{
					"kid": map[string]any{"type": "string", "description": "要停用的非主签名密钥 ID（可通过 get_oidc_info 查询）"},
				}, "kid"),
				Annotations: toolAnnotations{ReadOnlyHint: false, DestructiveHint: true, IdempotentHint: true},
			},
			handler: func(ctx context.Context, authCtx *model.MCPAuthContext, raw json.RawMessage, ip string) (any, error) {
				var in struct {
					KID string `json:"kid"`
				}
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
				return s.svc.RetireOIDCSigningKey(ctx, authCtx.User, in.KID, ip, auditUA(authCtx))
			},
		},

		// ==================== E. 轻量角色管理（auditor / operator / admin） ====================
		{
			requiredRole: model.MCPRoleAuditor,
			def: toolDef{
				Name:        "list_roles",
				Description: "[角色: auditor+] 列出所有轻量角色（权限包），包含每个角色绑定的应用列表与成员列表。",
				InputSchema: objSchema(map[string]any{}),
				Annotations: toolAnnotations{ReadOnlyHint: true, IdempotentHint: true},
			},
			handler: func(ctx context.Context, _ *model.MCPAuthContext, _ json.RawMessage, _ string) (any, error) {
				roles, err := s.svc.AdminListRoles(ctx)
				if err != nil {
					return nil, err
				}
				return map[string]any{"roles": roles}, nil
			},
		},
		{
			requiredRole: model.MCPRoleOperator,
			def: toolDef{
				Name:        "set_user_roles",
				Description: "[角色: operator+] 全量设置指定用户所属的角色（权限包）列表，用于按角色批量授予或收回多个公网应用权限。",
				InputSchema: objSchema(map[string]any{
					"username":   map[string]any{"type": "string", "description": "用户名或用户 UUID"},
					"role_codes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "角色 code 或 UUID 列表（传空数组将清空该用户的所有角色）"},
				}, "username", "role_codes"),
				Annotations: toolAnnotations{IdempotentHint: true},
			},
			handler: func(ctx context.Context, authCtx *model.MCPAuthContext, raw json.RawMessage, ip string) (any, error) {
				var in struct {
					Username  string   `json:"username"`
					RoleCodes []string `json:"role_codes"`
				}
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
				u, err := s.resolveUser(ctx, in.Username)
				if err != nil {
					return nil, err
				}
				if authCtx.EffectiveRole != model.MCPRoleAdmin && u.IsSuperAdmin() {
					return nil, errors.New("权限不足：仅 admin 角色可修改超级管理员的所属角色")
				}
				roleIDs := make([]uuid.UUID, 0, len(in.RoleCodes))
				for _, ref := range in.RoleCodes {
					role, err := s.resolveRole(ctx, ref)
					if err != nil {
						return nil, err
					}
					if authCtx.EffectiveRole != model.MCPRoleAdmin && role.IsSystem {
						return nil, fmt.Errorf("权限不足：仅 admin 角色可分配系统内置角色 %q", role.Code)
					}
					roleIDs = append(roleIDs, role.ID)
				}
				roles, err := s.svc.AdminSetUserRoles(ctx, authCtx.User, u.ID, roleIDs, ip, auditUA(authCtx))
				if err != nil {
					return nil, err
				}
				return map[string]any{"username": u.Username, "roles": roles}, nil
			},
		},
		{
			requiredRole: model.MCPRoleAdmin,
			def: toolDef{
				Name:        "upsert_role",
				Description: "[角色: admin] 创建或更新一个轻量角色（权限包），并可同时设置其绑定的应用权限集合。",
				InputSchema: objSchema(map[string]any{
					"code":        map[string]any{"type": "string", "description": "角色唯一标识，如 family / guest"},
					"name":        map[string]any{"type": "string", "description": "角色显示名称，如 家庭成员"},
					"description": map[string]any{"type": "string", "description": "角色说明"},
					"apps": map[string]any{
						"type":        "array",
						"description": "可选：若提供，将全量替换该角色绑定的应用列表",
						"items": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"app_code": map[string]any{"type": "string", "description": "应用 code 或 UUID"},
								"app_role": map[string]any{"type": "string", "description": "注入 OIDC app_role 的应用内角色，默认 user"},
							},
							"required": []string{"app_code"},
						},
					},
				}, "code", "name"),
				Annotations: toolAnnotations{IdempotentHint: true},
			},
			handler: func(ctx context.Context, authCtx *model.MCPAuthContext, raw json.RawMessage, ip string) (any, error) {
				var in struct {
					Code        string `json:"code"`
					Name        string `json:"name"`
					Description string `json:"description"`
					Apps        *[]struct {
						AppCode string `json:"app_code"`
						AppRole string `json:"app_role"`
					} `json:"apps"`
				}
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
				var appsPtr *[]model.RoleAppGrant
				if in.Apps != nil {
					grants := make([]model.RoleAppGrant, 0, len(*in.Apps))
					for _, item := range *in.Apps {
						a, err := s.resolveApp(ctx, item.AppCode)
						if err != nil {
							return nil, err
						}
						grants = append(grants, model.RoleAppGrant{
							AppID:   a.ID,
							AppRole: item.AppRole,
						})
					}
					appsPtr = &grants
				}
				existing, err := s.svc.AdminGetRoleByCode(ctx, in.Code)
				if err == nil && existing != nil {
					return s.svc.AdminUpdateRole(ctx, authCtx.User, existing.ID, service.RoleInput{
						Code:        in.Code,
						Name:        in.Name,
						Description: in.Description,
						Apps:        appsPtr,
					}, ip, auditUA(authCtx))
				}
				if err != nil && !errors.Is(err, repository.ErrNotFound) {
					return nil, err
				}
				return s.svc.AdminCreateRole(ctx, authCtx.User, service.RoleInput{
					Code:        in.Code,
					Name:        in.Name,
					Description: in.Description,
					Apps:        appsPtr,
				}, ip, auditUA(authCtx))
			},
		},
		{
			requiredRole: model.MCPRoleAdmin,
			def: toolDef{
				Name:        "delete_role",
				Description: "[角色: admin] 删除指定轻量角色（权限包），并自动解除其成员与应用的绑定关系。",
				InputSchema: objSchema(map[string]any{
					"role_code": map[string]any{"type": "string", "description": "角色 code 或 UUID"},
				}, "role_code"),
				Annotations: toolAnnotations{DestructiveHint: true},
			},
			handler: func(ctx context.Context, authCtx *model.MCPAuthContext, raw json.RawMessage, ip string) (any, error) {
				var in struct {
					RoleCode string `json:"role_code"`
				}
				if err := json.Unmarshal(raw, &in); err != nil {
					return nil, err
				}
				role, err := s.resolveRole(ctx, in.RoleCode)
				if err != nil {
					return nil, err
				}
				if err := s.svc.AdminDeleteRole(ctx, authCtx.User, role.ID, ip, auditUA(authCtx)); err != nil {
					return nil, err
				}
				return map[string]any{"deleted": true, "role_code": role.Code}, nil
			},
		},
	}

	s.toolMap = make(map[string]toolSpec, len(s.tools))
	for _, t := range s.tools {
		s.toolMap[t.def.Name] = t
	}
}

func (s *Server) resolveUser(ctx context.Context, ref string) (*model.User, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, errors.New("username 不能为空")
	}
	if id, err := uuid.Parse(ref); err == nil {
		u, err := s.svc.AdminGetUserByID(ctx, id)
		if err == nil {
			return u, nil
		}
		if !errors.Is(err, repository.ErrNotFound) {
			return nil, err
		}
	}
	u, err := s.svc.AdminGetUserByUsername(ctx, ref)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("用户 %q 不存在", ref)
		}
		return nil, err
	}
	return u, nil
}

func (s *Server) resolveApp(ctx context.Context, ref string) (*model.App, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, errors.New("app_code 不能为空")
	}
	if id, err := uuid.Parse(ref); err == nil {
		a, err := s.svc.AdminGetAppByID(ctx, id)
		if err == nil {
			return a, nil
		}
		if !errors.Is(err, repository.ErrNotFound) {
			return nil, err
		}
	}
	a, err := s.svc.AdminGetAppByCode(ctx, ref)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("应用 %q 不存在", ref)
		}
		return nil, err
	}
	return a, nil
}

func (s *Server) resolveRole(ctx context.Context, ref string) (*model.RoleDetail, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil, errors.New("role_code 不能为空")
	}
	if id, err := uuid.Parse(ref); err == nil {
		role, err := s.svc.AdminGetRole(ctx, id)
		if err == nil {
			return role, nil
		}
		if !errors.Is(err, repository.ErrNotFound) {
			return nil, err
		}
	}
	role, err := s.svc.AdminGetRoleByCode(ctx, ref)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, fmt.Errorf("角色 %q 不存在", ref)
		}
		return nil, err
	}
	return role, nil
}

func objSchema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}
