package model

import "strings"

// AppRoleRank returns a deterministic priority weight for common downstream X-User-Role values.
// Higher values take precedence when a user inherits multiple roles for the same app.
func AppRoleRank(role string) int {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "super_admin", "superadmin", "owner":
		return 50
	case "admin":
		return 40
	case "operator", "ops", "maintainer", "manager":
		return 30
	case "editor", "writer", "contributor":
		return 25
	case "user", "member":
		return 20
	case "auditor", "viewer", "readonly", "read", "guest":
		return 10
	case "":
		return 0
	default:
		return 15
	}
}

// PickHighestAppRole deterministically selects the highest-privilege role from a set of
// role-inherited app_role strings. Ties break lexicographically so results stay stable.
func PickHighestAppRole(roles []string) string {
	best := ""
	bestRank := 0
	for _, raw := range roles {
		r := strings.TrimSpace(raw)
		if r == "" {
			continue
		}
		rank := AppRoleRank(r)
		if best == "" || rank > bestRank || (rank == bestRank && strings.ToLower(r) < strings.ToLower(best)) {
			best = r
			bestRank = rank
		}
	}
	return best
}
