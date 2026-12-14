package model

import "testing"

func TestPickHighestAppRole(t *testing.T) {
	cases := []struct {
		name  string
		roles []string
		want  string
	}{
		{name: "empty", roles: nil, want: ""},
		{name: "only blanks", roles: []string{"", "   "}, want: ""},
		{name: "single role", roles: []string{"viewer"}, want: "viewer"},
		{name: "admin beats user and viewer", roles: []string{"viewer", "user", "admin"}, want: "admin"},
		{name: "editor beats user", roles: []string{"user", "editor"}, want: "editor"},
		{name: "operator beats editor", roles: []string{"editor", "operator"}, want: "operator"},
		{name: "super_admin beats admin", roles: []string{"admin", "super_admin"}, want: "super_admin"},
		{name: "custom beats viewer", roles: []string{"viewer", "custom_role"}, want: "custom_role"},
		{name: "user beats custom", roles: []string{"custom_role", "user"}, want: "user"},
		{name: "tie breaks deterministically", roles: []string{"zeta", "alpha"}, want: "alpha"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := PickHighestAppRole(tc.roles); got != tc.want {
				t.Fatalf("PickHighestAppRole(%v) = %q, want %q", tc.roles, got, tc.want)
			}
		})
	}
}

func TestUserHasRoleAndSuperAdmin(t *testing.T) {
	var nilUser *User
	if nilUser.IsSuperAdmin() || nilUser.HasRole("family") {
		t.Fatalf("nil user should not hold any role")
	}

	regular := &User{
		Username: "alice",
		Roles:    []RoleSummary{{Code: "family", Name: "家庭成员"}},
	}
	if regular.IsSuperAdmin() {
		t.Fatalf("regular user should not be super admin")
	}
	if !regular.HasRole("FAMILY") {
		t.Fatalf("HasRole should match case-insensitively")
	}

	admin := &User{
		Username: "root",
		Roles:    []RoleSummary{{Code: SystemRoleSuperAdmin, Name: "超级管理员", IsSystem: true}},
	}
	if !admin.IsSuperAdmin() {
		t.Fatalf("user with super_admin role should be super admin")
	}
}
