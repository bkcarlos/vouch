-- +goose Up
-- +goose StatementBegin

ALTER TABLE roles
    ADD COLUMN IF NOT EXISTS is_system BOOLEAN NOT NULL DEFAULT FALSE;

INSERT INTO roles (code, name, description, is_system)
VALUES (
    'super_admin',
    '超级管理员',
    '系统内置角色：拥有 Vouch 管理后台全部权限，并默认可访问所有已启用应用（含未来新增应用）及 MCP 管理员权限',
    TRUE
)
ON CONFLICT (LOWER(code)) DO UPDATE
SET is_system = TRUE;

-- Migrate existing super admin users into the built-in super_admin role before dropping the legacy column.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'users' AND column_name = 'is_super_admin'
    ) THEN
        INSERT INTO user_roles (user_id, role_id)
        SELECT u.id, r.id
        FROM users u
        JOIN roles r ON LOWER(r.code) = 'super_admin'
        WHERE u.is_super_admin = TRUE
        ON CONFLICT (user_id, role_id) DO NOTHING;

        ALTER TABLE users DROP COLUMN is_super_admin;
    END IF;
END $$;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_super_admin BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE users u
SET is_super_admin = TRUE
WHERE EXISTS (
    SELECT 1 FROM user_roles ur
    JOIN roles r ON r.id = ur.role_id
    WHERE ur.user_id = u.id AND LOWER(r.code) = 'super_admin'
);

DELETE FROM roles WHERE LOWER(code) = 'super_admin' AND is_system = TRUE;
ALTER TABLE roles DROP COLUMN IF EXISTS is_system;
-- +goose StatementEnd
