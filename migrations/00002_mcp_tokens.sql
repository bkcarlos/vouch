-- +goose Up
-- +goose StatementBegin

CREATE TABLE mcp_tokens (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash    CHAR(64)     NOT NULL,
    token_prefix  VARCHAR(24)  NOT NULL,
    user_id       UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name          VARCHAR(128) NOT NULL DEFAULT '',
    max_role      VARCHAR(32)  NOT NULL DEFAULT 'auditor'
                  CHECK (max_role IN ('auditor', 'operator', 'admin')),
    ip_address    INET,
    user_agent    TEXT         NOT NULL DEFAULT '',
    expires_at    TIMESTAMPTZ  NOT NULL,
    last_used_at  TIMESTAMPTZ,
    revoked_at    TIMESTAMPTZ,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_mcp_tokens_hash UNIQUE (token_hash)
);

CREATE INDEX idx_mcp_tokens_user_active ON mcp_tokens (user_id, expires_at) WHERE revoked_at IS NULL;
CREATE INDEX idx_mcp_tokens_expires_at  ON mcp_tokens (expires_at);

-- Built-in system app governing MCP capability access via standard user_app_grants.
-- Assign role: 'auditor' (read-only), 'operator' (analysis + containment/grants), or 'admin' (full).
INSERT INTO apps (
    code, name, description, match_host, match_path_prefix,
    access_mode, default_role, home_url, show_in_portal, enabled, sort_order
)
VALUES (
    'vouch-mcp',
    'Vouch MCP 能力',
    '内置权限应用：控制用户是否可登录换取 MCP Token 并调用异常分析与管理能力（角色支持 auditor / operator / admin）',
    'vouch-mcp.internal',
    '/mcp',
    'restricted',
    'auditor',
    '',
    FALSE,
    TRUE,
    999
)
ON CONFLICT (code) DO NOTHING;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS mcp_tokens;
DELETE FROM apps WHERE code = 'vouch-mcp';
-- +goose StatementEnd
