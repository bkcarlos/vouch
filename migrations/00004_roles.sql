-- +goose Up
-- +goose StatementBegin

CREATE TABLE roles (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code        VARCHAR(64)  NOT NULL,
    name        VARCHAR(128) NOT NULL,
    description TEXT         NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_roles_code_format CHECK (code ~ '^[a-zA-Z0-9._-]{2,64}$')
);

CREATE UNIQUE INDEX uq_roles_code_lower ON roles (LOWER(code));

CREATE TABLE role_app_grants (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    role_id     UUID        NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    app_id      UUID        NOT NULL REFERENCES apps(id)  ON DELETE CASCADE,
    app_role    VARCHAR(64) NOT NULL DEFAULT 'user',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_role_app_grants UNIQUE (role_id, app_id)
);

CREATE INDEX idx_role_app_grants_role_id ON role_app_grants (role_id);
CREATE INDEX idx_role_app_grants_app_id  ON role_app_grants (app_id);

CREATE TABLE user_roles (
    user_id     UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id     UUID        NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, role_id)
);

CREATE INDEX idx_user_roles_role_id ON user_roles (role_id);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS user_roles;
DROP TABLE IF EXISTS role_app_grants;
DROP TABLE IF EXISTS roles;
-- +goose StatementEnd
