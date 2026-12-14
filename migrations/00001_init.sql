-- +goose Up
-- +goose StatementBegin

CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username        VARCHAR(64)  NOT NULL,
    email           VARCHAR(255) NOT NULL DEFAULT '',
    display_name    VARCHAR(128) NOT NULL DEFAULT '',
    password_hash   TEXT         NOT NULL,
    status          VARCHAR(16)  NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active', 'disabled')),
    is_super_admin  BOOLEAN      NOT NULL DEFAULT FALSE,
    last_login_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_users_username_format CHECK (username ~ '^[a-zA-Z0-9._-]{2,64}$')
);

CREATE UNIQUE INDEX uq_users_username_lower ON users (LOWER(username));
CREATE UNIQUE INDEX uq_users_email_lower    ON users (LOWER(email)) WHERE email <> '';
CREATE INDEX idx_users_status               ON users (status);

CREATE TABLE apps (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code              VARCHAR(64)  NOT NULL,
    name              VARCHAR(128) NOT NULL,
    description       TEXT         NOT NULL DEFAULT '',
    match_host        VARCHAR(255) NOT NULL,
    match_path_prefix VARCHAR(255) NOT NULL DEFAULT '/',
    access_mode       VARCHAR(16)  NOT NULL DEFAULT 'restricted'
                      CHECK (access_mode IN ('restricted', 'authenticated', 'public')),
    default_role      VARCHAR(64)  NOT NULL DEFAULT 'user',
    home_url          VARCHAR(512) NOT NULL DEFAULT '',
    icon_url          VARCHAR(512) NOT NULL DEFAULT '',
    show_in_portal    BOOLEAN      NOT NULL DEFAULT TRUE,
    enabled           BOOLEAN      NOT NULL DEFAULT TRUE,
    sort_order        INT          NOT NULL DEFAULT 100,
    created_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_apps_code UNIQUE (code),
    CONSTRAINT uq_apps_match_rule UNIQUE (match_host, match_path_prefix),
    CONSTRAINT chk_apps_path_prefix CHECK (match_path_prefix LIKE '/%')
);

CREATE INDEX idx_apps_enabled_host ON apps (enabled, match_host);

CREATE TABLE user_app_grants (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    app_id      UUID        NOT NULL REFERENCES apps(id)  ON DELETE CASCADE,
    role        VARCHAR(64) NOT NULL DEFAULT 'user',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_user_app_grants UNIQUE (user_id, app_id)
);

CREATE INDEX idx_user_app_grants_app_id  ON user_app_grants (app_id);
CREATE INDEX idx_user_app_grants_user_id ON user_app_grants (user_id);

CREATE TABLE sessions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash      CHAR(64)    NOT NULL,
    user_id         UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip_address      INET,
    user_agent      TEXT        NOT NULL DEFAULT '',
    expires_at      TIMESTAMPTZ NOT NULL,
    last_active_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_sessions_token_hash UNIQUE (token_hash)
);

CREATE INDEX idx_sessions_user_active ON sessions (user_id, expires_at) WHERE revoked_at IS NULL;
CREATE INDEX idx_sessions_expires_at  ON sessions (expires_at);

CREATE TABLE audit_logs (
    id              BIGSERIAL PRIMARY KEY,
    actor_id        UUID        REFERENCES users(id) ON DELETE SET NULL,
    actor_username  VARCHAR(64) NOT NULL DEFAULT '',
    action          VARCHAR(64) NOT NULL,
    target_type     VARCHAR(32) NOT NULL DEFAULT '',
    target_id       VARCHAR(64) NOT NULL DEFAULT '',
    ip_address      INET,
    user_agent      TEXT        NOT NULL DEFAULT '',
    metadata        JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_logs_created_at ON audit_logs (created_at DESC);
CREATE INDEX idx_audit_logs_actor_id   ON audit_logs (actor_id, created_at DESC);
CREATE INDEX idx_audit_logs_action     ON audit_logs (action, created_at DESC);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS user_app_grants;
DROP TABLE IF EXISTS apps;
DROP TABLE IF EXISTS users;
-- +goose StatementEnd
