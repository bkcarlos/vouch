-- +goose Up
-- +goose StatementBegin

CREATE TABLE oidc_signing_keys (
    id              UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    kid             VARCHAR(64) NOT NULL UNIQUE,
    algorithm       VARCHAR(16) NOT NULL DEFAULT 'RS256',
    private_key_pem TEXT        NOT NULL,
    public_key_pem  TEXT        NOT NULL,
    is_active       BOOLEAN     NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_oidc_signing_keys_active ON oidc_signing_keys (is_active, created_at DESC);

-- Allow pure-OIDC apps without a Forward Auth match_host by using a partial unique index.
ALTER TABLE apps DROP CONSTRAINT IF EXISTS uq_apps_match_rule;
CREATE UNIQUE INDEX uq_apps_match_rule ON apps (match_host, match_path_prefix) WHERE match_host <> '';

ALTER TABLE oauth_clients
    ADD COLUMN IF NOT EXISTS client_type               VARCHAR(16) NOT NULL DEFAULT 'mcp'
        CHECK (client_type IN ('mcp', 'oidc')),
    ADD COLUMN IF NOT EXISTS client_secret_hash        CHAR(64)    NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS client_secret_prefix      VARCHAR(24) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS app_id                    UUID        REFERENCES apps(id) ON DELETE CASCADE,
    ADD COLUMN IF NOT EXISTS post_logout_redirect_uris TEXT[]      NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS allowed_scopes            TEXT[]      NOT NULL DEFAULT ARRAY['openid', 'profile', 'email', 'roles', 'groups', 'offline_access'],
    ADD COLUMN IF NOT EXISTS grant_types               TEXT[]      NOT NULL DEFAULT ARRAY['authorization_code', 'refresh_token'],
    ADD COLUMN IF NOT EXISTS require_pkce              BOOLEAN     NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS skip_consent              BOOLEAN     NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS enabled                   BOOLEAN     NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS id_token_ttl_seconds      INT         NOT NULL DEFAULT 3600,
    ADD COLUMN IF NOT EXISTS access_token_ttl_seconds  INT         NOT NULL DEFAULT 3600,
    ADD COLUMN IF NOT EXISTS refresh_token_ttl_seconds INT         NOT NULL DEFAULT 2592000,
    ADD COLUMN IF NOT EXISTS updated_at                TIMESTAMPTZ NOT NULL DEFAULT NOW();

CREATE INDEX idx_oauth_clients_type_created ON oauth_clients (client_type, created_at DESC);
CREATE UNIQUE INDEX uq_oauth_clients_oidc_app ON oauth_clients (app_id) WHERE client_type = 'oidc' AND app_id IS NOT NULL;

ALTER TABLE oauth_codes
    DROP CONSTRAINT IF EXISTS oauth_codes_max_role_check;
ALTER TABLE oauth_codes
    ALTER COLUMN max_role SET DEFAULT '',
    ALTER COLUMN code_challenge SET DEFAULT '',
    ALTER COLUMN code_challenge_method SET DEFAULT '',
    ADD COLUMN IF NOT EXISTS scope     TEXT         NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS nonce     VARCHAR(255) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS auth_time TIMESTAMPTZ  NOT NULL DEFAULT NOW();

ALTER TABLE oauth_refresh_tokens
    DROP CONSTRAINT IF EXISTS oauth_refresh_tokens_max_role_check;
ALTER TABLE oauth_refresh_tokens
    ALTER COLUMN max_role SET DEFAULT '',
    ADD COLUMN IF NOT EXISTS scope     TEXT        NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS auth_time TIMESTAMPTZ NOT NULL DEFAULT NOW();

CREATE TABLE oidc_access_tokens (
    id          UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash  CHAR(64)    NOT NULL UNIQUE,
    client_id   VARCHAR(64) NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    user_id     UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scope       TEXT        NOT NULL DEFAULT '',
    expires_at  TIMESTAMPTZ NOT NULL,
    revoked_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_oidc_access_tokens_user_active ON oidc_access_tokens (user_id, expires_at) WHERE revoked_at IS NULL;
CREATE INDEX idx_oidc_access_tokens_expires_at  ON oidc_access_tokens (expires_at);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS oidc_access_tokens;
DROP TABLE IF EXISTS oidc_signing_keys;

ALTER TABLE oauth_refresh_tokens
    DROP COLUMN IF EXISTS auth_time,
    DROP COLUMN IF EXISTS scope;

ALTER TABLE oauth_codes
    DROP COLUMN IF EXISTS auth_time,
    DROP COLUMN IF EXISTS nonce,
    DROP COLUMN IF EXISTS scope;

DROP INDEX IF EXISTS uq_oauth_clients_oidc_app;
DROP INDEX IF EXISTS idx_oauth_clients_type_created;

ALTER TABLE oauth_clients
    DROP COLUMN IF EXISTS updated_at,
    DROP COLUMN IF EXISTS refresh_token_ttl_seconds,
    DROP COLUMN IF EXISTS access_token_ttl_seconds,
    DROP COLUMN IF EXISTS id_token_ttl_seconds,
    DROP COLUMN IF EXISTS enabled,
    DROP COLUMN IF EXISTS skip_consent,
    DROP COLUMN IF EXISTS require_pkce,
    DROP COLUMN IF EXISTS grant_types,
    DROP COLUMN IF EXISTS allowed_scopes,
    DROP COLUMN IF EXISTS post_logout_redirect_uris,
    DROP COLUMN IF EXISTS app_id,
    DROP COLUMN IF EXISTS client_secret_prefix,
    DROP COLUMN IF EXISTS client_secret_hash,
    DROP COLUMN IF EXISTS client_type;

DROP INDEX IF EXISTS uq_apps_match_rule;
ALTER TABLE apps ADD CONSTRAINT uq_apps_match_rule UNIQUE (match_host, match_path_prefix);
-- +goose StatementEnd
