-- +goose Up
-- +goose StatementBegin

CREATE TABLE oauth_clients (
    client_id                  VARCHAR(64)  PRIMARY KEY,
    client_name                VARCHAR(255) NOT NULL DEFAULT '',
    redirect_uris              TEXT[]       NOT NULL,
    token_endpoint_auth_method VARCHAR(32)  NOT NULL DEFAULT 'none',
    created_at                 TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE oauth_codes (
    id                    UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    code_hash             CHAR(64)     NOT NULL UNIQUE,
    client_id             VARCHAR(64)  NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    user_id               UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    redirect_uri          TEXT         NOT NULL,
    code_challenge        VARCHAR(128) NOT NULL,
    code_challenge_method VARCHAR(16)  NOT NULL DEFAULT 'S256',
    max_role              VARCHAR(32)  NOT NULL CHECK (max_role IN ('auditor', 'operator', 'admin')),
    resource              TEXT         NOT NULL DEFAULT '',
    expires_at            TIMESTAMPTZ  NOT NULL,
    used_at               TIMESTAMPTZ,
    created_at            TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_oauth_codes_expires_at ON oauth_codes (expires_at);

CREATE TABLE oauth_refresh_tokens (
    id          UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash  CHAR(64)     NOT NULL UNIQUE,
    client_id   VARCHAR(64)  NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    user_id     UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    max_role    VARCHAR(32)  NOT NULL CHECK (max_role IN ('auditor', 'operator', 'admin')),
    expires_at  TIMESTAMPTZ  NOT NULL,
    revoked_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_oauth_refresh_user_active ON oauth_refresh_tokens (user_id, expires_at) WHERE revoked_at IS NULL;
CREATE INDEX idx_oauth_refresh_expires_at  ON oauth_refresh_tokens (expires_at);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS oauth_refresh_tokens;
DROP TABLE IF EXISTS oauth_codes;
DROP TABLE IF EXISTS oauth_clients;
-- +goose StatementEnd
