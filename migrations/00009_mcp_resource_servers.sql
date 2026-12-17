-- +goose Up
-- +goose StatementBegin

-- External MCP / OAuth 2.1 Protected Resource Server support (RFC 9728 / RFC 8707 / RFC 9068).
ALTER TABLE apps
    ADD COLUMN IF NOT EXISTS resource_uri          VARCHAR(512) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS resource_scopes       TEXT[]       NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS resource_skip_consent BOOLEAN      NOT NULL DEFAULT TRUE;

CREATE UNIQUE INDEX IF NOT EXISTS uq_apps_resource_uri
    ON apps (resource_uri)
    WHERE resource_uri <> '';

-- Bind refresh tokens and JWT access tokens to the RFC 8707 resource indicator.
ALTER TABLE oauth_refresh_tokens
    ADD COLUMN IF NOT EXISTS resource TEXT NOT NULL DEFAULT '';

ALTER TABLE oidc_access_tokens
    ADD COLUMN IF NOT EXISTS resource TEXT NOT NULL DEFAULT '';

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

ALTER TABLE oidc_access_tokens
    DROP COLUMN IF EXISTS resource;

ALTER TABLE oauth_refresh_tokens
    DROP COLUMN IF EXISTS resource;

DROP INDEX IF EXISTS uq_apps_resource_uri;

ALTER TABLE apps
    DROP COLUMN IF EXISTS resource_skip_consent,
    DROP COLUMN IF EXISTS resource_scopes,
    DROP COLUMN IF EXISTS resource_uri;

-- +goose StatementEnd
