-- +goose Up
-- +goose StatementBegin

-- grant_id links every token issued from the same authorization grant (authorization code + all
-- rotated refresh tokens) so that code replay / refresh token reuse / refresh token revocation
-- can revoke the whole token family (RFC 6749 4.1.2, RFC 7009 2.1, RFC 9700 4.14).
ALTER TABLE oidc_access_tokens   ADD COLUMN IF NOT EXISTS grant_id UUID;
ALTER TABLE oauth_refresh_tokens ADD COLUMN IF NOT EXISTS grant_id UUID;
ALTER TABLE mcp_tokens           ADD COLUMN IF NOT EXISTS grant_id UUID;

CREATE INDEX IF NOT EXISTS idx_oidc_access_tokens_grant   ON oidc_access_tokens (grant_id)   WHERE grant_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_oauth_refresh_tokens_grant ON oauth_refresh_tokens (grant_id) WHERE grant_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_mcp_tokens_grant           ON mcp_tokens (grant_id)           WHERE grant_id IS NOT NULL;

-- Legacy refresh tokens become their own grant family.
UPDATE oauth_refresh_tokens SET grant_id = id WHERE grant_id IS NULL;

-- Track when a signing key was retired from the JWKS.
ALTER TABLE oidc_signing_keys ADD COLUMN IF NOT EXISTS retired_at TIMESTAMPTZ;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE oidc_signing_keys DROP COLUMN IF EXISTS retired_at;

DROP INDEX IF EXISTS idx_mcp_tokens_grant;
DROP INDEX IF EXISTS idx_oauth_refresh_tokens_grant;
DROP INDEX IF EXISTS idx_oidc_access_tokens_grant;

ALTER TABLE mcp_tokens           DROP COLUMN IF EXISTS grant_id;
ALTER TABLE oauth_refresh_tokens DROP COLUMN IF EXISTS grant_id;
ALTER TABLE oidc_access_tokens   DROP COLUMN IF EXISTS grant_id;
-- +goose StatementEnd
