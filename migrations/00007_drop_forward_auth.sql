-- +goose Up
-- +goose StatementBegin

DROP INDEX IF EXISTS idx_apps_enabled_host;
DROP INDEX IF EXISTS uq_apps_match_rule;

ALTER TABLE apps
    DROP CONSTRAINT IF EXISTS uq_apps_match_rule,
    DROP CONSTRAINT IF EXISTS chk_apps_path_prefix,
    DROP COLUMN IF EXISTS match_host,
    DROP COLUMN IF EXISTS match_path_prefix;

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin

ALTER TABLE apps
    ADD COLUMN IF NOT EXISTS match_host        VARCHAR(255) NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS match_path_prefix VARCHAR(255) NOT NULL DEFAULT '/';

CREATE UNIQUE INDEX uq_apps_match_rule ON apps (match_host, match_path_prefix) WHERE match_host <> '';
CREATE INDEX idx_apps_enabled_host ON apps (enabled, match_host);

-- +goose StatementEnd
