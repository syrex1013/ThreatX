-- Auto-refreshing auth sessions of the capture proxy. Global operator
-- configuration: the table is not part of a task archive.
--
-- refresh is sealed at rest by db/secrets.go (one JSON secret column) because
-- the operator's Playwright/HTTP refresh script may carry login credentials.
-- statuses is the JSON array of response codes counted as auth failures.
--
-- A session is always created disabled (enabled = false).
CREATE TABLE IF NOT EXISTS traffic_auth_sessions (
    id               BIGSERIAL PRIMARY KEY,
    name             TEXT NOT NULL,
    enabled          BOOLEAN NOT NULL DEFAULT false,
    host             TEXT NOT NULL,
    statuses         JSONB NOT NULL DEFAULT '[401,403]'::jsonb,
    window_seconds   INTEGER NOT NULL DEFAULT 60,
    threshold        INTEGER NOT NULL DEFAULT 5,
    cooldown_seconds INTEGER NOT NULL DEFAULT 60,
    timeout_seconds  INTEGER NOT NULL DEFAULT 120,
    refresh          JSONB NOT NULL DEFAULT '{}'::jsonb,
    note             TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
DROP TRIGGER IF EXISTS trg_traffic_auth_sessions_upd ON traffic_auth_sessions;
CREATE TRIGGER trg_traffic_auth_sessions_upd BEFORE UPDATE ON traffic_auth_sessions
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
