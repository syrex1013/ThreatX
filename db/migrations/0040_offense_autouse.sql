-- Offense autouse state: dead-host cache, route catalog, auth matrix,
-- shared host pacing, OAST correlation, and cross-task indicators.
-- Additive only. Existing tables stay untouched.

CREATE TABLE IF NOT EXISTS task_dead_hosts (
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    host       TEXT NOT NULL,
    reason     TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, host)
);

CREATE TABLE IF NOT EXISTS route_catalog (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    method      TEXT NOT NULL DEFAULT 'GET',
    url         TEXT NOT NULL,
    protocol    TEXT NOT NULL DEFAULT 'http',
    operation   TEXT NOT NULL DEFAULT '',
    source      TEXT NOT NULL DEFAULT '',
    confidence  TEXT NOT NULL DEFAULT 'heuristic',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, method, url, operation)
);
CREATE INDEX IF NOT EXISTS idx_route_catalog_task ON route_catalog(task_id, id);

CREATE TABLE IF NOT EXISTS task_auth_roles (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    label      TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, label)
);

CREATE TABLE IF NOT EXISTS task_auth_sessions (
    id           BIGSERIAL PRIMARY KEY,
    task_id      BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    role_id      BIGINT NOT NULL REFERENCES task_auth_roles(id) ON DELETE CASCADE,
    cookie_hash  TEXT NOT NULL DEFAULT '',
    header_names TEXT NOT NULL DEFAULT '',
    note         TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS task_auth_checks (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    role_label  TEXT NOT NULL,
    method      TEXT NOT NULL DEFAULT 'GET',
    url         TEXT NOT NULL,
    status      INT NOT NULL DEFAULT 0,
    outcome     TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_auth_checks_task ON task_auth_checks(task_id, id DESC);

CREATE TABLE IF NOT EXISTS host_rate_policy (
    task_id         BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    host            TEXT NOT NULL,
    min_interval_ms INT NOT NULL DEFAULT 0,
    cooldown_until  TIMESTAMPTZ,
    challenges      INT NOT NULL DEFAULT 0,
    browser_required BOOLEAN NOT NULL DEFAULT false,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, host)
);

ALTER TABLE oob_callbacks ADD COLUMN IF NOT EXISTS intent_id BIGINT;
ALTER TABLE oob_callbacks ADD COLUMN IF NOT EXISTS finding_id BIGINT;
ALTER TABLE oob_callbacks ADD COLUMN IF NOT EXISTS traffic_id TEXT NOT NULL DEFAULT '';
ALTER TABLE oob_callbacks ADD COLUMN IF NOT EXISTS provider TEXT NOT NULL DEFAULT 'local';

CREATE TABLE IF NOT EXISTS engagement_indicators (
    id            BIGSERIAL PRIMARY KEY,
    engagement_id BIGINT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    kind          TEXT NOT NULL,
    value_hash    TEXT NOT NULL,
    masked        TEXT NOT NULL DEFAULT '',
    task_id       BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    finding_id    BIGINT REFERENCES findings(id) ON DELETE CASCADE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (engagement_id, kind, value_hash, task_id, finding_id)
);
CREATE INDEX IF NOT EXISTS idx_engagement_indicators_lookup
    ON engagement_indicators(engagement_id, kind, value_hash);
