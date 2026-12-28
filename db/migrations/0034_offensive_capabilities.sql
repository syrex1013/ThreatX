-- Offensive capability state: per-host pivot map, execution modes, dead-end
-- memory, target cooldowns and the nine-domain coverage matrix. Additive only;
-- existing tables and migrations are untouched.

-- Per-host attack state pivot map (PLAN.md §Post-Exploitation). One row per
-- (task, host), never evicted: the row is an upserted summary and every change
-- appends an immutable event so the history survives compaction.
CREATE TABLE IF NOT EXISTS attack_states (
    task_id         BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    host            TEXT NOT NULL,
    proven_accesses JSONB NOT NULL DEFAULT '[]',
    accounts        JSONB NOT NULL DEFAULT '[]',
    services        JSONB NOT NULL DEFAULT '[]',
    pivots          JSONB NOT NULL DEFAULT '[]',
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, host)
);

CREATE TABLE IF NOT EXISTS attack_state_events (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    host       TEXT NOT NULL,
    kind       TEXT NOT NULL,
    payload    JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_attack_state_events_task_host ON attack_state_events(task_id, host, id);

-- Dead-end angle memory: failed approaches injected into later prompts.
CREATE TABLE IF NOT EXISTS failed_angles (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    worker     TEXT NOT NULL DEFAULT '',
    host       TEXT NOT NULL DEFAULT '',
    angle      TEXT NOT NULL,
    reason     TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_failed_angles_task ON failed_angles(task_id, created_at DESC);

-- Target cooldowns: WAF bans and login lockouts pause active targeting.
CREATE TABLE IF NOT EXISTS target_cooldowns (
    task_id             BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    target              TEXT NOT NULL,
    kind                TEXT NOT NULL CHECK (kind IN ('waf_ban', 'login_lockout')),
    until_at            TIMESTAMPTZ NOT NULL,
    reason              TEXT NOT NULL DEFAULT '',
    consecutive_failures INT NOT NULL DEFAULT 0,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, target, kind)
);

-- Task-scoped OOB callback correlation: one row per issued callback token.
-- The token is unguessable; a hit correlates by token and request hash and
-- records what called back without treating the callback alone as proof.
CREATE TABLE IF NOT EXISTS oob_callbacks (
    id                    BIGSERIAL PRIMARY KEY,
    task_id               BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    token                 TEXT NOT NULL,
    protocol              TEXT NOT NULL DEFAULT 'http',
    request_hash          TEXT NOT NULL DEFAULT '',
    response_hash         TEXT NOT NULL DEFAULT '',
    hit_count             INT NOT NULL DEFAULT 0,
    correlated_finding_id BIGINT REFERENCES findings(id) ON DELETE SET NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at            TIMESTAMPTZ NOT NULL,
    UNIQUE (task_id, token)
);

-- Nine-domain coverage matrix: free-text facts/findings mapped onto the
-- configured vulnerability domains per asset.
CREATE TABLE IF NOT EXISTS coverage_domains (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    asset_id    BIGINT NOT NULL DEFAULT 0,
    domain      TEXT NOT NULL,
    facts       JSONB NOT NULL DEFAULT '[]',
    evidence    JSONB NOT NULL DEFAULT '[]',
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, asset_id, domain)
);
