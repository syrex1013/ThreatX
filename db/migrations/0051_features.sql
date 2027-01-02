-- Chain runs, retention rollups, external integrations, OIDC/engagement scope,
-- and prompt/skill evaluation runs.

-- --- OIDC + per-engagement access scoping ---
ALTER TABLE users ADD COLUMN IF NOT EXISTS email TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS oidc_subject TEXT UNIQUE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS engagement_restricted BOOLEAN NOT NULL DEFAULT FALSE;
CREATE TABLE IF NOT EXISTS user_engagements (
    user_id       BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    engagement_id BIGINT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, engagement_id)
);
CREATE INDEX IF NOT EXISTS idx_user_engagements_engagement ON user_engagements(engagement_id);

-- --- Persistent, resumable exploit chain runs ---
CREATE TABLE IF NOT EXISTS chain_runs (
    id              BIGSERIAL PRIMARY KEY,
    task_id         BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    exploration_id  BIGINT NOT NULL DEFAULT 0,
    chain_id        TEXT NOT NULL,
    name            TEXT NOT NULL,
    summary         TEXT NOT NULL DEFAULT '',
    severity        TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'planned'
                    CHECK (status IN ('planned','running','paused','verified','failed','cancelled')),
    current_step    INTEGER NOT NULL DEFAULT 0,
    steps           JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at     TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_chain_runs_task ON chain_runs(task_id, id DESC);

-- --- Usage rollups for retention ---
CREATE TABLE IF NOT EXISTS usage_rollups (
    day           DATE NOT NULL,
    profile_name  TEXT NOT NULL DEFAULT '',
    model         TEXT NOT NULL DEFAULT '',
    calls         BIGINT NOT NULL DEFAULT 0,
    input_tokens  BIGINT NOT NULL DEFAULT 0,
    output_tokens BIGINT NOT NULL DEFAULT 0,
    cache_read    BIGINT NOT NULL DEFAULT 0,
    cache_write   BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (day, profile_name, model)
);

-- --- External issue/tracker integrations and finding links ---
CREATE TABLE IF NOT EXISTS issue_integrations (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    kind       TEXT NOT NULL CHECK (kind IN ('github','jira','slack','generic')),
    config     JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled    BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS finding_external_links (
    id             BIGSERIAL PRIMARY KEY,
    finding_id     BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    integration_id BIGINT NOT NULL REFERENCES issue_integrations(id) ON DELETE CASCADE,
    external_id    TEXT NOT NULL DEFAULT '',
    url            TEXT NOT NULL DEFAULT '',
    state          TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (finding_id, integration_id, external_id)
);

-- --- Prompt/skill evaluation lab runs ---
CREATE TABLE IF NOT EXISTS eval_runs (
    id             BIGSERIAL PRIMARY KEY,
    suite          TEXT NOT NULL,
    name           TEXT NOT NULL DEFAULT '',
    agent_key      TEXT NOT NULL DEFAULT '',
    prompt_version TEXT NOT NULL DEFAULT '',
    model          TEXT NOT NULL DEFAULT '',
    samples        JSONB NOT NULL DEFAULT '[]'::jsonb,
    metrics        JSONB NOT NULL DEFAULT '{}'::jsonb,
    baseline_id    BIGINT REFERENCES eval_runs(id) ON DELETE SET NULL,
    verdict        TEXT NOT NULL DEFAULT 'neutral',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_eval_runs_suite ON eval_runs(suite, id DESC);
