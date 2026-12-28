-- Offensive capabilities part 2: execution modes, C2 state, proxy bindings,
-- artifact storage, white-box audit jobs and retest recordings. Additive only.

-- Task execution modes: fast CTF, lean, skip-goal, browser capture, stall
-- escalation. One row per task; options is a free-form JSONB config.
CREATE TABLE IF NOT EXISTS task_execution_modes (
    task_id    BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    mode       TEXT NOT NULL DEFAULT '',
    options    JSONB NOT NULL DEFAULT '{}',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Artifacts produced by Mini-Program, APK, FOFA and specialized surfaces.
CREATE TABLE IF NOT EXISTS protocol_artifacts (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    asset_id    BIGINT NOT NULL DEFAULT 0,
    kind        TEXT NOT NULL,
    storage_key TEXT NOT NULL DEFAULT '',
    metadata    JSONB NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_protocol_artifacts_task ON protocol_artifacts(task_id, kind);

-- Per-task proxy bindings for offensive egress routing and browser capture.
CREATE TABLE IF NOT EXISTS task_proxy_bindings (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    proxy_id      TEXT NOT NULL DEFAULT '',
    loopback_addr TEXT NOT NULL DEFAULT '',
    mode          TEXT NOT NULL DEFAULT '',
    jump_host_id  TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_proxy_bindings_task ON task_proxy_bindings(task_id);

-- Native C2: authenticated listeners, registered implants and tasking queue.
CREATE TABLE IF NOT EXISTS c2_listeners (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL DEFAULT 0,
    name       TEXT NOT NULL,
    bind_addr  TEXT NOT NULL,
    mode       TEXT NOT NULL DEFAULT 'direct',
    token_hash TEXT NOT NULL DEFAULT '',
    status     TEXT NOT NULL DEFAULT 'stopped',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS c2_implants (
    id          BIGSERIAL PRIMARY KEY,
    listener_id BIGINT NOT NULL REFERENCES c2_listeners(id) ON DELETE CASCADE,
    task_id     BIGINT NOT NULL DEFAULT 0,
    implant_id  TEXT NOT NULL,
    hostname    TEXT NOT NULL DEFAULT '',
    os          TEXT NOT NULL DEFAULT '',
    arch        TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'new',
    last_seen   TIMESTAMPTZ,
    metadata    JSONB NOT NULL DEFAULT '{}',
    registered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (listener_id, implant_id)
);

CREATE TABLE IF NOT EXISTS c2_tasks (
    id            BIGSERIAL PRIMARY KEY,
    implant_id    TEXT NOT NULL,
    task_id       BIGINT NOT NULL DEFAULT 0,
    command       TEXT NOT NULL,
    args          TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'queued',
    output        TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    dispatched_at TIMESTAMPTZ,
    completed_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_c2_tasks_implant ON c2_tasks(implant_id, status);

-- White-box SAST audit jobs and findings.
CREATE TABLE IF NOT EXISTS audit_jobs (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL DEFAULT 0,
    repo_url    TEXT NOT NULL DEFAULT '',
    commit_sha  TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'pending',
    report_path TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_findings (
    id         BIGSERIAL PRIMARY KEY,
    job_id     BIGINT NOT NULL REFERENCES audit_jobs(id) ON DELETE CASCADE,
    task_id    BIGINT NOT NULL DEFAULT 0,
    file       TEXT NOT NULL DEFAULT '',
    line       INT NOT NULL DEFAULT 0,
    rule       TEXT NOT NULL DEFAULT '',
    severity   TEXT NOT NULL DEFAULT '',
    message    TEXT NOT NULL DEFAULT '',
    dataflow   JSONB NOT NULL DEFAULT '[]',
    confidence TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_audit_findings_job ON audit_findings(job_id);

-- Retest video recordings: failed recordings are discarded (status='discarded')
-- and deleted on disk; only verified successful recordings stay attached.
CREATE TABLE IF NOT EXISTS retest_recordings (
    id         BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL,
    retest_id  BIGINT NOT NULL DEFAULT 0,
    task_id    BIGINT NOT NULL DEFAULT 0,
    status     TEXT NOT NULL DEFAULT 'pending',
    command    TEXT NOT NULL DEFAULT '',
    path       TEXT NOT NULL DEFAULT '',
    hash       TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_retest_recordings_finding ON retest_recordings(finding_id);
