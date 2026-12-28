-- Per-task offensive egress routing plan (Clash/mihomo proxies + SSH jump chain).
-- Secrets live inside the JSONB and are returned redacted by tools/APIs.
CREATE TABLE IF NOT EXISTS task_egress_routes (
    task_id    BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    plan       JSONB NOT NULL DEFAULT '{}',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
