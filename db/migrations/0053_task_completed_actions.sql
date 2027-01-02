-- Canonical intent deduplication ledger: one row per (task, dedup_key) for
-- intents that settled done/exhausted, so a re-planned paraphrase or a planner
-- that omits asset_ids cannot re-dispatch already-completed work.
CREATE TABLE IF NOT EXISTS task_completed_actions (
    id               BIGSERIAL PRIMARY KEY,
    task_id          BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    exploration_id   BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    dedup_key        TEXT NOT NULL,
    asset_key        TEXT NOT NULL DEFAULT '',
    action_category  TEXT NOT NULL DEFAULT '',
    intent_id        BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    result_summary   TEXT NOT NULL DEFAULT '',
    completed_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at       TIMESTAMPTZ,
    UNIQUE (task_id, dedup_key)
);
CREATE INDEX IF NOT EXISTS idx_completed_actions_task_time
    ON task_completed_actions(task_id, completed_at DESC);
CREATE INDEX IF NOT EXISTS idx_completed_actions_exp
    ON task_completed_actions(exploration_id, expires_at);
