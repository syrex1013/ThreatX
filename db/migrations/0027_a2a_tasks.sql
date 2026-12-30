-- A2A (Agent2Agent) task mapping: one row per A2A task id, pointing at the
-- threatx task that executes it. server/a2a.go is the only writer/reader.
CREATE TABLE IF NOT EXISTS a2a_tasks (
    a2a_id        TEXT PRIMARY KEY,
    threatx_task_id TEXT NOT NULL,
    context_id    TEXT NOT NULL DEFAULT '',
    prompt        TEXT NOT NULL DEFAULT '',
    canceled_at   TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_a2a_tasks_context ON a2a_tasks(context_id);
DROP TRIGGER IF EXISTS trg_a2a_tasks_upd ON a2a_tasks;
CREATE TRIGGER trg_a2a_tasks_upd BEFORE UPDATE ON a2a_tasks
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
