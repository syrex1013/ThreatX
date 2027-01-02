-- RAM-only SessionVault metadata. Raw cookies/headers live in process memory only;
-- this table stores just role/origin/names/timestamps/status for observability.
ALTER TABLE task_auth_sessions ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT '';
ALTER TABLE task_auth_sessions ADD COLUMN IF NOT EXISTS origin TEXT NOT NULL DEFAULT '';
ALTER TABLE task_auth_sessions ADD COLUMN IF NOT EXISTS cookie_names TEXT NOT NULL DEFAULT '';
ALTER TABLE task_auth_sessions ADD COLUMN IF NOT EXISTS synced_at TIMESTAMPTZ;
ALTER TABLE task_auth_sessions ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
ALTER TABLE task_auth_sessions ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active';
CREATE UNIQUE INDEX IF NOT EXISTS uq_task_auth_sessions_role
    ON task_auth_sessions(task_id, role) WHERE role <> '';
