ALTER TABLE findings ADD COLUMN IF NOT EXISTS cvss_score DOUBLE PRECISION;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS asvs TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS exploitation_conditions TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS exploitation_results TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS refs TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS remediation TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS reports (
    id               BIGSERIAL PRIMARY KEY,
    title            TEXT NOT NULL,
    scope_kind       TEXT NOT NULL CHECK (scope_kind IN ('task','engagement')),
    task_id          BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    engagement_id    BIGINT REFERENCES engagements(id) ON DELETE SET NULL,
    status           TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','final')),
    target_name      TEXT NOT NULL DEFAULT '',
    client_name      TEXT NOT NULL DEFAULT '',
    tester_name      TEXT NOT NULL DEFAULT '',
    tester_email     TEXT NOT NULL DEFAULT '',
    scope_urls       TEXT NOT NULL DEFAULT '',
    auth_note        TEXT NOT NULL DEFAULT '',
    methodology      TEXT NOT NULL DEFAULT '',
    report_date      DATE,
    planning_text    TEXT NOT NULL DEFAULT '',
    execution_text   TEXT NOT NULL DEFAULT '',
    reporting_text   TEXT NOT NULL DEFAULT '',
    additional_notes TEXT NOT NULL DEFAULT '',
    finding_ids      BIGINT[] NOT NULL DEFAULT '{}',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_reports_task ON reports(task_id) WHERE task_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_reports_engagement ON reports(engagement_id) WHERE engagement_id IS NOT NULL;
DROP TRIGGER IF EXISTS trg_reports_upd ON reports;
CREATE TRIGGER trg_reports_upd BEFORE UPDATE ON reports
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
