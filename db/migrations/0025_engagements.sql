CREATE TABLE IF NOT EXISTS engagements (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','archived')),
    starts_on   DATE,
    ends_on     DATE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_engagements_upd ON engagements;
CREATE TRIGGER trg_engagements_upd BEFORE UPDATE ON engagements
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS engagement_companies (
    engagement_id BIGINT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    company_id    BIGINT NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (engagement_id, company_id)
);
CREATE INDEX IF NOT EXISTS idx_engagement_companies_company ON engagement_companies(company_id);

ALTER TABLE tasks ADD COLUMN IF NOT EXISTS engagement_id BIGINT REFERENCES engagements(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_tasks_engagement ON tasks(engagement_id) WHERE engagement_id IS NOT NULL;
