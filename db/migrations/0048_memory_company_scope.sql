-- Cross-task memory: memory_entries gains an optional company_id scope so a
-- confirmed reusable memory (dead end, working bypass, credential shape, target
-- quirk) can be shared across every task of the same company instead of living
-- only in the exploration that discovered it. Rows written before this migration
-- keep company_id IS NULL (exploration-scoped only, unchanged behaviour).
-- Company-scoped rows have no owning exploration, so exploration_id becomes
-- nullable and a partial unique index dedups (company, category, content).
ALTER TABLE memory_entries
    ALTER COLUMN exploration_id DROP NOT NULL;
ALTER TABLE memory_entries
    ADD COLUMN IF NOT EXISTS company_id BIGINT REFERENCES companies(id) ON DELETE CASCADE;

CREATE INDEX IF NOT EXISTS idx_memory_entries_company
    ON memory_entries(company_id, kind, status) WHERE company_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_memory_entries_company_dedup
    ON memory_entries(company_id, category, content_hash) WHERE company_id IS NOT NULL;
