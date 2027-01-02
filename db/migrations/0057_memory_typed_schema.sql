-- Typed semantic memory schema (additive, backwards-compatible defaults).
ALTER TABLE memory_entries ADD COLUMN IF NOT EXISTS scope TEXT NOT NULL DEFAULT 'task';
ALTER TABLE memory_entries ADD COLUMN IF NOT EXISTS entity_type TEXT NOT NULL DEFAULT 'note';
ALTER TABLE memory_entries ADD COLUMN IF NOT EXISTS host TEXT NOT NULL DEFAULT '';
ALTER TABLE memory_entries ADD COLUMN IF NOT EXISTS entity_key TEXT NOT NULL DEFAULT '';
ALTER TABLE memory_entries ADD COLUMN IF NOT EXISTS structured_data JSONB NOT NULL DEFAULT '{}'::jsonb;
ALTER TABLE memory_entries ADD COLUMN IF NOT EXISTS provenance TEXT NOT NULL DEFAULT 'verified_tool';
ALTER TABLE memory_entries ADD COLUMN IF NOT EXISTS traffic_ref TEXT NOT NULL DEFAULT '';
ALTER TABLE memory_entries ADD COLUMN IF NOT EXISTS confidence REAL NOT NULL DEFAULT 0.5;
ALTER TABLE memory_entries ADD COLUMN IF NOT EXISTS hit_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE memory_entries ADD COLUMN IF NOT EXISTS last_recalled_at TIMESTAMPTZ;
ALTER TABLE memory_entries ADD COLUMN IF NOT EXISTS conflict_status TEXT NOT NULL DEFAULT 'none';
CREATE INDEX IF NOT EXISTS idx_memory_entries_conflict
    ON memory_entries(conflict_status, scope, host, entity_type, entity_key);
CREATE INDEX IF NOT EXISTS idx_memory_entries_identity
    ON memory_entries(scope, host, entity_type, entity_key);
CREATE INDEX IF NOT EXISTS idx_memory_entries_scope ON memory_entries(scope);
