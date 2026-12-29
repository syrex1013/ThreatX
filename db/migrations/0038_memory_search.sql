-- Agent memory layer: hybrid lexical/fuzzy/vector recall over exploration
-- nodes, activity, and a deduplicated episodic/semantic memory store.
-- Additive only: new table + indexes + optional extensions. Safe on existing data.

CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- pgvector is optional: enable it only when the server ships the extension,
-- so deployments without it keep working (recall degrades to FTS + trigram).
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'vector') THEN
        CREATE EXTENSION IF NOT EXISTS vector;
    END IF;
END $$;

-- memory_entries: deduplicated durable memory scoped to one exploration.
-- kind separates short-lived run context (episodic, TTL via expires_at) from
-- confirmed reusable knowledge (semantic). content_hash dedups re-observation;
-- supersedes_id links a corrected entry to the one it replaces.
CREATE TABLE IF NOT EXISTS memory_entries (
    id                BIGSERIAL PRIMARY KEY,
    exploration_id    BIGINT NOT NULL REFERENCES explorations(id) ON DELETE CASCADE,
    kind              TEXT NOT NULL CHECK (kind IN ('episodic', 'semantic')),
    category          TEXT NOT NULL DEFAULT 'note',
    title             TEXT NOT NULL DEFAULT '',
    content           TEXT NOT NULL,
    content_hash      TEXT NOT NULL,
    source_node_id    BIGINT,
    source_activity_id BIGINT,
    metadata          JSONB NOT NULL DEFAULT '{}',
    status            TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'superseded', 'expired')),
    supersedes_id     BIGINT REFERENCES memory_entries(id) ON DELETE SET NULL,
    expires_at        TIMESTAMPTZ,
    refs              INTEGER NOT NULL DEFAULT 1,
    last_seen_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    search            tsvector GENERATED ALWAYS AS (
        to_tsvector('english',
            coalesce(title, '') || ' ' || coalesce(content, ''))
    ) STORED
);

-- One active row per (exploration, category, content): re-observing the same
-- memory refreshes refs/last_seen instead of duplicating.
CREATE UNIQUE INDEX IF NOT EXISTS uq_memory_entries_dedup
    ON memory_entries(exploration_id, category, content_hash);
CREATE INDEX IF NOT EXISTS idx_memory_entries_exp_kind
    ON memory_entries(exploration_id, kind, status);
CREATE INDEX IF NOT EXISTS idx_memory_entries_fts
    ON memory_entries USING GIN (search);
CREATE INDEX IF NOT EXISTS idx_memory_entries_trgm
    ON memory_entries USING GIN ((title || ' ' || content) gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_memory_entries_expiry
    ON memory_entries(expires_at) WHERE expires_at IS NOT NULL;

-- Embedding column exists only when pgvector is available.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector') THEN
        EXECUTE 'ALTER TABLE memory_entries ADD COLUMN IF NOT EXISTS embedding vector';
        EXECUTE 'CREATE INDEX IF NOT EXISTS idx_memory_entries_embedding ON memory_entries USING hnsw (embedding vector_cosine_ops)';
    END IF;
END $$;

-- Hybrid-search indexes over the existing knowledge sources. Expression GIN
-- indexes (not stored columns) keep this migration cheap: no table rewrite.
-- Facts/findings/hints/digests carry their text in payload->>'summary' plus a
-- few longer fields depending on kind.
CREATE INDEX IF NOT EXISTS idx_expnodes_fts_memory
    ON exploration_nodes USING GIN (
        to_tsvector('english',
            coalesce(payload->>'summary', '') || ' ' ||
            coalesce(payload->>'detail', '') || ' ' ||
            coalesce(payload->>'body', '') || ' ' ||
            coalesce(payload->>'description', '') || ' ' ||
            coalesce(payload->>'checkpoint', '') || ' ' ||
            coalesce(payload->>'evidence', '') || ' ' ||
            coalesce(payload->>'text', ''))
    )
    WHERE kind IN ('fact', 'finding', 'hint', 'digest') AND delete_reason IS NULL AND state <> 'dismissed';

CREATE INDEX IF NOT EXISTS idx_expnodes_trgm_memory
    ON exploration_nodes USING GIN (
        (coalesce(payload->>'summary', '') || ' ' || coalesce(payload->>'detail', '')) gin_trgm_ops
    )
    WHERE kind IN ('fact', 'finding', 'hint', 'digest') AND delete_reason IS NULL AND state <> 'dismissed';

CREATE INDEX IF NOT EXISTS idx_activity_fts_memory
    ON activity USING GIN (
        to_tsvector('english',
            coalesce(summary, '') || ' ' || coalesce(detail, ''))
    )
    WHERE kind IN ('thinking', 'result', 'text', 'tool_result');

CREATE INDEX IF NOT EXISTS idx_activity_trgm_memory
    ON activity USING GIN (
        (coalesce(summary, '') || ' ' || coalesce(detail, '')) gin_trgm_ops
    )
    WHERE kind IN ('thinking', 'result', 'text', 'tool_result');
