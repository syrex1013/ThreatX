-- Lightweight per-technique precision telemetry (verified_true / total_reported).
CREATE TABLE IF NOT EXISTS technique_precision (
    technique       TEXT PRIMARY KEY,
    total_reported  INTEGER NOT NULL DEFAULT 0,
    verified_true   INTEGER NOT NULL DEFAULT 0,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
