-- Deterministic verifier traces attached to findings (proof-carrying bundles).
ALTER TABLE findings ADD COLUMN IF NOT EXISTS verifier_trace JSONB NOT NULL DEFAULT '{}'::jsonb;
