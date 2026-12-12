-- Per-task capability-ledger strict mode: intents must declare capability
-- gains and must not consume closed capabilities (agent/capability.go).
-- Default false = shadow warnings only, preserving prior behaviour.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS capability_strict boolean NOT NULL DEFAULT false;
