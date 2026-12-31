-- Deterministic blocked-intent revive: the engine periodically requeues blocked
-- worker_error intents back to 'open' so a worker re-claims them from the saved
-- transcript instead of waiting for a planner LLM round to notice.
-- revive_attempts counts engine revives per intent; it is reset to 0 when the
-- intent settles done, and capped by the engine's revive limit.
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS revive_attempts SMALLINT NOT NULL DEFAULT 0;
