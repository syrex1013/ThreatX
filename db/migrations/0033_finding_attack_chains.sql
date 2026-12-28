-- Auto attack-chain continuation: one spawn claim per (finding, template, step).
-- The UNIQUE row is the deduplication key, so a repeated confirmation of the same
-- finding never spawns the same follow-up exploitation intent twice.
CREATE TABLE IF NOT EXISTS finding_attack_chains (
    id         BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    template   TEXT NOT NULL,
    step       INT  NOT NULL,
    intent_id  BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (finding_id, template, step)
);
