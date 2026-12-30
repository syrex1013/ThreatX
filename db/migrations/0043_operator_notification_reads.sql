-- Operator bell / task badges track unread prompts separately from whether the
-- intent still awaits a reply. A click or opened session marks the latest
-- prompt activity as read; a new prompt on the same intent is unread again.

CREATE TABLE IF NOT EXISTS operator_notification_reads (
    prompt_activity_id BIGINT PRIMARY KEY REFERENCES activity(id) ON DELETE CASCADE,
    read_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_operator_notification_reads_read_at
    ON operator_notification_reads(read_at DESC);