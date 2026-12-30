-- Worker per-run budget defaults: 80m wall-clock, 60 turns, 4 wrap-up turns.
-- Existing rows are raised only when they still carry the previous built-in
-- defaults, so operator-customised values survive the migration.
UPDATE agents SET run_seconds = 4800 WHERE key = 'worker' AND run_seconds = 1200;
UPDATE agents SET max_turns = 60 WHERE key = 'worker' AND max_turns = 0;
UPDATE agents SET wrapup_max_turns = 4 WHERE key = 'worker' AND wrapup_max_turns = 0;
