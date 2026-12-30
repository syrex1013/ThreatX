-- Raise worker rows still on the pre-0039 operator-tuned caps (40 turns / 2400s).
UPDATE agents SET run_seconds = 4800 WHERE key = 'worker' AND run_seconds = 2400;
UPDATE agents SET max_turns = 60 WHERE key = 'worker' AND max_turns = 40;