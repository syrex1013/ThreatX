-- Severity gate: an unverified finding (POE<3) may not claim high/critical
-- severity at registration (the 2026-12-30 audit showed WAF differentials and
-- speculation promoted to "high"). The model-reported severity is preserved in
-- severity_capped_from and restored when the finding verifies at POE L3.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS severity_capped_from TEXT NOT NULL DEFAULT '';
