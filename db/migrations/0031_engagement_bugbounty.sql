ALTER TABLE engagements ADD COLUMN IF NOT EXISTS bug_bounty BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE engagements ADD COLUMN IF NOT EXISTS program_url TEXT NOT NULL DEFAULT '';
ALTER TABLE engagements ADD COLUMN IF NOT EXISTS program_platform TEXT NOT NULL DEFAULT '' CHECK (program_platform IN ('','bugcrowd','hackerone'));
ALTER TABLE engagements ADD COLUMN IF NOT EXISTS bugcrowd_username TEXT NOT NULL DEFAULT '';
ALTER TABLE engagements ADD COLUMN IF NOT EXISTS program_guidelines TEXT NOT NULL DEFAULT '';
ALTER TABLE engagements ADD COLUMN IF NOT EXISTS program_hosts TEXT NOT NULL DEFAULT '[]';
ALTER TABLE engagements ADD COLUMN IF NOT EXISTS program_fetched_at TIMESTAMPTZ;
ALTER TABLE engagements ADD COLUMN IF NOT EXISTS program_fetch_error TEXT NOT NULL DEFAULT '';
