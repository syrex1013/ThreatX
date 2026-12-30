-- Compatibility for databases created before the ARTEX -> ThreatX rename:
-- identifiers persisted by earlier migrations keep working with the renamed code.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'a2a_tasks' AND column_name = 'artex_task_id'
    ) AND NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'a2a_tasks' AND column_name = 'threatx_task_id'
    ) THEN
        ALTER TABLE a2a_tasks RENAME COLUMN artex_task_id TO threatx_task_id;
    END IF;
END
$$;

-- At-rest secret envelopes sealed under the old reserved key.
UPDATE mcp_servers SET env = replace(env::text, '"__artex_enc"', '"__threatx_enc"')::jsonb WHERE env::text LIKE '%"__artex_enc"%';
UPDATE notification_channels SET config = replace(config::text, '"__artex_enc"', '"__threatx_enc"')::jsonb WHERE config::text LIKE '%"__artex_enc"%';
UPDATE chat_bridges SET config = replace(config::text, '"__artex_enc"', '"__threatx_enc"')::jsonb WHERE config::text LIKE '%"__artex_enc"%';
UPDATE tools SET exec = replace(exec::text, '"__artex_enc"', '"__threatx_enc"')::jsonb WHERE exec::text LIKE '%"__artex_enc"%';
UPDATE traffic_rewrite_rules SET matchers = replace(matchers::text, '"__artex_enc"', '"__threatx_enc"')::jsonb WHERE matchers::text LIKE '%"__artex_enc"%';
UPDATE traffic_rewrite_rules SET actions = replace(actions::text, '"__artex_enc"', '"__threatx_enc"')::jsonb WHERE actions::text LIKE '%"__artex_enc"%';
UPDATE traffic_tamper_hooks SET matchers = replace(matchers::text, '"__artex_enc"', '"__threatx_enc"')::jsonb WHERE matchers::text LIKE '%"__artex_enc"%';
UPDATE traffic_tamper_hook_versions SET matchers = replace(matchers::text, '"__artex_enc"', '"__threatx_enc"')::jsonb WHERE matchers::text LIKE '%"__artex_enc"%';

-- Live UI wake-up channel carried by the notify functions.
CREATE OR REPLACE FUNCTION notify_ui_changes() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('threatx_ui_changes', TG_ARGV[0]);
    RETURN NULL;
END;
$$;

CREATE OR REPLACE FUNCTION notify_ui_activity_notifications() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.metadata ? 'operator_prompt'
      OR COALESCE(NEW.summary, '') LIKE 'OPERATOR INPUT REQUESTED:%'
      OR (NEW.kind = 'user' AND NOT (NEW.metadata ? 'operator_prompt')) THEN
      PERFORM pg_notify('threatx_ui_changes', 'notifications');
    END IF;
  END IF;
  RETURN NULL;
END;
$$;
