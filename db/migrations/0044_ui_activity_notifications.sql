-- Wake notification subscribers when operator prompts or human replies land in
-- activity (covers engine loop handoffs that already paused via node updates).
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

DROP TRIGGER IF EXISTS ui_activity_notifications ON activity;
CREATE TRIGGER ui_activity_notifications
  AFTER INSERT ON activity
  FOR EACH ROW EXECUTE FUNCTION notify_ui_activity_notifications();