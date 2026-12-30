CREATE OR REPLACE TRIGGER ui_intercept_pending AFTER INSERT OR UPDATE OR DELETE ON intercept_pending
    FOR EACH STATEMENT EXECUTE FUNCTION notify_ui_changes('approvals');

CREATE OR REPLACE TRIGGER ui_exploration_nodes AFTER INSERT OR UPDATE OR DELETE ON exploration_nodes
    FOR EACH STATEMENT EXECUTE FUNCTION notify_ui_changes('notifications');