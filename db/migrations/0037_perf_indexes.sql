-- Hot-path indexes for planning/execution loops and scheduler scans.
CREATE INDEX IF NOT EXISTS idx_expnodes_kind_id ON exploration_nodes(kind, id);
CREATE INDEX IF NOT EXISTS idx_expnodes_exp_kind_state ON exploration_nodes(exploration_id, kind, state);
CREATE INDEX IF NOT EXISTS idx_expnodes_intent_running ON exploration_nodes(exploration_id, last_heartbeat_at)
    WHERE kind='intent' AND state='running';
CREATE INDEX IF NOT EXISTS idx_expnodes_goal_met_id ON exploration_nodes(id)
    WHERE kind='goal' AND state='met';
CREATE INDEX IF NOT EXISTS idx_expnodes_finding_id ON exploration_nodes(id)
    WHERE kind='finding';
CREATE INDEX IF NOT EXISTS idx_act_tool_result_id ON activity(id)
    WHERE kind='tool_result' AND tool <> '';
CREATE INDEX IF NOT EXISTS idx_findings_node ON findings(node_id);
CREATE INDEX IF NOT EXISTS idx_tasks_alive_id ON tasks(id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_llm_records_task ON llm_records(task_id) WHERE task_id IS NOT NULL;
