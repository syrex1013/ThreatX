/** Deep-link to the chat or task session that owns a pending approval row. */
export function interceptApprovalHref(row: {
  id: number;
  conversation_id?: number;
  task_id?: string;
}): string {
  const query = new URLSearchParams({ approval: String(row.id) });
  if (row.conversation_id) {
    query.set("c", String(row.conversation_id));
    return `/chat?${query}`;
  }
  if (row.task_id) {
    query.set("id", row.task_id);
    query.set("tab", "sessions");
    return `/function/tasks/detail?${query}`;
  }
  return "/system/intercept/approvals";
}