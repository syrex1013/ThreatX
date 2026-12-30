export const PREVIEW_LINES = 5;

export function splitPreview(text: string, maxLines = PREVIEW_LINES): { preview: string; truncated: boolean } {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  if (lines.length <= maxLines) return { preview: text, truncated: false };
  return { preview: lines.slice(0, maxLines).join("\n"), truncated: true };
}

export function compactDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "";
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  return `${Math.floor(m / 60)}h${String(m % 60).padStart(2, "0")}m`;
}

export function workerTurnTimeBadge(
  turns: number | undefined,
  startedAt: string | undefined,
  now = Date.now(),
): string {
  const parts: string[] = [];
  if (turns != null && turns > 0) parts.push(`${turns}t`);
  if (startedAt) {
    const start = Date.parse(startedAt);
    if (Number.isFinite(start)) parts.push(compactDuration(now - start));
  }
  return parts.join(" · ");
}
