// Thinking presentation contract:
// - New rows: metadata.thinking_delta === true (agent/capture.go lossless flush).
//   Summary and Detail are the exact streamed window bytes (no TrimSpace / firstLine).
// - Legacy rows: no flag; summaries may be firstLine-trimmed previews — separate chunks with spaces,
//   never verbatim concat across chunks (avoids run-on words from lost spaces).
// Worker/tool/kind boundaries remain in transcript groupSteps.

export type MessageStep = {
  kind: string;
  summary?: string;
  metadata?: { thinking_delta?: boolean };
};

export function isLosslessThinkingStep(step: MessageStep): boolean {
  return step.kind === "thinking" && step.metadata?.thinking_delta === true;
}

export function assembleMessageBody(steps: readonly MessageStep[]): string {
  const parts: string[] = [];
  let thinking = "";
  let prevLossless = false;

  const flushThinking = () => {
    if (!thinking) return;
    parts.push(thinking);
    thinking = "";
    prevLossless = false;
  };

  for (const s of steps) {
    if (s.kind === "thinking") {
      if (!s.summary) continue;
      const lossless = isLosslessThinkingStep(s);
      if (!thinking) {
        thinking = s.summary;
        prevLossless = lossless;
      } else if (lossless && prevLossless) {
        thinking += s.summary;
        prevLossless = true;
      } else {
        thinking += " " + s.summary;
        prevLossless = lossless;
      }
      continue;
    }
    flushThinking();
    if (s.summary) parts.push(s.summary);
  }
  flushThinking();
  return parts.length > 0 ? parts.join("\n") : "…";
}

export function mergeMessageRuns(steps: readonly MessageDetailStep[]): { thinking: boolean; text: string }[] {
  const runs: { thinking: boolean; text: string }[] = [];
  let prevLossless = false;

  for (const s of steps) {
    const text = s.text;
    if (!text) continue;
    const isThinking = s.kind === "thinking";
    const last = runs[runs.length - 1];
    if (last && last.thinking === isThinking) {
      if (isThinking) {
        const lossless = isLosslessThinkingStep(s);
        last.text += (lossless && prevLossless ? "" : " ") + text;
        prevLossless = lossless;
      } else {
        last.text += "\n\n" + text.trim();
      }
      continue;
    }
    runs.push({ thinking: isThinking, text: isThinking ? text : text.trim() });
    prevLossless = isThinking && isLosslessThinkingStep(s);
  }
  return runs.filter((r) => r.text);
}

export type MessageDetailStep = MessageStep & { text: string };

export function assembleMessageDetail(
  steps: readonly MessageDetailStep[],
  labels: { thinking: string; other: (kind: string) => string },
): string {
  const blocks: string[] = [];
  let thinking = "";
  let prevLossless = false;

  const flushThinking = () => {
    if (!thinking) return;
    blocks.push(`[${labels.thinking}]\n${thinking}`);
    thinking = "";
    prevLossless = false;
  };

  for (const s of steps) {
    if (s.kind === "thinking") {
      if (!s.text) continue;
      const lossless = isLosslessThinkingStep(s);
      if (!thinking) {
        thinking = s.text;
        prevLossless = lossless;
      } else if (lossless && prevLossless) {
        thinking += s.text;
        prevLossless = true;
      } else {
        thinking += " " + s.text;
        prevLossless = lossless;
      }
      continue;
    }
    flushThinking();
    if (s.text) blocks.push(`[${labels.other(s.kind)}]\n${s.text}`);
  }
  flushThinking();
  return blocks.join("\n\n");
}
