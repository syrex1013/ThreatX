"use client";

import * as React from "react";

import { Loader2Icon, SendIcon, WorkflowIcon } from "lucide-react";
import { toast } from "sonner";

import { HttpCodeBlock } from "@/components/http-code-block";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { parseRawRequest } from "@/lib/replay";
import type { Finding, RepeaterSendResult, SessionVaultMeta, TrafficExchange, TrafficReplayHeader } from "@/lib/types";

export interface RepeaterInitialRequest {
  method?: string;
  url?: string;
  headers?: TrafficReplayHeader[];
  body?: string;
  originalTrafficId?: string;
  role?: string;
}

function headersToText(headers?: TrafficReplayHeader[]): string {
  return (headers ?? []).map((h) => `${h.name}: ${h.value}`).join("\n");
}

function textToHeaders(text: string): TrafficReplayHeader[] {
  const out: TrafficReplayHeader[] = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const idx = trimmed.indexOf(":");
    if (idx <= 0) continue;
    out.push({ name: trimmed.slice(0, idx).trim(), value: trimmed.slice(idx + 1).trim() });
  }
  return out;
}

export function RepeaterPanel({
  taskId: taskIdProp,
  initial,
  onRecorded,
}: {
  taskId?: string;
  initial?: RepeaterInitialRequest;
  onRecorded?: () => void;
}) {
  const [taskId, setTaskId] = React.useState(taskIdProp ?? "");
  const [method, setMethod] = React.useState(initial?.method ?? "GET");
  const [url, setUrl] = React.useState(initial?.url ?? "");
  const [headersText, setHeadersText] = React.useState(headersToText(initial?.headers));
  const [body, setBody] = React.useState(initial?.body ?? "");
  const [role, setRole] = React.useState(initial?.role ?? "unauth");
  const [note, setNote] = React.useState("");
  const [roles, setRoles] = React.useState<SessionVaultMeta[]>([]);
  const [sending, setSending] = React.useState(false);
  const [dispatching, setDispatching] = React.useState(false);
  const [result, setResult] = React.useState<RepeaterSendResult | null>(null);
  const [error, setError] = React.useState("");
  const [dispatchMessage, setDispatchMessage] = React.useState("");
  const originalTrafficId = initial?.originalTrafficId;

  React.useEffect(() => {
    if (taskIdProp !== undefined) setTaskId(taskIdProp);
  }, [taskIdProp]);

  React.useEffect(() => {
    setMethod(initial?.method ?? "GET");
    setUrl(initial?.url ?? "");
    setHeadersText(headersToText(initial?.headers));
    setBody(initial?.body ?? "");
    if (initial?.role) setRole(initial.role);
    setResult(null);
    setError("");
    setDispatchMessage("");
  }, [initial]);

  React.useEffect(() => {
    const tid = taskId.trim();
    if (!tid) {
      setRoles([]);
      return;
    }
    let alive = true;
    api
      .sessionVaultList(tid)
      .then((r) => {
        if (alive) setRoles(r.roles ?? []);
      })
      .catch(() => {
        if (alive) setRoles([]);
      });
    return () => {
      alive = false;
    };
  }, [taskId]);

  const send = async () => {
    const tid = taskId.trim();
    if (!tid) {
      setError("Task ID is required for repeater send.");
      return;
    }
    if (!url.trim()) {
      setError("URL is required.");
      return;
    }
    setSending(true);
    setError("");
    setResult(null);
    setDispatchMessage("");
    try {
      const res = await api.repeaterSend(tid, {
        method: method.trim() || "GET",
        url: url.trim(),
        headers: textToHeaders(headersText),
        body,
        role: role === "unauth" ? "" : role,
        original_traffic_id: originalTrafficId,
      });
      setResult(res);
      if (res.recorded) onRecorded?.();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSending(false);
    }
  };

  const dispatch = async () => {
    const tid = taskId.trim();
    if (!tid || !result?.traffic_id) {
      setError("No captured traffic_id to dispatch.");
      return;
    }
    setDispatching(true);
    setError("");
    try {
      const out = await api.repeaterHandToWorker(tid, { traffic_id: result.traffic_id, note: note.trim() });
      setDispatchMessage(`Dispatched intent #${out.intent_id} to the planner/worker queue.`);
      toast.success(`Dispatched intent #${out.intent_id}`);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setDispatching(false);
    }
  };

  return (
    <div className="space-y-3 p-4 text-sm">
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-[8rem_1fr]">
        <div>
          <Label htmlFor="repeater-task" className="text-xs">Task ID</Label>
          <Input id="repeater-task" value={taskId} onChange={(e) => setTaskId(e.target.value)} placeholder="123" disabled={Boolean(taskIdProp)} />
        </div>
        <div>
          <Label htmlFor="repeater-url" className="text-xs">URL</Label>
          <div className="flex gap-2">
            <Input className="w-24 font-mono uppercase" value={method} onChange={(e) => setMethod(e.target.value.toUpperCase())} aria-label="Method" />
            <Input id="repeater-url" className="flex-1 font-mono" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://target.example/api" />
          </div>
        </div>
      </div>
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
        <div>
          <Label className="text-xs">Role handle (RAM SessionVault)</Label>
          <Select value={role} onValueChange={setRole}>
            <SelectTrigger><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="unauth">unauth</SelectItem>
              {roles.map((r) => (
                <SelectItem key={r.role} value={r.role}>{r.role} · {r.origin}</SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div>
          <Label className="text-xs">Worker dispatch note (optional)</Label>
          <Input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Verify this response diff as IDOR/auth bypass" />
        </div>
      </div>
      <div>
        <Label className="text-xs">Headers (Name: Value per line)</Label>
        <Textarea className="min-h-20 font-mono text-xs" value={headersText} onChange={(e) => setHeadersText(e.target.value)} />
      </div>
      <div>
        <Label className="text-xs">Body</Label>
        <Textarea className="min-h-24 font-mono text-xs" value={body} onChange={(e) => setBody(e.target.value)} />
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" onClick={send} disabled={sending}>
          {sending ? <Loader2Icon className="size-3.5 animate-spin" /> : <SendIcon className="size-3.5" />}
          Send request
        </Button>
        <Button size="sm" variant="outline" onClick={dispatch} disabled={!result?.traffic_id || dispatching}>
          {dispatching ? <Loader2Icon className="size-3.5 animate-spin" /> : <WorkflowIcon className="size-3.5" />}
          Dispatch to Worker
        </Button>
        {result?.traffic_id ? <Badge variant="outline">traffic_id: {result.traffic_id}</Badge> : null}
      </div>
      {error ? <div className="rounded-md border border-red-500/30 bg-red-500/10 p-2 text-xs text-red-600">{error}</div> : null}
      {dispatchMessage ? <div className="rounded-md border border-emerald-500/30 bg-emerald-500/10 p-2 text-xs text-emerald-600">{dispatchMessage}</div> : null}
      {result ? (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <Badge variant="secondary">status {result.status}</Badge>
            <Badge variant="outline">{result.duration_ms} ms</Badge>
            {result.role ? <Badge variant="outline">role: {result.role}</Badge> : null}
            <Badge variant="outline">{result.recorded ? "recorded" : "passthrough"}</Badge>
          </div>
          {result.diff ? (
            <div className="rounded-md border p-2 text-xs">
              <div className="font-medium">Diff vs original</div>
              <div className="text-muted-foreground">{result.diff.summary}</div>
              <div>similarity {(result.diff.body_similarity * 100).toFixed(1)}% · +{result.diff.lines_added}/-{result.diff.lines_removed} lines</div>
              {result.diff.unified_diff ? (
                <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap rounded bg-muted p-2 font-mono text-[11px]">{result.diff.unified_diff}</pre>
              ) : null}
            </div>
          ) : null}
          <HttpCodeBlock raw={result.raw} />
        </div>
      ) : null}
    </div>
  );
}

export function RepeaterDialog({
  open,
  onOpenChange,
  taskId,
  initial,
  title = "HTTP Repeater",
  onRecorded,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  taskId?: string;
  initial?: RepeaterInitialRequest;
  title?: string;
  onRecorded?: () => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-3xl max-h-[90vh] overflow-auto">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>
            Replays through the recording proxy with task scope/target-gate enforcement and SessionVault role handles. Captured responses are saved as traffic_id for worker handoff.
          </DialogDescription>
        </DialogHeader>
        <RepeaterPanel taskId={taskId} initial={initial} onRecorded={onRecorded} />
      </DialogContent>
    </Dialog>
  );
}

function extractFindingRequest(f: Finding): RepeaterInitialRequest {
  const text = [f.evidence, f.summary, f.name, f.report, ...(f.assets ?? []).map((a) => a.label)].filter(Boolean).join(" ");
  const urlMatch = text.match(/https?:\/\/[^\s"'<>]+/);
  const methodMatch = text.match(/\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(https?:\/\/[^\s"'<>]+)/i);
  return {
    method: methodMatch ? methodMatch[1].toUpperCase() : "GET",
    url: methodMatch ? methodMatch[2] : (urlMatch ? urlMatch[0].replace(/[),.;'"]+$/, "") : ""),
  };
}

export function FindingRepeaterButton({ finding }: { finding: Finding }) {
  const [open, setOpen] = React.useState(false);
  const [initial, setInitial] = React.useState<RepeaterInitialRequest>({});
  return (
    <>
      <Button
        size="sm"
        variant="ghost"
        onClick={(e) => {
          e.stopPropagation();
          setInitial(extractFindingRequest(finding));
          setOpen(true);
        }}
        title="Send to Repeater"
      >
        <SendIcon data-icon="inline-start" />
        Send to Repeater
      </Button>
      <span onClick={(e) => e.stopPropagation()}>
        <RepeaterDialog
          open={open}
          onOpenChange={setOpen}
          taskId={finding.task_id ? String(finding.task_id) : undefined}
          initial={initial}
          title="Send finding to HTTP Repeater"
        />
      </span>
    </>
  );
}

export function TrafficRepeaterButton({ exchange }: { exchange: TrafficExchange }) {
  const [open, setOpen] = React.useState(false);
  const [initial, setInitial] = React.useState<RepeaterInitialRequest>({});
  const openDialog = async (event: React.MouseEvent) => {
    event.stopPropagation();
    const base: RepeaterInitialRequest = { method: exchange.method, url: exchange.url, originalTrafficId: exchange.id };
    try {
      const d = await api.trafficExchange(exchange.id);
      const parsed = parseRawRequest(d.req ?? "");
      setInitial({
        ...base,
        headers: parsed.headers.map((h) => ({ name: h.name, value: h.value })),
        body: parsed.binary ? "" : parsed.body,
      });
    } catch {
      setInitial(base);
    }
    setOpen(true);
  };
  return (
    <>
      <Button size="sm" variant="ghost" onClick={openDialog} title="Send to Repeater">
        <SendIcon data-icon="inline-start" />
        Send to Repeater
      </Button>
      <span onClick={(e) => e.stopPropagation()}>
        <RepeaterDialog
          open={open}
          onOpenChange={setOpen}
          initial={initial}
          title="Send exchange to HTTP Repeater"
        />
      </span>
    </>
  );
}
