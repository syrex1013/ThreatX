"use client";

import * as React from "react";

import { DownloadIcon, Loader2Icon, RefreshCwIcon, UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import type { MemoryEntry } from "@/lib/types";

function provenanceTone(p: string): string {
  switch (p) {
    case "operator":
      return "bg-emerald-500/15 text-emerald-700 border-emerald-500/30";
    case "traffic_bound":
      return "bg-blue-500/15 text-blue-700 border-blue-500/30";
    case "verified_tool":
      return "bg-teal-500/15 text-teal-700 border-teal-500/30";
    default:
      return "bg-amber-500/15 text-amber-700 border-amber-500/30";
  }
}

export function MemoryInspector({ taskId }: { taskId: string }) {
  const [entries, setEntries] = React.useState<MemoryEntry[]>([]);
  const [conflicts, setConflicts] = React.useState<MemoryEntry[]>([]);
  const [scope, setScope] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const fileRef = React.useRef<HTMLInputElement | null>(null);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [list, conflictRes] = await Promise.all([
        api.memoryList(taskId, { scope: scope || undefined, limit: 200 }),
        api.memoryConflicts(taskId),
      ]);
      setEntries(list.entries ?? []);
      setConflicts(conflictRes.conflicts ?? []);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [taskId, scope]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const resolve = async (id: number, action: "accept" | "supersede" | "delete") => {
    setBusy(true);
    try {
      await api.resolveMemoryConflict(id, action);
      toast.success(`Memory ${id}: ${action}`);
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const consolidate = async () => {
    setBusy(true);
    try {
      const res = await api.consolidateMemory(taskId);
      toast.success(`Consolidated ${res.promoted} episodic memories into semantic entries`);
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const exportJSON = async () => {
    try {
      const data = await api.memoryExport(taskId);
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `memory-task-${taskId}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      toast.error((e as Error).message);
    }
  };

  const importFile = async (file: File) => {
    setBusy(true);
    try {
      const parsed = JSON.parse(await file.text());
      const list: MemoryEntry[] = Array.isArray(parsed) ? parsed : parsed.entries ?? [];
      const res = await api.memoryImport(taskId, list);
      toast.success(`Imported ${res.imported}, skipped ${res.skipped}, blocked ${res.blocked}`);
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <Input className="w-40" placeholder="scope (task/company/...)" value={scope} onChange={(e) => setScope(e.target.value)} />
        <Button size="sm" variant="outline" onClick={() => void load()} disabled={loading}>
          {loading ? <Loader2Icon className="size-3.5 animate-spin" /> : <RefreshCwIcon className="size-3.5" />}
          Refresh
        </Button>
        <Button size="sm" variant="outline" onClick={consolidate} disabled={busy}>Consolidate episodic</Button>
        <Button size="sm" variant="outline" onClick={exportJSON}><DownloadIcon className="size-3.5" /> Export JSON</Button>
        <Button size="sm" variant="outline" onClick={() => fileRef.current?.click()}><UploadIcon className="size-3.5" /> Import JSON</Button>
        <input
          ref={fileRef}
          type="file"
          accept="application/json"
          className="hidden"
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) void importFile(f);
            e.target.value = "";
          }}
        />
      </div>

      {conflicts.length > 0 ? (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Conflict review queue ({conflicts.length})</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            {conflicts.map((c) => (
              <div key={c.id} className="rounded-md border border-amber-500/40 bg-amber-500/5 p-2 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="outline" className={provenanceTone(c.provenance)}>{c.provenance}</Badge>
                  <span className="font-mono text-muted-foreground">#{c.id}</span>
                  <span>{c.scope} · {c.entity_type} · {c.host || "—"} / {c.entity_key || "—"}</span>
                </div>
                <div className="mt-1 whitespace-pre-wrap">{c.content}</div>
                <div className="mt-2 flex gap-2">
                  <Button size="sm" variant="outline" disabled={busy} onClick={() => void resolve(c.id, "accept")}>Accept</Button>
                  <Button size="sm" variant="outline" disabled={busy} onClick={() => void resolve(c.id, "supersede")}>Supersede</Button>
                  <Button size="sm" variant="outline" disabled={busy} onClick={() => void resolve(c.id, "delete")}>Delete</Button>
                </div>
              </div>
            ))}
          </CardContent>
        </Card>
      ) : null}

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm">Memory entries ({entries.length})</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {entries.map((e) => (
            <div key={e.id} className="rounded-md border p-2 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant="outline" className={provenanceTone(e.provenance)}>{e.provenance}</Badge>
                <Badge variant="secondary">{e.scope}</Badge>
                <Badge variant="outline">{e.entity_type}</Badge>
                <Badge variant="outline">hits: {e.hit_count}</Badge>
                {e.conflict_status && e.conflict_status !== "none" ? <Badge variant="outline">{e.conflict_status}</Badge> : null}
                <span className="font-mono text-muted-foreground">#{e.id}</span>
                <span className="text-muted-foreground">{e.host || "—"} / {e.entity_key || "—"}</span>
              </div>
              <div className="mt-1 font-medium">{e.title || e.category}</div>
              <div className="mt-0.5 line-clamp-3 whitespace-pre-wrap text-muted-foreground">{e.content}</div>
              <div className="mt-1 flex flex-wrap gap-2 text-[10px] text-muted-foreground">
                <span>category: {e.category}</span>
                <span>confidence: {Number(e.confidence ?? 0).toFixed(2)}</span>
                <span>refs: {e.refs}</span>
                {e.traffic_ref ? <span>traffic_ref: {e.traffic_ref}</span> : null}
              </div>
            </div>
          ))}
          {entries.length === 0 ? <div className="text-xs text-muted-foreground">No memory entries.</div> : null}
        </CardContent>
      </Card>
    </div>
  );
}
