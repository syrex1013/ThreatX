"use client";

import * as React from "react";

import { Loader2Icon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { ExplorationGraph } from "@/components/exploration-graph";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { DualGraphData } from "@/lib/types";
import { cn } from "@/lib/utils";

export function DualGraphView({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<DualGraphData | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [assetId, setAssetId] = React.useState<number | null>(null);
  const [nodeId, setNodeId] = React.useState<number | null>(null);
  const [testing, setTesting] = React.useState(false);

  const load = React.useCallback(
    async (nextAssetId: number | null = assetId, nextNodeId: number | null = nodeId) => {
      setLoading(true);
      try {
        const params: { asset_id?: number; node_id?: number } = {};
        if (nextAssetId) params.asset_id = nextAssetId;
        if (nextNodeId) params.node_id = nextNodeId;
        const res = await api.taskDualGraph(taskId, params);
        setData(res);
      } catch (e) {
        toast.error((e as Error).message);
      } finally {
        setLoading(false);
      }
    },
    [taskId, assetId, nodeId],
  );

  React.useEffect(() => {
    void load(null, null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [taskId]);

  const assetNodes = data?.asset_graph?.nodes ?? [];
  const explorationNodes = data?.exploration_graph?.nodes ?? [];
  const explorationEdges = data?.exploration_graph?.edges ?? [];
  const anchors = data?.anchors ?? [];

  const highlightedNodeIds = React.useMemo(() => {
    if (!assetId) return [];
    const ids = anchors.filter((a) => a.asset_id === assetId).map((a) => String(a.node_id));
    return [...new Set(ids)];
  }, [anchors, assetId]);

  const highlightedAssetIds = React.useMemo(() => {
    if (nodeId) {
      const fromNode = (data?.node_asset_ids ?? []).map(Number);
      if (fromNode.length > 0) return new Set(fromNode);
    }
    if (assetId) return new Set([assetId]);
    return new Set<number>();
  }, [data?.node_asset_ids, nodeId, assetId]);

  const selectAsset = (id: number) => {
    const next = assetId === id ? null : id;
    setAssetId(next);
    setNodeId(null);
    void load(next, null);
  };

  const selectNode = (id: number) => {
    const next = nodeId === id ? null : id;
    setNodeId(next);
    void load(assetId, next);
  };

  const selectedAsset = assetNodes.find((n) => n.asset_id === assetId);
  const ctx = data?.asset_context;
  const refs = ctx?.asset_refs;
  const hasRefs = Boolean(refs && (refs.intents.length + refs.facts.length + refs.findings.length > 0));
  const untouched = Boolean(selectedAsset && selectedAsset.asset_id && !selectedAsset.tested && !hasRefs);

  const testUntouched = async () => {
    if (!selectedAsset?.asset_id) return;
    setTesting(true);
    try {
      const out = await api.taskDualGraphTestAsset(taskId, selectedAsset.asset_id);
      toast.success(`Queued targeted verification intent #${out.intent_id}`);
      await load(assetId, nodeId);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setTesting(false);
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <div className="text-xs text-muted-foreground">
          Unified Dual-Graph: asset coverage graph linked to the exploration graph by exploration_anchors(node_id, asset_id).
        </div>
        <Button size="sm" variant="outline" onClick={() => void load(assetId, nodeId)} disabled={loading}>
          {loading ? <Loader2Icon className="size-3.5 animate-spin" /> : <RefreshCwIcon className="size-3.5" />}
          Refresh
        </Button>
      </div>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card className="min-h-[60vh]">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Asset Coverage Graph ({assetNodes.length} nodes)</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="max-h-[58vh] space-y-1 overflow-auto pr-1">
              {assetNodes.map((n) => {
                const id = n.asset_id ?? 0;
                const selected = id > 0 && highlightedAssetIds.has(id);
                return (
                  <button
                    key={n.key}
                    type="button"
                    onClick={() => id > 0 && selectAsset(id)}
                    className={cn(
                      "flex w-full items-center justify-between gap-2 rounded-md border px-2 py-1.5 text-left text-xs hover:bg-accent",
                      selected && "border-amber-500 bg-amber-500/10",
                      !n.in_scope && "opacity-50",
                    )}
                  >
                    <span className="min-w-0 truncate">
                      <span className="font-mono text-[10px] text-muted-foreground">{n.kind}</span>{" "}
                      {n.label}
                    </span>
                    <span className="flex shrink-0 items-center gap-1">
                      {n.tested ? <Badge variant="secondary" className="text-[10px]">tested</Badge> : <Badge variant="outline" className="text-[10px]">untouched</Badge>}
                      {n.asset_id ? <span className="font-mono text-[10px] text-muted-foreground">#{n.asset_id}</span> : null}
                    </span>
                  </button>
                );
              })}
              {assetNodes.length === 0 ? <div className="text-xs text-muted-foreground">No in-scope assets yet.</div> : null}
            </div>
            {selectedAsset ? (
              <div className="space-y-2 rounded-md border p-2 text-xs">
                <div className="flex items-center justify-between">
                  <div className="font-medium">Selected asset: {selectedAsset.label}</div>
                  {untouched ? (
                    <Button size="sm" variant="outline" onClick={testUntouched} disabled={testing}>
                      {testing ? <Loader2Icon className="size-3 animate-spin" /> : null}
                      Test Untouched Asset
                    </Button>
                  ) : null}
                </div>
                {refs ? (
                  <div className="flex flex-wrap gap-1">
                    <Badge variant="outline">intents: {refs.intents.length}</Badge>
                    <Badge variant="outline">facts: {refs.facts.length}</Badge>
                    <Badge variant="outline">findings: {refs.findings.length}</Badge>
                  </div>
                ) : null}
                {ctx?.route_catalog?.length ? (
                  <div>
                    <div className="font-medium text-muted-foreground">Route catalog ({ctx.route_catalog.length})</div>
                    <div className="max-h-24 overflow-auto font-mono text-[11px]">
                      {ctx.route_catalog.slice(0, 20).map((r: any, i: number) => (
                        <div key={i}>{r.method} {r.url}</div>
                      ))}
                    </div>
                  </div>
                ) : null}
                {ctx?.task_completed_actions?.length ? (
                  <div>
                    <div className="font-medium text-muted-foreground">Completed actions ({ctx.task_completed_actions.length})</div>
                    <div className="max-h-24 overflow-auto text-[11px]">
                      {ctx.task_completed_actions.slice(0, 20).map((r: any, i: number) => (
                        <div key={i}>({r.asset_key}, {r.action_category}): {r.result_summary}</div>
                      ))}
                    </div>
                  </div>
                ) : null}
                {ctx?.coverage_ledger ? (
                  <div className="text-[11px] text-muted-foreground">
                    Coverage ledger: {Array.isArray(ctx.coverage_ledger.entries) ? `${ctx.coverage_ledger.entries.length} entries` : "available"}
                  </div>
                ) : null}
              </div>
            ) : null}
          </CardContent>
        </Card>
        <Card className="min-h-[60vh]">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">Exploration Graph ({explorationNodes.length} nodes)</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            <div className="max-h-40 space-y-1 overflow-auto rounded-md border p-2 text-xs">
              {explorationNodes.slice(0, 80).map((n) => {
                const selected = nodeId !== null && String(n.id) === String(nodeId);
                const anchored = highlightedNodeIds.includes(String(n.id));
                return (
                  <button
                    key={n.id}
                    type="button"
                    onClick={() => selectNode(Number(n.id))}
                    className={cn(
                      "flex w-full items-center gap-2 rounded px-1.5 py-1 text-left hover:bg-accent",
                      selected && "bg-blue-500/10 text-blue-700",
                      anchored && !selected && "bg-amber-500/10",
                    )}
                  >
                    <span className="font-mono text-[10px] text-muted-foreground">#{n.id}</span>
                    <span className="font-medium">{n.type}</span>
                    <span className="min-w-0 truncate text-muted-foreground">{n.state}</span>
                  </button>
                );
              })}
            </div>
            <ExplorationGraph
              nodes={explorationNodes}
              edges={explorationEdges}
              className="h-[52vh]"
              highlightedNodeIds={highlightedNodeIds}
              onNodeSelect={(n) => selectNode(Number(n.id))}
            />
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
