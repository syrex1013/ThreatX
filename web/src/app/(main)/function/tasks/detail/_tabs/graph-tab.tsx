"use client";

import * as React from "react";

import { ExplorationGraph } from "@/components/exploration-graph";
import { Card, CardContent } from "@/components/ui/card";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { Edge, TaskNode } from "@/lib/types";

export function GraphTab({ taskId }: { taskId: string }) {
  const [nodes, setNodes] = React.useState<TaskNode[]>([]);
  const [edges, setEdges] = React.useState<Edge[]>([]);
  // Signature of the previous graph data: polling skips setState on identical data to avoid
  // rebuilding the whole graph (so dragging is not jarred by the 20s poll). Only render-affecting fields count.
  const sigRef = React.useRef("");

  React.useEffect(() => {
    let cancelled = false;
    sigRef.current = ""; // task switch: force the next refresh
    const load = () => {
      api
        .explorationGraph(taskId)
        .then((g) => {
          if (cancelled) return;
          const ns = g.nodes ?? [];
          const es = g.edges ?? [];
          // FNV-1a over render-affecting fields only (same set as prior JSON.stringify).
          let h = 2166136261;
          const mix = (s: string) => {
            for (let i = 0; i < s.length; i++) {
              h ^= s.charCodeAt(i);
              h = Math.imul(h, 16777619);
            }
            h ^= 0xff;
          };
          mix(String(ns.length));
          for (const n of ns) {
            mix(n.id);
            mix(n.type);
            mix(n.state);
            mix(String(n.priority));
            mix(n.payload ?? "");
          }
          mix(String(es.length));
          for (const e of es) {
            mix(e.src);
            mix(e.dst);
            mix(e.rel);
          }
          const sig = (h >>> 0).toString(36);
          if (sig === sigRef.current) return; // unchanged → do not rebuild
          sigRef.current = sig;
          setNodes(ns);
          setEdges(es);
        })
        .catch(() => {
          /* keep last good data */
        });
    };
    load();
    const stopPolling = setVisibleInterval(load, 20000);
    return () => {
      cancelled = true;
      stopPolling();
    };
  }, [taskId]);

  return (
    <Card>
      <CardContent className="p-0">
        <ExplorationGraph nodes={nodes} edges={edges} className="h-[72vh]" />
      </CardContent>
    </Card>
  );
}
