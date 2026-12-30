import type { ReactNode } from "react";

import { cn } from "@/lib/utils";

export type MetricCell = {
  label: ReactNode;
  value: ReactNode;
  hint?: ReactNode;
};

export function MetricStrip({ metrics, className }: { metrics: MetricCell[]; className?: string }) {
  return (
    <div className={cn("grid grid-cols-2 gap-3 md:grid-cols-4", className)}>
      {metrics.map((m, i) => (
        <div key={i} className="rounded-lg border bg-card p-3 sm:p-4">
          <p className="text-muted-foreground text-xs">{m.label}</p>
          <p className="mt-1 font-semibold text-lg tabular-nums">{m.value}</p>
          {m.hint && <p className="mt-0.5 text-muted-foreground text-xs">{m.hint}</p>}
        </div>
      ))}
    </div>
  );
}