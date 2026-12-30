import type { ReactNode } from "react";

import { Badge } from "@/components/ui/badge";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

export type LiveState = "connected" | "reconnecting" | "idle" | "off";

const LIVE_LABEL: Record<LiveState, string> = {
  connected: "Connected",
  reconnecting: "Reconnecting",
  idle: "Idle",
  off: "Off",
};

export type PageHeaderProps = {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  live?: { state: LiveState; label?: string };
};

export function PageHeader({ title, description, actions, live }: PageHeaderProps) {
  return (
    <header className="workspace-page-heading flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
      <div className="min-w-0 space-y-0.5">
        <div className="flex flex-wrap items-center gap-1.5">
          <h1 className="font-semibold leading-snug tracking-tight">{title}</h1>
          {live != null ? <LiveBadge state={live.state} label={live.label} /> : null}
        </div>
        {description != null ? (
          <p className="text-muted-foreground text-xs leading-snug sm:text-sm">{description}</p>
        ) : null}
      </div>
      {actions != null ? (
        <div className="flex min-w-0 flex-wrap items-center gap-1.5 sm:justify-end">{actions}</div>
      ) : null}
    </header>
  );
}

function LiveBadge({ state, label }: { state: LiveState; label?: string }) {
  const text = label ?? t(LIVE_LABEL[state]);

  return (
    <Badge
      variant="outline"
      className={cn(
        "font-normal",
        state === "connected" && "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
        state === "reconnecting" && "text-muted-foreground motion-safe:animate-pulse",
        (state === "idle" || state === "off") && "text-muted-foreground",
      )}
    >
      {text}
    </Badge>
  );
}
