"use client";

import * as React from "react";

import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { MullvadStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

// Navbar pill showing the live Mullvad egress status (polled from
// /api/mullvad/status): green = traffic exits through Mullvad, amber = the proxy
// answers but it is not a Mullvad exit, red = unreachable. Hidden when no
// Mullvad config is present and the Mullvad proxy is not the global proxy.
export function MullvadPill() {
  const [status, setStatus] = React.useState<MullvadStatus | null>(null);

  React.useEffect(() => {
    let alive = true;
    const tick = () => {
      api
        .mullvadStatus()
        .then((s) => {
          if (alive) setStatus(s);
        })
        .catch(() => {
          if (alive) setStatus(null);
        });
    };
    tick();
    const id = window.setInterval(tick, 20000);
    return () => {
      alive = false;
      window.clearInterval(id);
    };
  }, []);

  if (!status || (!status.configured && !status.global_proxy)) return null;

  const live = status.live;
  const ok = Boolean(live?.ok);
  const isMullvad = ok && Boolean(live?.mullvad_exit);
  const label =
    ok && status.server
      ? `${t("Mullvad")} · ${status.server.country_code.toUpperCase()}`
      : t("Mullvad");
  const title = ok
    ? `${status.server?.hostname ?? status.endpoint ?? t("Mullvad")} · ${live?.exit_ip ?? ""}`
    : live?.error ?? status.error ?? t("Mullvad unreachable");

  return (
    <span
      title={title}
      className="inline-flex items-center gap-1.5 rounded-full border bg-secondary p-1.5 text-muted-foreground text-xs sm:px-2.5 sm:py-1"
      role="status"
      aria-label={title}
    >
      <span
        className={cn(
          "size-1.5 rounded-full",
          isMullvad ? "bg-emerald-400" : ok ? "bg-amber-400" : "bg-destructive",
        )}
        aria-hidden
      />
      <span className="hidden sm:inline">{label}</span>
    </span>
  );
}
