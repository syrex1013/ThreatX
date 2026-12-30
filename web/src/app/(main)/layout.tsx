"use client";

import type { ReactNode } from "react";
import * as React from "react";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { AppSidebar } from "@/app/(main)/_components/sidebar/app-sidebar";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { Spinner } from "@/components/ui/spinner";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import { getClientCookie } from "@/lib/cookie.client";
import { MOCK } from "@/lib/mock/enabled";
import { cn } from "@/lib/utils";

import { MainContent } from "./_components/main-content";

const E2E = process.env.NEXT_PUBLIC_E2E === "1";

export default function Layout({ children }: Readonly<{ children: ReactNode }>) {
  const [gate, setGate] = React.useState<"loading" | "ready" | "error">("loading");
  const [probeError, setProbeError] = React.useState<string | null>(null);

  const runProbe = React.useCallback(() => {
    if (MOCK && !E2E) {
      setGate("ready");
      return;
    }
    setGate("loading");
    setProbeError(null);
  void api
      .tasks()
      .then(() => setGate("ready"))
      .catch((err: unknown) => {
        const msg = err instanceof Error ? err.message : String(err);
        setProbeError(msg);
        setGate("error");
      });
  }, []);

  React.useEffect(() => {
    if (!auth.getToken()) {
      auth.clearToken();
      window.location.replace("/login");
      return;
    }
    runProbe();
  }, [runProbe]);

  const defaultOpen = typeof document === "undefined" ? true : getClientCookie("sidebar_state") !== "false";

  if (gate === "loading") {
    return (
      <div className="flex min-h-dvh w-full items-center justify-center" role="status" aria-live="polite">
        <Spinner className="size-6 text-muted-foreground" />
      </div>
    );
  }

  if (gate === "error") {
    return (
      <div className="flex min-h-dvh w-full items-center justify-center p-6">
        <Alert className="max-w-md">
          <AlertTitle>{t("Connection failed")}</AlertTitle>
          <AlertDescription className="text-pretty">{probeError ?? t("Unable to reach the API")}</AlertDescription>
          <Button type="button" className="mt-4" onClick={runProbe}>
            {t("Retry")}
          </Button>
        </Alert>
      </div>
    );
  }

  return (
    <SidebarProvider
      defaultOpen={defaultOpen}
      style={
        {
          "--sidebar-width": "16rem",
        } as React.CSSProperties
      }
    >
      <a className="workspace-skip" href="#workspace-content">
        Skip to content
      </a>
      <AppSidebar variant="inset" collapsible="icon" />
      <SidebarInset
        id="workspace-content"
        data-workspace=""
        tabIndex={-1}
        className={cn("peer-data-[variant=inset]:border", "min-w-0 overflow-x-clip")}
      >
        <MainContent>{children}</MainContent>
      </SidebarInset>
    </SidebarProvider>
  );
}