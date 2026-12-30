"use client";

import { type ReactNode, useEffect, useState } from "react";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { X } from "lucide-react";

import { NotificationMenu } from "@/components/notification-menu";
import { PageTransition } from "@/components/page-transition";
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { useCurrentUser } from "@/hooks/use-current-user";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { startUIEvents } from "@/lib/ui-events";
import { cn } from "@/lib/utils";
import { findSidebarLocation } from "@/navigation/sidebar/sidebar-items";

import { AccountSwitcher } from "./sidebar/account-switcher";
import { LayoutControls } from "./sidebar/layout-controls";
import { SearchDialog } from "./sidebar/search-dialog";
import { ThemeSwitcher } from "./sidebar/theme-switcher";

// Task detail and finding detail pages stay as-is: they bring their own
// header/Tabs and padding, so no extra global header or padding is stacked here.
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  // Static export enables trailingSlash, so the list page's own pathname is "/function/tasks/",
  // strip the trailing slash before the prefix test, or the list page would be mistaken for a detail page and lose the global header.
  const normalized = p.replace(/\/+$/, "");
  return (
    normalized.startsWith("/function/tasks/") ||
    normalized === "/function/findings/detail" ||
    normalized.startsWith("/function/findings/detail/") ||
    normalized.startsWith("/function/reports/detail")
  );
}

function WorkspaceLocation({ pathname }: { pathname: string }) {
  const place = findSidebarLocation(pathname);
  if (!place) return null;
  return (
    <Breadcrumb className="min-w-0 max-w-full">
      <BreadcrumbList className="flex-nowrap text-xs">
        {place.group && (
          <>
            <BreadcrumbItem className="hidden shrink-0 xl:inline-flex">{place.group}</BreadcrumbItem>
            <BreadcrumbSeparator className="hidden xl:block" />
          </>
        )}
        <BreadcrumbItem className="min-w-0">
          {place.detail ? (
            <BreadcrumbLink asChild className="truncate">
              <Link href={place.url}>{place.title}</Link>
            </BreadcrumbLink>
          ) : (
            <BreadcrumbPage className="truncate font-medium">{place.title}</BreadcrumbPage>
          )}
        </BreadcrumbItem>
      </BreadcrumbList>
    </Breadcrumb>
  );
}

const RELEASES_URL = "https://github.com/syrex1013/ThreatX/releases";
const UPDATE_DISMISSED_KEY = "artex-update-dismissed";

export function MainContent({ children }: { children: ReactNode }) {
  const currentUser = useCurrentUser();
  const pathname = usePathname();
  const [live, setLive] = useState(false);
  useEffect(() => startUIEvents(setLive), []);
  const [version, setVersion] = useState("");
  // Only set when the backend has the opt-in update check on (ARTEX_UPDATE_CHECK) and found a newer release.
  const [latest, setLatest] = useState("");
  // Set when the server started with agent isolation degraded (server/isolation.go): the self-test failure.
  const [degraded, setDegraded] = useState<string | null>(null);

  useEffect(() => {
    api
      .health()
      .then((h) => {
        const v = (h.version ?? "").replace(/^v(?=\d)/, "");
        // A local "dev" build still identifies its source revision when the Go
        // VCS stamp (or -X main.revision) is present.
        const commit = h.build?.commit ?? "";
        setVersion(v === "dev" && commit ? `${v} (${commit.slice(0, 7)})` : v);
        const l = h.latest_version ?? "";
        setLatest(l && getLocalStorageValue(UPDATE_DISMISSED_KEY) !== l ? l : "");
        setDegraded(h.isolation?.mode === "degraded" ? (h.isolation.reason ?? "") : null);
      })
      .catch(() => setVersion(""));
  }, []);

  // Not dismissible: it stays as long as the server runs without agent isolation.
  const isolationBanner =
    degraded !== null ? (
      <div
        role="alert"
        title={degraded}
        className="flex shrink-0 items-center justify-center gap-2 border-b border-destructive/40 bg-destructive/10 px-3 py-1.5 text-center text-destructive text-xs sm:px-4"
      >
        <span className="min-w-0 break-words text-balance">
          {t(
            "Agent isolation is degraded: agent shells, tools and file tools run with the server's identity and may read its keys, config and database credentials.",
          )}
        </span>
      </div>
    ) : null;

  const updateBanner = latest ? (
    <div className="flex shrink-0 items-center justify-center gap-2 border-b bg-muted/50 px-3 py-1.5 text-xs sm:px-4">
      <a
        href={RELEASES_URL}
        target="_blank"
        rel="noreferrer"
        className="min-w-0 break-words text-center underline-offset-2 transition-colors hover:underline"
      >
        {t("ThreatX {version} is available. See the release notes.", { version: latest })}
      </a>
      <button
        type="button"
        aria-label={t("Dismiss update notice")}
        className="shrink-0 rounded-sm p-0.5 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        onClick={() => {
          setLocalStorageValue(UPDATE_DISMISSED_KEY, latest);
          setLatest("");
        }}
      >
        <X className="size-3.5" />
      </button>
    </div>
  ) : null;

  if (isFullBleed(pathname)) {
    return (
      <>
        {isolationBanner}
        {updateBanner}
        {pathname.startsWith("/function/reports/detail") && (
          <div className="workspace-toolbar flex min-h-12 items-center gap-2 px-3 sm:px-5">
            <SidebarTrigger />
            <WorkspaceLocation pathname={pathname} />
            <div className="ml-auto">
              <NotificationMenu />
            </div>
          </div>
        )}
        <PageTransition>{children}</PageTransition>
      </>
    );
  }

  return (
    <>
      {isolationBanner}
      {updateBanner}
      <header
        className={cn(
          "workspace-toolbar flex min-h-14 shrink-0 items-center gap-2 border-b transition-[width,height] duration-200 ease-linear group-has-data-[collapsible=icon]/sidebar-wrapper:min-h-12",
          "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50 [html[data-navbar-style=sticky]_&]:overflow-hidden [html[data-navbar-style=sticky]_&]:rounded-t-[inherit] [html[data-navbar-style=sticky]_&]:bg-background/50 [html[data-navbar-style=sticky]_&]:backdrop-blur-md",
        )}
      >
        <div className="flex w-full min-w-0 items-center justify-between gap-2 px-3 sm:px-5 lg:px-7">
          <div className="flex min-w-0 items-center gap-1 lg:gap-2">
            <SidebarTrigger className="-ml-1" />
            <Separator
              orientation="vertical"
              className="mx-1 hidden data-[orientation=vertical]:h-4 data-[orientation=vertical]:self-center sm:mx-2 sm:block"
            />
            <div className="hidden min-w-0 md:block">
              <WorkspaceLocation pathname={pathname} />
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-1.5 sm:gap-2">
            <SearchDialog />
            <NotificationMenu />
            <span
              className="inline-flex items-center gap-1.5 rounded-full border bg-secondary p-1.5 text-muted-foreground text-xs sm:px-2.5 sm:py-1"
              aria-label={live ? t("Live") : t("Periodic refresh")}
              role="status"
            >
              <span className={cn("size-1.5 rounded-full bg-muted-foreground", live && "bg-emerald-400")} aria-hidden />
              <span className="hidden sm:inline">{live ? t("Live") : t("Periodic refresh")}</span>
            </span>
            {version && (
              <span className="hidden font-medium text-muted-foreground text-xs tabular-nums md:inline">
                {t("Version · {version}", { version })}
              </span>
            )}
            <LayoutControls />
            <ThemeSwitcher />
            <AccountSwitcher users={[currentUser]} />
          </div>
        </div>
      </header>
      <div className="min-h-0 min-w-0 flex-1 overflow-x-clip p-4 has-data-[content-padding=false]:p-0 md:p-7 md:has-data-[content-padding=false]:p-0">
        <PageTransition>{children}</PageTransition>
      </div>
    </>
  );
}
