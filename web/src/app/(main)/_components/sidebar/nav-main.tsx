"use client";

import * as React from "react";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { ChevronRight } from "lucide-react";

import { CountPill } from "@/components/count-pill";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarMenuSub,
  SidebarMenuSubButton,
  SidebarMenuSubItem,
  useSidebar,
} from "@/components/ui/sidebar";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { useOperatorNotifications } from "@/lib/operator-notifications";
import { setVisibleInterval } from "@/lib/polling";
import { cn } from "@/lib/utils";
import type {
  NavBadge,
  NavGroup,
  NavMainItem,
  NavMainLinkItem,
  NavMainParentItem,
} from "@/navigation/sidebar/sidebar-items";

interface NavMainProps {
  readonly items: readonly NavGroup[];
}
interface NavItemProps {
  readonly item: NavMainItem;
  readonly isItemActive: (item: NavMainItem) => boolean;
  readonly isSubItemActive: (url: string) => boolean;
  readonly isSubmenuOpen: (item: NavMainParentItem) => boolean;
}

interface NavLinkItemProps {
  readonly item: NavMainLinkItem;
  readonly isActive: boolean;
  readonly showIconFallback: boolean;
}

interface NavLinkIconProps {
  readonly item: NavMainLinkItem;
  readonly showFallback: boolean;
}

interface NavDropdownItemProps {
  readonly item: NavMainParentItem;
  readonly isActive: boolean;
  readonly isSubItemActive: (url: string) => boolean;
}

interface NavCollapsibleItemProps {
  readonly item: NavMainParentItem;
  readonly isActive: boolean;
  readonly defaultOpen: boolean;
  readonly isSubItemActive: (url: string) => boolean;
}

function CollapsedIconFallback({ title }: { title: string }) {
  return (
    <span className="flex size-4 shrink-0 items-center justify-center rounded-xs font-medium text-[10px] outline">
      {title.slice(0, 1)}
    </span>
  );
}

function hasSubItems(item: NavMainItem): item is NavMainParentItem {
  return Boolean(item.subItems?.length);
}

function pathMatchesUrl(path: string, url: string): boolean {
  return path === url || path.startsWith(url + "/");
}

function collectLeafUrls(items: readonly NavGroup[]): string[] {
  const urls: string[] = [];
  for (const group of items) {
    for (const item of group.items) {
      if (hasSubItems(item)) {
        for (const sub of item.subItems) urls.push(sub.url);
      } else {
        urls.push(item.url);
      }
    }
  }
  return urls;
}

export function NavMain({ items }: NavMainProps) {
  const rawPath = usePathname();
  // Route segments contain Chinese, so the pathname may be percent-encoded; decode it before comparing against nav urls so highlighting hits.
  const path = (() => {
    try {
      return decodeURIComponent(rawPath);
    } catch {
      return rawPath;
    }
  })();

  const leafUrls = React.useMemo(() => collectLeafUrls(items), [items]);
  const activeHref = leafUrls.filter((url) => pathMatchesUrl(path, url)).sort((a, b) => b.length - a.length)[0];
  const nav = React.useRef<HTMLElement>(null);
  React.useEffect(() => {
    if (!activeHref) return;
    const active =
      nav.current?.querySelector('[aria-current="page"]') ?? nav.current?.querySelector('[data-active="true"]');
    const scroll = nav.current?.closest<HTMLElement>('[data-slot="sidebar-content"]');
    if (!active || !scroll) return;
    const item = active.getBoundingClientRect();
    const viewport = scroll.getBoundingClientRect();
    if (item.top < viewport.top) scroll.scrollTop += item.top - viewport.top;
    else if (item.bottom > viewport.bottom) scroll.scrollTop += item.bottom - viewport.bottom;
  }, [activeHref]);
  const isSubItemActive = (url: string) => url === activeHref;
  const isSubmenuOpen = (item: NavMainParentItem) => item.subItems.some((sub) => isSubItemActive(sub.url));
  const isItemActive = (item: NavMainItem) => (hasSubItems(item) ? isSubmenuOpen(item) : isSubItemActive(item.url));

  return (
    <nav ref={nav} aria-label={t("ThreatX navigation")}>
      {items.map((group) => (
        <SidebarGroup key={group.id} className="threatx-nav-group">
          {group.label && (
            <SidebarGroupLabel className="group-data-[collapsible=icon]:pointer-events-none">
              {group.label}
            </SidebarGroupLabel>
          )}
          <SidebarGroupContent>
            <SidebarMenu>
              {group.items.map((item) => (
                <NavItem
                  key={item.id}
                  item={item}
                  isItemActive={isItemActive}
                  isSubItemActive={isSubItemActive}
                  isSubmenuOpen={isSubmenuOpen}
                />
              ))}
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
      ))}
    </nav>
  );
}

function NavItem({ item, isItemActive, isSubItemActive, isSubmenuOpen }: NavItemProps) {
  const { state, isMobile } = useSidebar();
  const isCollapsedDesktop = state === "collapsed" && !isMobile;

  if (!hasSubItems(item)) {
    return <NavLinkItem item={item} isActive={isItemActive(item)} showIconFallback={isCollapsedDesktop} />;
  }

  if (isCollapsedDesktop) {
    return <NavDropdownItem item={item} isActive={isItemActive(item)} isSubItemActive={isSubItemActive} />;
  }

  return (
    <NavCollapsibleItem
      key={`${item.id}:${isSubmenuOpen(item)}`}
      item={item}
      isActive={isItemActive(item)}
      defaultOpen={isSubmenuOpen(item)}
      isSubItemActive={isSubItemActive}
    />
  );
}

// InterceptPendingBadge polls /api/intercept/pending every 5 s and shows a
// warning count badge when there are unresolved approval requests.
function InterceptPendingBadge() {
  const [count, setCount] = React.useState(0);
  React.useEffect(() => {
    let live = true;
    async function poll() {
      try {
        const list = await api.interceptPending();
        if (live) setCount(list.length);
      } catch {
        /* ignore */
      }
    }
    void poll();
    const stopPolling = setVisibleInterval(poll, 5000);
    return () => {
      live = false;
      stopPolling();
    };
  }, []);
  if (count <= 0) return null;
  return (
    <SidebarMenuBadge className="h-auto min-w-0 border-0 bg-transparent p-0 shadow-none ring-0">
      <CountPill count={count} tone="warning" />
    </SidebarMenuBadge>
  );
}

// RunningTasksBadge polls tasks every 5 s and shows how many are running.
// A pending operator-input request replaces that count with a red attention pill.
function RunningTasksBadge() {
  const waiting = useOperatorNotifications().length;
  const [count, setCount] = React.useState(0);
  React.useEffect(() => {
    let live = true;
    async function poll() {
      try {
        const result = await api.tasks();
        if (live) setCount(result.tasks.filter((task) => task.status === "running").length);
      } catch {
        /* ignore */
      }
    }
    void poll();
    const stopPolling = setVisibleInterval(poll, 5000);
    return () => {
      live = false;
      stopPolling();
    };
  }, []);
  if (waiting > 0) {
    return (
      <SidebarMenuBadge className="h-auto min-w-0 border-0 bg-transparent p-0 shadow-none ring-0">
        <CountPill count={waiting} tone="danger" />
      </SidebarMenuBadge>
    );
  }
  if (count <= 0) return null;
  return (
    <SidebarMenuBadge className="h-auto min-w-0 border-0 bg-transparent p-0 shadow-none ring-0">
      <CountPill count={count} />
    </SidebarMenuBadge>
  );
}

function NavLinkItem({ item, isActive, showIconFallback }: NavLinkItemProps) {
  const { setOpenMobile } = useSidebar();
  return (
    <SidebarMenuItem>
      <SidebarMenuButton
        asChild
        aria-disabled={item.disabled}
        tooltip={item.title}
        isActive={isActive}
        className="threatx-nav-link transition-colors"
      >
        <Link
          prefetch={false}
          onNavigate={() => setOpenMobile(false)}
          href={item.url}
          aria-current={isActive ? "page" : undefined}
          target={item.newTab ? "_blank" : undefined}
          rel={item.newTab ? "noreferrer" : undefined}
        >
          <NavLinkIcon item={item} showFallback={showIconFallback} />
          <span>{item.title}</span>
        </Link>
      </SidebarMenuButton>
      {item.id === "approvals" ? (
        <InterceptPendingBadge />
      ) : item.id === "tasks" ? (
        <RunningTasksBadge />
      ) : (
        <NavItemBadge badge={item.badge} />
      )}
    </SidebarMenuItem>
  );
}

function NavLinkIcon({ item, showFallback }: NavLinkIconProps) {
  const Icon = item.icon;

  if (Icon) {
    return <Icon />;
  }

  if (showFallback) {
    return <CollapsedIconFallback title={item.title} />;
  }

  return null;
}

function NavDropdownItem({ item, isActive, isSubItemActive }: NavDropdownItemProps) {
  const Icon = item.icon;

  return (
    <SidebarMenuItem>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <SidebarMenuButton
            className="threatx-nav-link"
            tooltip={item.title}
            isActive={isActive}
            disabled={item.disabled}
          >
            {Icon ? <Icon /> : <CollapsedIconFallback title={item.title} />}
            <span>{item.title}</span>
          </SidebarMenuButton>
        </DropdownMenuTrigger>

        <DropdownMenuContent side="right" align="start" sideOffset={12} className="w-48 max-w-[calc(100vw-2rem)]">
          <DropdownMenuGroup>
            {item.subItems.map((subItem) => {
              const SubIcon = subItem.icon;

              return (
                <DropdownMenuItem key={subItem.id} asChild disabled={subItem.disabled}>
                  <Link
                    prefetch={false}
                    href={subItem.url}
                    target={subItem.newTab ? "_blank" : undefined}
                    rel={subItem.newTab ? "noreferrer" : undefined}
                    aria-current={isSubItemActive(subItem.url) ? "page" : undefined}
                    className="flex min-w-0 items-center gap-2"
                  >
                    {SubIcon && <SubIcon />}
                    <span className="truncate">{subItem.title}</span>
                  </Link>
                </DropdownMenuItem>
              );
            })}
          </DropdownMenuGroup>
        </DropdownMenuContent>
      </DropdownMenu>
    </SidebarMenuItem>
  );
}

function NavCollapsibleItem({ item, isActive, defaultOpen, isSubItemActive }: NavCollapsibleItemProps) {
  const { setOpenMobile } = useSidebar();
  const Icon = item.icon;

  return (
    <Collapsible asChild defaultOpen={defaultOpen} className="group/collapsible">
      <SidebarMenuItem>
        <CollapsibleTrigger asChild>
          <SidebarMenuButton
            className="threatx-nav-link"
            tooltip={item.title}
            isActive={isActive}
            disabled={item.disabled}
          >
            {Icon && <Icon />}
            <span>{item.title}</span>
            <ChevronRight className="ml-auto shrink-0 transition-transform duration-200 group-data-[state=open]/collapsible:rotate-90" />
          </SidebarMenuButton>
        </CollapsibleTrigger>
        <NavItemBadge badge={item.badge} />

        <CollapsibleContent>
          <SidebarMenuSub>
            {item.subItems.map((subItem) => {
              const SubIcon = subItem.icon;

              return (
                <SidebarMenuSubItem key={subItem.id}>
                  <SidebarMenuSubButton
                    asChild
                    aria-disabled={subItem.disabled}
                    isActive={isSubItemActive(subItem.url)}
                  >
                    <Link
                      prefetch={false}
                      onNavigate={() => setOpenMobile(false)}
                      href={subItem.url}
                      aria-current={isSubItemActive(subItem.url) ? "page" : undefined}
                      target={subItem.newTab ? "_blank" : undefined}
                      rel={subItem.newTab ? "noreferrer" : undefined}
                    >
                      {SubIcon && <SubIcon />}
                      <span>{subItem.title}</span>
                    </Link>
                  </SidebarMenuSubButton>
                </SidebarMenuSubItem>
              );
            })}
          </SidebarMenuSub>
        </CollapsibleContent>
      </SidebarMenuItem>
    </Collapsible>
  );
}

function NavItemBadge({ badge }: { badge?: NavBadge }) {
  if (!badge) {
    return null;
  }

  return (
    <SidebarMenuBadge
      className={cn(
        "rounded-sm border capitalize",
        badge === "new" &&
          "border-green-600 text-green-600 peer-hover/menu-button:text-green-600 peer-data-active/menu-button:text-green-600",
        badge === "soon" && "border-muted-foreground text-muted-foreground",
      )}
    >
      {t(badge)}
    </SidebarMenuBadge>
  );
}
