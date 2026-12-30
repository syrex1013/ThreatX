"use client";

import Link from "next/link";

import { BellIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { t } from "@/i18n";
import { refreshOperatorNotifications, useOperatorNotifications } from "@/lib/operator-notifications";
import { cn } from "@/lib/utils";

export function NotificationMenu({ className }: { className?: string }) {
  const items = useOperatorNotifications();
  const count = items.length;

  return (
    <DropdownMenu
      onOpenChange={(open) => {
        if (open) refreshOperatorNotifications();
      }}
    >
      <DropdownMenuTrigger asChild>
        <Button
          type="button"
          size="icon"
          variant="ghost"
          className={cn("relative min-h-11 min-w-11 md:min-h-8 md:min-w-8", className)}
          aria-label={count > 0 ? t("Notifications, {count} waiting", { count }) : t("Notifications")}
        >
          <BellIcon />
          {count > 0 && (
            <span className="absolute top-1 right-1 inline-flex h-4 min-w-4 items-center justify-center rounded-full bg-red-600 px-1 font-semibold text-[10px] text-white tabular-nums leading-none">
              {count > 99 ? "99+" : count}
            </span>
          )}
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-[22rem] max-w-[calc(100vw-1.5rem)] p-1">
        <DropdownMenuLabel className="px-2 py-1.5 font-medium text-foreground">
          {t("Operator input")}
          {count > 0 ? (
            <span className="ml-2 font-mono text-muted-foreground text-xs tabular-nums">{count}</span>
          ) : null}
        </DropdownMenuLabel>
        <DropdownMenuSeparator />
        {count === 0 ? (
          <div className="px-2 py-6 text-center text-muted-foreground text-sm">{t("No operator requests")}</div>
        ) : (
          items.map((item) => (
            <DropdownMenuItem key={item.id} asChild className="items-start gap-2 py-2">
              <Link
                href={`/function/tasks/detail?id=${encodeURIComponent(item.task_id)}&tab=sessions&session=${encodeURIComponent(item.intent_id)}`}
              >
                <span className="mt-1.5 size-1.5 shrink-0 rounded-full bg-red-500" aria-hidden />
                <span className="min-w-0 flex-1">
                  <span className="block truncate font-medium text-xs">
                    {item.task_name || t("Task #{id}", { id: item.task_id })}
                    <span className="ml-1.5 font-mono text-muted-foreground">#{item.intent_id}</span>
                  </span>
                  <span className="mt-0.5 line-clamp-2 text-muted-foreground text-xs leading-5" title={item.question}>
                    {item.question}
                  </span>
                </span>
              </Link>
            </DropdownMenuItem>
          ))
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
