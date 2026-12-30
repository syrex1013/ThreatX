import type { ReactNode } from "react";

import { cn } from "@/lib/utils";

export function DataTableShell({
  toolbar,
  children,
  className,
}: {
  toolbar?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("min-w-0 space-y-3", className)}>
      {toolbar && <div className="flex flex-wrap items-center gap-2">{toolbar}</div>}
      <div className="overflow-x-auto rounded-lg border">{children}</div>
    </div>
  );
}