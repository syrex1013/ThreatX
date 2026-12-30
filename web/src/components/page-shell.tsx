import type { ReactNode } from "react";

import { PageHeader, type PageHeaderProps } from "@/components/page-header";
import { cn } from "@/lib/utils";

export function PageShell({
  header,
  children,
  className,
}: {
  header: PageHeaderProps;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex min-w-0 flex-col gap-6", className)}>
      <PageHeader {...header} />
      {children}
    </div>
  );
}