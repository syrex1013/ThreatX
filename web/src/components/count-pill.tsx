import type { ReactNode } from "react";

import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

export function CountPill({
  count,
  tone = "default",
  max = 99,
}: {
  count: number;
  tone?: "default" | "warning" | "danger";
  max?: number;
}): ReactNode | null {
  if (count <= 0 && tone !== "danger") return null;
  const label = count > max ? `${max}+` : String(count);
  return (
    <Badge
      variant={tone === "danger" ? "destructive" : tone === "default" ? "secondary" : "default"}
      className={cn(
        "h-4.5 min-w-4.5 rounded-full px-1 text-[10px] font-semibold tabular-nums",
        tone === "warning" && "border-transparent bg-amber-500 text-white hover:bg-amber-500",
      )}
    >
      {label}
    </Badge>
  );
}
