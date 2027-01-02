import { cn } from "@/lib/utils";

export type StackedBarSegment = {
  key: string;
  value: number;
  className: string;
};

export function StackedBar({
  label,
  segments,
  className,
}: {
  label: string;
  segments: StackedBarSegment[];
  className?: string;
}) {
  const total = segments.reduce((sum, segment) => sum + segment.value, 0);
  return (
    <div
      role="img"
      aria-label={label}
      className={cn("flex h-1.5 w-full overflow-hidden rounded-full bg-muted", className)}
    >
      {total > 0
        ? segments
            .filter((segment) => segment.value > 0)
            .map((segment) => (
              <div
                key={segment.key}
                className={cn("h-full", segment.className)}
                style={{ width: `${(segment.value / total) * 100}%` }}
              />
            ))
        : null}
    </div>
  );
}
