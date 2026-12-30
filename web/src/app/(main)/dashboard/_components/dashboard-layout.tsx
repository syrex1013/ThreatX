"use client";

import * as React from "react";
import {
  closestCenter,
  DndContext,
  type DragEndEvent,
  DragOverlay,
  KeyboardSensor,
  pointerWithin,
  PointerSensor,
  useDraggable,
  useDroppable,
  useSensor,
  useSensors,
} from "@dnd-kit/core";
import {
  ArrowDownIcon,
  ArrowLeftIcon,
  ArrowRightIcon,
  ArrowUpIcon,
  GripVerticalIcon,
  Maximize2Icon,
  RotateCcwIcon,
  SlidersHorizontalIcon,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { cn } from "@/lib/utils";
import {
  applyPanelDrop,
  type DashboardPanelColumn,
  type DashboardPanelId,
  type DashboardPanelPlacement,
  DASHBOARD_LAYOUT_STORAGE_KEY,
  DEFAULT_DASHBOARD_PLACEMENTS,
  type DashboardTab,
  isPanelId,
  mergeDashboardLayout,
  movePanel,
  type PanelDirection,
  parseDashboardLayoutJson,
  placementsForTab,
} from "./dashboard-layout-model";

const PANEL_TITLE: Record<DashboardPanelId, () => string> = {
  "operational-metrics": () => t("Operational metrics"),
  tasks: () => t("Mission queue"),
  findings: () => t("Finding triage"),
  timeline: () => t("Operational timeline"),
  diagnostics: () => t("Assets and traffic diagnostics"),
  "model-usage": () => t("Model usage and cache"),
};

function ColumnDropZone({ column }: { column: DashboardPanelColumn }) {
  const { isOver, setNodeRef } = useDroppable({ id: `column:${column}` });
  return (
    <div
      ref={setNodeRef}
      data-column-drop={column}
      className={cn(
        "flex min-h-11 items-center justify-center rounded-md border border-dashed px-2 text-center text-xs text-muted-foreground",
        isOver && "border-primary bg-primary/10 text-foreground",
      )}
    >
      {column === "full" ? t("Full width column") : column === "left" ? t("Left column") : t("Right column")}
    </div>
  );
}

function DashboardPanel({
  placement,
  order,
  customizing,
  children,
  onMove,
}: {
  placement: DashboardPanelPlacement;
  order: number;
  customizing: boolean;
  children: React.ReactNode;
  onMove: (direction: PanelDirection) => void;
}) {
  const {
    attributes,
    listeners,
    isDragging,
    setNodeRef: dragRef,
  } = useDraggable({
    id: placement.id,
    disabled: !customizing,
  });
  const { isOver, setNodeRef: dropRef } = useDroppable({ id: placement.id, disabled: !customizing });
  const title = PANEL_TITLE[placement.id]();
  const moves = [
    ["up", ArrowUpIcon, t("Move panel up")],
    ["down", ArrowDownIcon, t("Move panel down")],
    ["left", ArrowLeftIcon, t("Move panel left")],
    ["right", ArrowRightIcon, t("Move panel right")],
    ["full", Maximize2Icon, t("Full width column")],
  ] as const;
  return (
    <div
      ref={(node) => {
        dragRef(node);
        dropRef(node);
      }}
      style={{ order }}
      data-dashboard-panel={placement.id}
      data-column={placement.column}
      className={cn(
        "min-w-0",
        customizing && "rounded-lg ring-1 ring-border ring-offset-2 ring-offset-background",
        isDragging && "opacity-50",
        isOver && customizing && "ring-primary",
      )}
    >
      {customizing && (
        <div className="mb-2 flex flex-wrap items-center gap-1 border-b pb-2">
          <Button
            type="button"
            size="icon-xs"
            variant="ghost"
            data-dashboard-action="drag-handle"
            className="size-11 cursor-grab touch-none active:cursor-grabbing md:size-7"
            {...attributes}
            {...listeners}
            aria-label={t("Drag panel: {title}", { title })}
            title={t("Drag to reorder")}
          >
            <GripVerticalIcon />
          </Button>
          <span className="min-w-0 flex-1 truncate text-xs font-medium text-muted-foreground">{title}</span>
          {moves.map(([direction, Icon, label]) => (
            <Button
              key={direction}
              type="button"
              size="icon-xs"
              variant="outline"
              className="size-11 md:size-7"
              data-dashboard-action={`move-${direction}`}
              aria-label={label}
              title={label}
              onClick={() => {
                onMove(direction);
                requestAnimationFrame(() => {
                  document
                    .querySelector<HTMLButtonElement>(
                      `[data-dashboard-panel="${placement.id}"] [data-dashboard-action="move-${direction}"]`,
                    )
                    ?.focus();
                });
              }}
            >
              <Icon />
            </Button>
          ))}
        </div>
      )}
      {children}
    </div>
  );
}

export function DashboardLayoutToolbar({
  customizing,
  onCustomizingChange,
  onReset,
}: {
  customizing: boolean;
  onCustomizingChange: (value: boolean) => void;
  onReset: () => void;
}) {
  return (
    <div className="flex flex-wrap items-center justify-end gap-2" data-dashboard-layout-toolbar>
      {customizing && (
        <Button
          type="button"
          size="sm"
          variant="outline"
          className="min-h-11 md:min-h-8"
          data-dashboard-action="reset-layout"
          onClick={onReset}
        >
          <RotateCcwIcon data-icon="inline-start" />
          {t("Reset layout")}
        </Button>
      )}
      <Button
        type="button"
        size="sm"
        variant={customizing ? "default" : "outline"}
        className="min-h-11 md:min-h-8"
        aria-pressed={customizing}
        data-dashboard-action="toggle-customize"
        onClick={() => onCustomizingChange(!customizing)}
      >
        <SlidersHorizontalIcon data-icon="inline-start" />
        {customizing ? t("Done customizing") : t("Customize layout")}
      </Button>
    </div>
  );
}

export function DashboardLayout({
  tab,
  panels,
  customizing,
  placements,
  onPlacementsChange,
}: {
  tab: DashboardTab;
  panels: { id: DashboardPanelId; content: React.ReactNode }[];
  customizing: boolean;
  placements: DashboardPanelPlacement[];
  onPlacementsChange: (next: DashboardPanelPlacement[]) => void;
}) {
  const [active, setActive] = React.useState<DashboardPanelId | null>(null);
  const sensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 6 } }),
    useSensor(KeyboardSensor),
  );
  const visible = placementsForTab(placements, tab);
  const groups: DashboardPanelPlacement[][] = [];
  for (const panel of visible) {
    const group = groups.at(-1);
    if (panel.column === "full" || !group || group[0]!.column === "full") groups.push([panel]);
    else group.push(panel);
  }
  function handleDrop({ active: dragged, over }: DragEndEvent) {
    setActive(null);
    if (!isPanelId(dragged.id) || !over) return;
    if (isPanelId(over.id)) {
      onPlacementsChange(applyPanelDrop(placements, dragged.id, over.id));
    } else {
      const column = String(over.id).replace(/^column:/, "");
      if (column === "left" || column === "right" || column === "full") {
        onPlacementsChange(movePanel(placements, dragged.id, column, tab));
      }
    }
  }
  const renderPanel = (placement: DashboardPanelPlacement) => (
    <DashboardPanel
      key={placement.id}
      placement={placement}
      order={placements.indexOf(placement)}
      customizing={customizing}
      onMove={(direction) => onPlacementsChange(movePanel(placements, placement.id, direction, tab))}
    >
      {panels.find((panel) => panel.id === placement.id)?.content}
    </DashboardPanel>
  );
  return (
    <DndContext
      sensors={sensors}
      onDragStart={({ active: dragged }) => setActive(isPanelId(dragged.id) ? dragged.id : null)}
      onDragCancel={() => setActive(null)}
      onDragEnd={handleDrop}
      collisionDetection={(args) => {
        const hits = pointerWithin(args);
        return hits.length ? hits : closestCenter(args);
      }}
    >
      <section aria-label={tab === "costs" ? undefined : t("Operational work")} className="flex min-w-0 flex-col gap-4">
        {customizing && (
          <div className="grid grid-cols-3 gap-2">
            {(["left", "right", "full"] as const).map((column) => (
              <ColumnDropZone key={column} column={column} />
            ))}
          </div>
        )}
        {groups.map((group, groupIndex) =>
          group[0]!.column === "full" ? (
            renderPanel(group[0]!)
          ) : (
            <div
              key={`columns-${groupIndex}`}
              style={{ order: placements.indexOf(group[0]!) }}
              className="flex min-w-0 flex-col gap-4 xl:grid xl:grid-cols-[1.25fr_1fr] xl:items-start"
            >
              {(["left", "right"] as const).map((column) => (
                <div key={column} className="contents min-w-0 xl:flex xl:flex-col xl:gap-4">
                  {group.filter((panel) => panel.column === column).map(renderPanel)}
                </div>
              ))}
            </div>
          ),
        )}
      </section>
      <DragOverlay dropAnimation={null}>
        {active && (
          <div className="rounded-lg border bg-card px-3 py-2 text-xs font-medium shadow-lg">
            {PANEL_TITLE[active]()}
          </div>
        )}
      </DragOverlay>
    </DndContext>
  );
}

export function useDashboardLayout() {
  const [placements, setState] = React.useState<DashboardPanelPlacement[]>(DEFAULT_DASHBOARD_PLACEMENTS);
  const [customizing, setCustomizing] = React.useState(false);
  React.useEffect(() => {
    setState(parseDashboardLayoutJson(getLocalStorageValue(DASHBOARD_LAYOUT_STORAGE_KEY)));
  }, []);
  const setPlacements = (next: DashboardPanelPlacement[]) => {
    const valid = mergeDashboardLayout({ panels: next });
    setState(valid);
    setLocalStorageValue(DASHBOARD_LAYOUT_STORAGE_KEY, JSON.stringify({ panels: valid }));
  };
  return {
    placements,
    setPlacements,
    customizing,
    setCustomizing,
    resetLayout: () => setPlacements(DEFAULT_DASHBOARD_PLACEMENTS),
  };
}
