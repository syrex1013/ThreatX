export const DASHBOARD_LAYOUT_STORAGE_KEY = "threatx_dashboard_panel_layout";
export const DASHBOARD_PANEL_IDS = [
  "operational-metrics",
  "tasks",
  "findings",
  "timeline",
  "diagnostics",
  "model-usage",
] as const;
export type DashboardPanelId = (typeof DASHBOARD_PANEL_IDS)[number];
export type DashboardTab = "overview" | "operations" | "costs";
export type DashboardPanelColumn = "left" | "right" | "full";
export type DashboardPanelPlacement = { id: DashboardPanelId; column: DashboardPanelColumn };
export type PanelDirection = "up" | "down" | DashboardPanelColumn;

export const DEFAULT_DASHBOARD_PLACEMENTS: DashboardPanelPlacement[] = [
  { id: "operational-metrics", column: "full" },
  { id: "tasks", column: "left" },
  { id: "findings", column: "left" },
  { id: "timeline", column: "right" },
  { id: "diagnostics", column: "full" },
  { id: "model-usage", column: "full" },
];

export function isPanelId(value: unknown): value is DashboardPanelId {
  return typeof value === "string" && DASHBOARD_PANEL_IDS.includes(value as DashboardPanelId);
}

export function mergeDashboardLayout(parsed: unknown): DashboardPanelPlacement[] {
  const saved = parsed && typeof parsed === "object" && "panels" in parsed ? parsed.panels : null;
  const panels: DashboardPanelPlacement[] = [];
  const seen = new Set<DashboardPanelId>();
  for (const entry of Array.isArray(saved) ? saved : []) {
    if (!entry || typeof entry !== "object" || !isPanelId(entry.id) || seen.has(entry.id)) continue;
    const column = ["left", "right", "full"].includes(entry.column)
      ? (entry.column as DashboardPanelColumn)
      : DEFAULT_DASHBOARD_PLACEMENTS.find((panel) => panel.id === entry.id)!.column;
    panels.push({ id: entry.id, column });
    seen.add(entry.id);
  }
  return [...panels, ...DEFAULT_DASHBOARD_PLACEMENTS.filter((panel) => !seen.has(panel.id))];
}

export function parseDashboardLayoutJson(raw: string | null): DashboardPanelPlacement[] {
  try {
    return mergeDashboardLayout(JSON.parse(raw ?? "null"));
  } catch {
    return [...DEFAULT_DASHBOARD_PLACEMENTS];
  }
}

export function placementsForTab(placements: DashboardPanelPlacement[], tab: DashboardTab): DashboardPanelPlacement[] {
  return placements.filter(
    ({ id }) =>
      tab === "overview" ||
      (tab === "costs" ? id === "model-usage" : id !== "operational-metrics" && id !== "model-usage"),
  );
}

export function movePanel(
  placements: DashboardPanelPlacement[],
  id: DashboardPanelId,
  direction: PanelDirection,
  tab: DashboardTab,
): DashboardPanelPlacement[] {
  if (direction === "left" || direction === "right" || direction === "full") {
    return placements.map((panel) => (panel.id === id ? { ...panel, column: direction } : panel));
  }
  const visible = placementsForTab(placements, tab);
  const position = visible.findIndex((panel) => panel.id === id);
  if (position < 0) return placements;
  const neighbor = visible[position + (direction === "up" ? -1 : 1)];
  if (!neighbor) return placements;
  const next = [...placements];
  const from = next.findIndex((panel) => panel.id === id);
  const to = next.indexOf(neighbor);
  [next[from], next[to]] = [next[to]!, next[from]!];
  return next;
}

export function applyPanelDrop(
  placements: DashboardPanelPlacement[],
  activeId: DashboardPanelId,
  overId: DashboardPanelId,
): DashboardPanelPlacement[] {
  if (activeId === overId) return placements;
  const active = placements.find((panel) => panel.id === activeId);
  const target = placements.findIndex((panel) => panel.id === overId);
  if (!active || target < 0) return placements;
  const next = placements.filter((panel) => panel.id !== activeId);
  next.splice(target, 0, { ...active, column: placements[target]!.column });
  return next;
}
