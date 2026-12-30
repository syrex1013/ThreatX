"use client";

import * as React from "react";

import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";

export type TableDensity = "comfortable" | "compact";
export type HomeRoute = "/dashboard" | "/function/tasks";
export type UiFontSize = "small" | "default" | "large";

export const TABLE_DENSITY_KEY = "threatx_table_density";
export const HOME_ROUTE_KEY = "threatx_home_route";
export const UI_FONT_SIZE_KEY = "threatx_ui_font_size";

export const DEFAULT_TABLE_DENSITY: TableDensity = "comfortable";
export const DEFAULT_HOME_ROUTE: HomeRoute = "/dashboard";
export const DEFAULT_UI_FONT_SIZE: UiFontSize = "default";

function parseDensity(raw: string | null): TableDensity {
  return raw === "compact" || raw === "comfortable" ? raw : DEFAULT_TABLE_DENSITY;
}

function parseHomeRoute(raw: string | null): HomeRoute {
  return raw === "/function/tasks" || raw === "/dashboard" ? raw : DEFAULT_HOME_ROUTE;
}

function parseUiFontSize(raw: string | null): UiFontSize {
  return raw === "small" || raw === "large" ? raw : DEFAULT_UI_FONT_SIZE;
}

const listeners = new Set<() => void>();

function subscribe(listener: () => void) {
  listeners.add(listener);
  window.addEventListener("storage", listener);
  return () => {
    listeners.delete(listener);
    window.removeEventListener("storage", listener);
  };
}

function notify() {
  for (const l of listeners) l();
}

export function applyTableDensity(density: TableDensity) {
  document.documentElement.dataset.tableDensity = density;
}

export function applyUiFontSize(size: UiFontSize) {
  document.documentElement.dataset.uiFontSize = size;
}

export function useTableDensity(): [TableDensity, (d: TableDensity) => void] {
  const density = React.useSyncExternalStore(
    subscribe,
    () => parseDensity(getLocalStorageValue(TABLE_DENSITY_KEY)),
    () => DEFAULT_TABLE_DENSITY,
  );
  const set = React.useCallback((d: TableDensity) => {
    setLocalStorageValue(TABLE_DENSITY_KEY, d);
    applyTableDensity(d);
    notify();
  }, []);
  return [density, set];
}

export function useUiFontSize(): [UiFontSize, (s: UiFontSize) => void] {
  const size = React.useSyncExternalStore(
    subscribe,
    () => parseUiFontSize(getLocalStorageValue(UI_FONT_SIZE_KEY)),
    () => DEFAULT_UI_FONT_SIZE,
  );
  const set = React.useCallback((s: UiFontSize) => {
    setLocalStorageValue(UI_FONT_SIZE_KEY, s);
    applyUiFontSize(s);
    notify();
  }, []);
  return [size, set];
}

export function useHomeRoute(): [HomeRoute, (r: HomeRoute) => void] {
  const route = React.useSyncExternalStore(
    subscribe,
    () => parseHomeRoute(getLocalStorageValue(HOME_ROUTE_KEY)),
    () => DEFAULT_HOME_ROUTE,
  );
  const set = React.useCallback((r: HomeRoute) => {
    setLocalStorageValue(HOME_ROUTE_KEY, r);
    notify();
  }, []);
  return [route, set];
}

export function getHomeRoute(): HomeRoute {
  if (typeof window === "undefined") return DEFAULT_HOME_ROUTE;
  return parseHomeRoute(getLocalStorageValue(HOME_ROUTE_KEY));
}

export function OperatorPreferencesBoot() {
  React.useEffect(() => {
    applyTableDensity(parseDensity(getLocalStorageValue(TABLE_DENSITY_KEY)));
    applyUiFontSize(parseUiFontSize(getLocalStorageValue(UI_FONT_SIZE_KEY)));
  }, []);
  return null;
}
