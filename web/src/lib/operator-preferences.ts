"use client";

import * as React from "react";

import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";

export type TableDensity = "comfortable" | "compact";
export type HomeRoute = "/dashboard" | "/function/tasks";

export const TABLE_DENSITY_KEY = "threatx_table_density";
export const HOME_ROUTE_KEY = "threatx_home_route";

export const DEFAULT_TABLE_DENSITY: TableDensity = "comfortable";
export const DEFAULT_HOME_ROUTE: HomeRoute = "/dashboard";

function parseDensity(raw: string | null): TableDensity {
  return raw === "compact" || raw === "comfortable" ? raw : DEFAULT_TABLE_DENSITY;
}

function parseHomeRoute(raw: string | null): HomeRoute {
  return raw === "/function/tasks" || raw === "/dashboard" ? raw : DEFAULT_HOME_ROUTE;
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
  }, []);
  return null;
}