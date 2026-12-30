/**
 * How each preference should be saved.
 */

import type { ThemeMode, ThemePreset } from "./theme";

export type PreferencePersistence = "none" | "client-cookie" | "server-cookie" | "localStorage";

export type PreferenceValueMap = {
  theme_mode: ThemeMode;
  theme_preset: ThemePreset;
};

export type PreferenceKey = keyof PreferenceValueMap;

export const PREFERENCE_DEFAULTS: PreferenceValueMap = {
  theme_mode: "light",
  theme_preset: "threatsoft",
};

export const PREFERENCE_PERSISTENCE: Record<PreferenceKey, PreferencePersistence> = {
  theme_mode: "client-cookie",
  theme_preset: "client-cookie",
};