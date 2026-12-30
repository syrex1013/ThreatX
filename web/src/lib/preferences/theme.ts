import { t } from "@/i18n";

export const THEME_MODE_OPTIONS = [
  { label: t("Light"), value: "light" },
  { label: t("Dark"), value: "dark" },
  { label: t("System"), value: "system" },
] as const;

export const THEME_MODE_VALUES = THEME_MODE_OPTIONS.map((o) => o.value);
export type ThemeMode = (typeof THEME_MODE_VALUES)[number];
export type ResolvedThemeMode = "light" | "dark";

export const THEME_PRESET_OPTIONS = [
  {
    label: "Brutalist",
    value: "brutalist",
  },
  {
    label: "Neon",
    value: "neon",
  },
  {
    label: "Soft Pop",
    value: "soft-pop",
  },
  {
    label: "Tangerine",
    value: "tangerine",
  },
  {
    label: "ThreatSoft",
    value: "threatsoft",
  },
  {
    label: "Threat Vector",
    value: "threatvector",
  },
] as const;

export const THEME_PRESET_VALUES = THEME_PRESET_OPTIONS.map((p) => p.value);

export type ThemePreset = (typeof THEME_PRESET_OPTIONS)[number]["value"];
