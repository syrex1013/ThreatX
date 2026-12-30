"use client";

import type * as React from "react";

import { KeyboardIcon } from "lucide-react";

import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import { CHAT_SEND_MODE_OPTIONS, type ChatSendMode, setChatSendMode, useChatSendMode } from "@/lib/chat-send-mode";
import { type UiFontSize, useHomeRoute, useTableDensity, useUiFontSize } from "@/lib/operator-preferences";
import { persistPreference } from "@/lib/preferences/preferences-storage";
import { THEME_PRESET_OPTIONS, type ThemePreset } from "@/lib/preferences/theme";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

function rich(s: string): React.ReactNode[] {
  return s.split(/(<b>.*?<\/b>|<code>.*?<\/code>)/).map((part, i) => {
    const b = /^<b>(.*)<\/b>$/.exec(part);
    if (b) return <b key={i}>{b[1]}</b>;
    const c = /^<code>(.*)<\/code>$/.exec(part);
    if (c) return <code key={i}>{c[1]}</code>;
    return part;
  });
}

export function InterfaceSection() {
  const sendMode = useChatSendMode();
  const [density, setDensity] = useTableDensity();
  const [homeRoute, setHomeRoute] = useHomeRoute();
  const [fontSize, setFontSize] = useUiFontSize();
  const themePreset = usePreferencesStore((s) => s.themePreset);
  const setThemePreset = usePreferencesStore((s) => s.setThemePreset);

  const onThemePresetChange = (preset: ThemePreset) => {
    setThemePreset(preset);
    void persistPreference("theme_preset", preset);
  };

  return (
    <section id="interface" className="scroll-mt-6">
      <div className="mb-3 border-b pb-2.5">
        <h2 className="text-sm font-semibold tracking-tight">{t("Interface")}</h2>
        <p className="text-muted-foreground mt-0.5 text-xs">{t("Browser-local preferences.")}</p>
      </div>
      <div className="rounded-lg border bg-card text-sm">
        <div className="border-b px-3 py-3 sm:px-4">
          <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_auto] lg:items-start lg:gap-4">
            <div className="min-w-0 space-y-1.5">
              <p className="flex items-center gap-2 text-sm font-semibold leading-tight">
                <KeyboardIcon className="size-4 shrink-0 text-muted-foreground" />
                {t("Chat input send key binding")}
              </p>
              <p className="text-muted-foreground text-xs leading-relaxed">
                {t(
                  "Shared by the main-agent chat inputs on the chat page and task details; takes effect immediately on selection, no saving needed.",
                )}
                <br />
                {rich(
                  t(
                    "This preference <b>lives only in this browser</b>, does not sync with the account, and must be set again after switching browsers or clearing site data.",
                  ),
                )}
              </p>
            </div>
            <div className="flex min-h-11 flex-col gap-1 sm:flex-row sm:items-center sm:justify-end lg:min-w-[18rem] lg:flex-col lg:items-stretch">
              <Label htmlFor="chat-send-mode" className="text-xs font-normal text-muted-foreground lg:sr-only">
                {t("Send mode")}
              </Label>
              <Select value={sendMode} onValueChange={(v) => setChatSendMode(v as ChatSendMode)}>
                <SelectTrigger id="chat-send-mode" className="min-h-11 w-full min-w-0">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {CHAT_SEND_MODE_OPTIONS.map((option) => (
                    <SelectItem key={option.value} value={option.value}>
                      {option.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
        </div>
        <div className="border-b px-3 py-3 sm:px-4">
          <div className="flex min-h-11 flex-col gap-2">
            <Label htmlFor="theme-preset" className="text-xs font-medium">
              {t("Theme preset")}
            </Label>
            <Select value={themePreset} onValueChange={(v) => onThemePresetChange(v as ThemePreset)}>
              <SelectTrigger id="theme-preset" className="min-h-11 w-full min-w-0">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {THEME_PRESET_OPTIONS.map((option) => (
                  <SelectItem key={option.value} value={option.value}>
                    {option.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </div>
        <div className="grid gap-px bg-border sm:grid-cols-2">
          <div className="flex min-h-11 flex-col gap-2 bg-card px-3 py-3 sm:px-4">
            <Label htmlFor="table-density" className="text-xs font-medium">
              {t("Table density")}
            </Label>
            <Select value={density} onValueChange={(v) => setDensity(v as "comfortable" | "compact")}>
              <SelectTrigger id="table-density" className="min-h-11 w-full min-w-0">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="comfortable">{t("Comfortable")}</SelectItem>
                <SelectItem value="compact">{t("Compact")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="flex min-h-11 flex-col gap-2 bg-card px-3 py-3 sm:px-4">
            <Label htmlFor="ui-font-size" className="text-xs font-medium">
              {t("Font size")}
            </Label>
            <Select value={fontSize} onValueChange={(v) => setFontSize(v as UiFontSize)}>
              <SelectTrigger id="ui-font-size" className="min-h-11 w-full min-w-0">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="small">{t("Small")}</SelectItem>
                <SelectItem value="default">{t("Default")}</SelectItem>
                <SelectItem value="large">{t("Large")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="flex min-h-11 flex-col gap-2 bg-card px-3 py-3 sm:px-4">
            <Label htmlFor="home-route" className="text-xs font-medium">
              {t("Home route after login")}
            </Label>
            <Select value={homeRoute} onValueChange={(v) => setHomeRoute(v as "/dashboard" | "/function/tasks")}>
              <SelectTrigger id="home-route" className="min-h-11 w-full min-w-0">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="/dashboard">{t("Dashboard")}</SelectItem>
                <SelectItem value="/function/tasks">{t("Tasks")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </div>
        <p className="text-muted-foreground border-t px-3 py-2.5 text-xs sm:px-4">
          {t("Language is available in the header menu.")}
        </p>
      </div>
    </section>
  );
}
