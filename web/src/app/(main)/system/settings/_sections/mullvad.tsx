"use client";

import * as React from "react";

import { GlobeIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { MullvadFastest, MullvadRelay, MullvadStatus } from "@/lib/types";

// Mullvad egress card: fetch the Mullvad relay list, switch the wireproxy
// sidecar to another relay, and toggle the sidecar as the global proxy. The
// backend rewrites the wireproxy config; the sidecar's watcher restarts wireproxy
// when the config checksum changes.
export function MullvadSection() {
  const [status, setStatus] = React.useState<MullvadStatus | null>(null);
  const [servers, setServers] = React.useState<MullvadRelay[]>([]);
  const [serverNote, setServerNote] = React.useState("");
  const [selected, setSelected] = React.useState("");
  const [loadingServers, setLoadingServers] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [fastest, setFastest] = React.useState<MullvadFastest[]>([]);
  const [probing, setProbing] = React.useState(false);

  const loadStatus = React.useCallback(async () => {
    try {
      const st = await api.mullvadStatus();
      setStatus(st);
      if (st.server?.hostname) setSelected(st.server.hostname);
    } catch (e) {
      setStatus(null);
      setServerNote(e instanceof Error ? e.message : String(e));
    }
  }, []);

  const loadServers = React.useCallback(async () => {
    setLoadingServers(true);
    try {
      const r = await api.mullvadServers();
      setServers(r.servers ?? []);
      setServerNote(r.error ?? "");
    } catch (e) {
      setServerNote(e instanceof Error ? e.message : String(e));
    } finally {
      setLoadingServers(false);
    }
  }, []);

  React.useEffect(() => {
    void loadStatus();
    void loadServers();
  }, [loadStatus, loadServers]);

  const apply = async (hostname?: string) => {
    const target = hostname ?? selected;
    if (!target) return;
    setBusy(true);
    try {
      const st = await api.mullvadSetServer(target);
      setStatus(st);
      setSelected(target);
      toast.success(t("Mullvad server switched"));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const findFastest = async () => {
    setProbing(true);
    try {
      const r = await api.mullvadFastest({ country: status?.server?.country_code, limit: 12 });
      setFastest(r.servers ?? []);
      if ((r.servers ?? []).length === 0) toast.error(r.error ?? t("No reachable relay found"));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setProbing(false);
    }
  };

  const toggle = async (enabled: boolean) => {
    setBusy(true);
    try {
      const st = await api.mullvadSetEnabled(enabled);
      setStatus(st);
      toast.success(enabled ? t("Mullvad is now the global proxy") : t("Global proxy restored"));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const live = status?.live;
  const liveText = !status
    ? t("Status unavailable")
    : live?.ok
      ? live.mullvad_exit
        ? t("Connected · Mullvad exit {ip}", { ip: live.exit_ip ?? "?" })
        : t("Connected · exit {ip} (not a Mullvad exit)", { ip: live.exit_ip ?? "?" })
      : t("Not reachable: {err}", { err: live?.error ?? status.error ?? t("unknown") });

  return (
    <Card size="sm">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm">
          <GlobeIcon className="size-4" />
          {t("Mullvad")}
          <span
            className={
              "ml-1 inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-normal " +
              (live?.ok && live?.mullvad_exit
                ? "border-emerald-500/40 text-emerald-500"
                : live?.ok
                  ? "border-amber-500/40 text-amber-500"
                  : "border-muted-foreground/30 text-muted-foreground")
            }
          >
            <span
              className={
                "size-1.5 rounded-full " + (live?.ok ? (live.mullvad_exit ? "bg-emerald-400" : "bg-amber-400") : "bg-muted-foreground")
              }
              aria-hidden
            />
            {live?.ok ? t("Live") : t("Offline")}
          </span>
        </CardTitle>
        <CardDescription className="text-xs leading-relaxed">
          {t(
            "Switch the Mullvad WireGuard relay used by the mullvad-proxy sidecar and route all target traffic through it. The sidecar restarts wireproxy automatically after a config change.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 pt-0">
        <p className="text-muted-foreground text-xs">{liveText}</p>
        {status?.server ? (
          <p className="text-muted-foreground text-xs">
            {t("Current relay")}: <span className="font-mono">{status.server.hostname}</span> · {status.server.city},{" "}
            {status.server.country}
          </p>
        ) : status?.configured ? (
          <p className="text-muted-foreground font-mono text-xs">
            {t("Current endpoint")}: {status.endpoint || "?"}
          </p>
        ) : null}
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
          <Select value={selected} onValueChange={setSelected} disabled={busy || servers.length === 0}>
            <SelectTrigger id="mullvad-server" className="min-h-11 min-w-0 flex-1">
              <SelectValue placeholder={t("Select a Mullvad relay")} />
            </SelectTrigger>
            <SelectContent className="max-h-72">
              {servers.map((s) => (
                <SelectItem key={s.hostname} value={s.hostname}>
                  {s.hostname} — {s.city}, {s.country}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button type="button" className="min-h-11 shrink-0" onClick={() => void apply()} disabled={busy || !selected}>
            {t("Apply")}
          </Button>
          <Button
            type="button"
            variant="outline"
            className="min-h-11 shrink-0"
            onClick={() => void findFastest()}
            disabled={probing || busy}
          >
            {probing ? t("Probing…") : t("Fastest relay")}
          </Button>
          <Button
            type="button"
            variant="outline"
            className="min-h-11 shrink-0"
            onClick={() => void loadServers()}
            disabled={loadingServers}
          >
            <RefreshCwIcon className={"size-3.5 " + (loadingServers ? "animate-spin" : "")} />
            {t("Refresh")}
          </Button>
        </div>
        {serverNote ? <p className="text-muted-foreground text-xs">{serverNote}</p> : null}
        {status?.last_used_host ? (
          <p className="text-muted-foreground text-xs">
            {t("Last used relay")}: <span className="font-mono">{status.last_used_host}</span>
            {status.last_used_at ? ` · ${new Date(status.last_used_at).toLocaleString()}` : ""}
          </p>
        ) : null}
        {fastest.length > 0 ? (
          <div className="flex flex-wrap gap-1.5">
            {fastest.map((f) => (
              <Button
                key={f.hostname}
                type="button"
                variant="outline"
                size="sm"
                className="font-mono text-xs"
                disabled={busy || f.hostname === status?.server?.hostname}
                onClick={() => void apply(f.hostname)}
                title={`${f.city}, ${f.country}`}
              >
                {f.hostname} · {f.latency_ms} ms
              </Button>
            ))}
          </div>
        ) : null}
        <div className="flex items-center justify-between gap-3 rounded-md border px-3 py-2">
          <div className="min-w-0">
            <Label htmlFor="mullvad-global-proxy" className="text-sm font-normal">
              {t("Use Mullvad as the global proxy")}
            </Label>
            <p className="text-muted-foreground text-xs">
              {t("Sets the global egress proxy to the mullvad-proxy sidecar; turning it off restores the previous proxy.")}
            </p>
          </div>
          <Switch
            id="mullvad-global-proxy"
            checked={Boolean(status?.global_proxy)}
            disabled={busy || !status}
            onCheckedChange={(v) => void toggle(v)}
          />
        </div>
      </CardContent>
    </Card>
  );
}
