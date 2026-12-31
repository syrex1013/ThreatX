"use client";

import * as React from "react";

import { CrosshairIcon, RefreshCwIcon, SendIcon, ServerIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { C2Build, C2SmokeStep, SliverBeacon, SliverJob, SliverSession, SliverStatus } from "@/lib/types";

function fmtTime(unix: number | undefined): string {
  if (!unix) return "—";
  const ms = unix > 1e12 ? unix : unix * 1000;
  return new Date(ms).toLocaleString();
}

export default function C2Page() {
  return (
    <div className="flex flex-col gap-4">
      <div>
        <h1 data-page-title="workspace" className="text-xl font-semibold tracking-tight">
          {t("C2")}
        </h1>
        <p className="text-muted-foreground text-sm">
          {t("Sliver command-and-control: beacons, sessions, implants and listeners.")}
        </p>
      </div>
      <C2Workbench />
    </div>
  );
}

function C2Workbench() {
  const [status, setStatus] = React.useState<SliverStatus | null>(null);
  const [sessions, setSessions] = React.useState<SliverSession[]>([]);
  const [beacons, setBeacons] = React.useState<SliverBeacon[]>([]);
  const [jobs, setJobs] = React.useState<SliverJob[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [selected, setSelected] = React.useState<{ id: string; kind: "session" | "beacon" } | null>(null);
  const [command, setCommand] = React.useState("");
  const [args, setArgs] = React.useState("");
  const [output, setOutput] = React.useState("");
  const [running, setRunning] = React.useState(false);
  const [smoking, setSmoking] = React.useState(false);
  const [smokeSteps, setSmokeSteps] = React.useState<C2SmokeStep[]>([]);

  const smoke = async () => {
    setSmoking(true);
    try {
      const r = await api.c2Smoke();
      setSmokeSteps(r.steps ?? []);
      if (r.ok) toast.success(t("Smoke test passed"));
      else toast.error(r.error ?? t("Smoke test failed"));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setSmoking(false);
    }
  };

  const loadStatus = React.useCallback(() => {
    api
      .c2Status()
      .then(setStatus)
      .catch((e: unknown) => toast.error(e instanceof Error ? e.message : String(e)));
  }, []);

  const loadAgents = React.useCallback(() => {
    api
      .c2Beacons()
      .then((r) => {
        setSessions(r.sessions ?? []);
        setBeacons(r.beacons ?? []);
        if (r.error) toast.error(r.error);
      })
      .catch((e: unknown) => toast.error(e instanceof Error ? e.message : String(e)));
  }, []);

  const loadJobs = React.useCallback(() => {
    api
      .c2Listeners()
      .then((r) => {
        setJobs(r.jobs ?? []);
        if (r.error) toast.error(r.error);
      })
      .catch((e: unknown) => toast.error(e instanceof Error ? e.message : String(e)));
  }, []);

  const reload = React.useCallback(() => {
    setLoading(true);
    loadStatus();
    loadAgents();
    loadJobs();
    window.setTimeout(() => setLoading(false), 400);
  }, [loadStatus, loadAgents, loadJobs]);

  React.useEffect(() => {
    reload();
  }, [reload]);

  const runTask = async () => {
    if (!selected || !command.trim()) {
      toast.error(t("Select a target and enter a command"));
      return;
    }
    setRunning(true);
    setOutput("");
    try {
      const r = await api.c2Task({
        target: selected.id,
        kind: selected.kind,
        command: command.trim(),
        args: args.trim(),
      });
      if (!r.ok) {
        setOutput(r.error ?? t("command failed"));
      } else if (r.queued) {
        setOutput(`${t("queued on beacon")} (task ${r.task_id ?? "?"})`);
      } else {
        setOutput(r.output ?? "");
      }
    } catch (e) {
      setOutput(e instanceof Error ? e.message : String(e));
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <Card size="sm">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-sm">
            <ServerIcon className="size-4" />
            {t("Sliver server")}
            <span
              className={
                "ml-1 inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-normal " +
                (status?.connected
                  ? "border-emerald-500/40 text-emerald-500"
                  : status?.configured
                    ? "border-destructive/40 text-destructive"
                    : "border-muted-foreground/30 text-muted-foreground")
              }
            >
              {status?.connected ? t("Connected") : status?.configured ? t("Unreachable") : t("Not configured")}
            </span>
          </CardTitle>
          <CardDescription className="text-xs">
            {status?.connected
              ? `${status.version ?? ""} · ${status.host ?? ""}:${status.port ?? ""}`
              : (status?.error ?? t("Sliver operator config not found"))}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-2 pt-0">
          <div className="flex items-center gap-2">
            <Button type="button" variant="outline" size="sm" onClick={reload} disabled={loading}>
              <RefreshCwIcon className={"size-3.5 " + (loading ? "animate-spin" : "")} />
              {t("Refresh")}
            </Button>
            <Button type="button" variant="outline" size="sm" onClick={() => void smoke()} disabled={smoking}>
              {smoking ? t("Running smoke test…") : t("Run smoke test")}
            </Button>
          </div>
          {smokeSteps.length > 0 ? (
            <ul className="text-muted-foreground space-y-0.5 text-xs">
              {smokeSteps.map((st) => (
                <li key={st.name} className="font-mono">
                  {st.ok ? "✓" : "✗"} {st.name}
                  {st.detail ? ` · ${st.detail}` : ""}
                </li>
              ))}
            </ul>
          ) : null}
        </CardContent>
      </Card>

      <Tabs defaultValue="agents">
        <TabsList>
          <TabsTrigger value="agents">{t("Beacons & sessions")}</TabsTrigger>
          <TabsTrigger value="build">{t("Build implant")}</TabsTrigger>
          <TabsTrigger value="listeners">{t("Listeners")}</TabsTrigger>
        </TabsList>

        <TabsContent value="agents" className="mt-4 space-y-4">
          <Card size="sm">
            <CardHeader>
              <CardTitle className="text-sm">{t("Active agents")}</CardTitle>
              <CardDescription className="text-xs">
                {t("Select a beacon or session, then run a command on it.")}
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-4 pt-0">
              <div className="overflow-x-auto rounded-md border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("Name")}</TableHead>
                      <TableHead>{t("Kind")}</TableHead>
                      <TableHead>{t("Host")}</TableHead>
                      <TableHead>{t("User")}</TableHead>
                      <TableHead>{t("OS / arch")}</TableHead>
                      <TableHead>{t("Remote")}</TableHead>
                      <TableHead>{t("Last check-in")}</TableHead>
                      <TableHead />
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {[...sessions.map((s) => ({ ...s, kind: "session" as const })), ...beacons.map((b) => ({ ...b, kind: "beacon" as const }))].length ===
                    0 ? (
                      <TableRow>
                        <TableCell colSpan={8} className="text-muted-foreground text-xs">
                          {t("No beacons or sessions yet.")}
                        </TableCell>
                      </TableRow>
                    ) : (
                      [...sessions.map((s) => ({ ...s, kind: "session" as const })), ...beacons.map((b) => ({ ...b, kind: "beacon" as const }))].map(
                        (a) => {
                          const isSel = selected?.id === a.id && selected?.kind === a.kind;
                          return (
                            <TableRow key={`${a.kind}-${a.id}`} data-state={isSel ? "selected" : undefined}>
                              <TableCell className="text-xs font-medium">{a.name || a.id}</TableCell>
                              <TableCell className="text-xs">{a.kind}</TableCell>
                              <TableCell className="font-mono text-xs">{a.hostname}</TableCell>
                              <TableCell className="text-xs">{a.username || "—"}</TableCell>
                              <TableCell className="text-xs">
                                {a.os}/{a.arch}
                              </TableCell>
                              <TableCell className="font-mono text-xs">{a.remote_address || "—"}</TableCell>
                              <TableCell className="text-xs">{fmtTime(a.last_checkin)}</TableCell>
                              <TableCell>
                                <Button
                                  type="button"
                                  size="sm"
                                  variant={isSel ? "default" : "outline"}
                                  onClick={() => setSelected({ id: a.id, kind: a.kind })}
                                >
                                  {t("Select")}
                                </Button>
                              </TableCell>
                            </TableRow>
                          );
                        },
                      )
                    )}
                  </TableBody>
                </Table>
              </div>

              <div className="space-y-2">
                <Label className="text-xs text-muted-foreground">
                  {selected
                    ? t("Target: {kind} {id}", { kind: selected.kind, id: selected.id })
                    : t("Select a target above")}
                </Label>
                <div className="flex flex-col gap-2 sm:flex-row">
                  <Input
                    className="min-h-11 min-w-0 font-mono text-sm sm:max-w-[14rem]"
                    placeholder={t("command, e.g. /bin/sh or whoami")}
                    value={command}
                    onChange={(e) => setCommand(e.target.value)}
                  />
                  <Input
                    className="min-h-11 min-w-0 flex-1 font-mono text-sm"
                    placeholder={t("arguments (optional)")}
                    value={args}
                    onChange={(e) => setArgs(e.target.value)}
                  />
                  <Button type="button" className="min-h-11 shrink-0" onClick={() => void runTask()} disabled={running || !selected}>
                    <SendIcon className="size-3.5" />
                    {t("Run")}
                  </Button>
                </div>
                {output ? (
                  <pre className="max-h-64 overflow-auto rounded-md border bg-muted/40 p-2 font-mono text-xs whitespace-pre-wrap">
                    {output}
                  </pre>
                ) : null}
              </div>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="build" className="mt-4">
          <BuildImplantCard />
        </TabsContent>

        <TabsContent value="listeners" className="mt-4 space-y-4">
          <ListenersCard jobs={jobs} onChanged={reload} />
        </TabsContent>
      </Tabs>
    </div>
  );
}

function BuildImplantCard() {
  const [name, setName] = React.useState("implant");
  const [osName, setOsName] = React.useState("linux");
  const [arch, setArch] = React.useState("amd64");
  const [format, setFormat] = React.useState("executable");
  const [c2Url, setC2Url] = React.useState("http://sliver:80");
  const [beacon, setBeacon] = React.useState(true);
  const [interval, setInterval] = React.useState("60");
  const [jitter, setJitter] = React.useState("0");
  const [busy, setBusy] = React.useState(false);
  const [result, setResult] = React.useState("");

  const build = async () => {
    setBusy(true);
    setResult("");
    try {
      const r = await api.c2Build({
        name,
        os: osName,
        arch,
        format,
        c2_url: c2Url,
        beacon,
        interval: Number(interval) || 60,
        jitter: Number(jitter) || 0,
      });
      if (r.ok) {
        setResult(`${r.filename ?? ""} · ${r.size ?? 0} bytes${r.path ? ` · ${r.path}` : ""}`);
        toast.success(t("Implant built"));
      } else {
        setResult(r.error ?? t("build failed"));
        toast.error(r.error ?? t("build failed"));
      }
    } catch (e) {
      setResult(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
    <Card size="sm">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm">
          <CrosshairIcon className="size-4" />
          {t("Build implant")}
        </CardTitle>
        <CardDescription className="text-xs">
          {t("Sliver builds the implant/beacon server-side; the artifact is saved under the platform data directory.")}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3 pt-0">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          <div className="space-y-1">
            <Label className="text-xs text-muted-foreground">{t("Name")}</Label>
            <Input value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label className="text-xs text-muted-foreground">{t("OS")}</Label>
            <Select value={osName} onValueChange={setOsName}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="linux">linux</SelectItem>
                <SelectItem value="windows">windows</SelectItem>
                <SelectItem value="darwin">darwin</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1">
            <Label className="text-xs text-muted-foreground">{t("Arch")}</Label>
            <Select value={arch} onValueChange={setArch}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="amd64">amd64</SelectItem>
                <SelectItem value="arm64">arm64</SelectItem>
                <SelectItem value="386">386</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1">
            <Label className="text-xs text-muted-foreground">{t("Format")}</Label>
            <Select value={format} onValueChange={setFormat}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="executable">executable</SelectItem>
                <SelectItem value="shared">shared</SelectItem>
                <SelectItem value="service">service</SelectItem>
                <SelectItem value="shellcode">shellcode</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1 sm:col-span-2">
            <Label className="text-xs text-muted-foreground">{t("C2 URL")}</Label>
            <Input className="font-mono" value={c2Url} onChange={(e) => setC2Url(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label className="text-xs text-muted-foreground">{t("Interval (s)")}</Label>
            <Input value={interval} onChange={(e) => setInterval(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label className="text-xs text-muted-foreground">{t("Jitter (s)")}</Label>
            <Input value={jitter} onChange={(e) => setJitter(e.target.value)} />
          </div>
          <div className="flex items-center gap-2 pt-5">
            <Switch id="c2-beacon" checked={beacon} onCheckedChange={setBeacon} />
            <Label htmlFor="c2-beacon" className="text-xs">
              {t("Beacon (async check-in)")}
            </Label>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Button type="button" onClick={() => void build()} disabled={busy}>
            {t("Build")}
          </Button>
          {result ? <span className="text-muted-foreground font-mono text-xs">{result}</span> : null}
        </div>
      </CardContent>
    </Card>
    <BuildsCard refreshKey={result} />
    </div>
  );
}

function BuildsCard({ refreshKey }: { refreshKey: string }) {
  const [builds, setBuilds] = React.useState<C2Build[]>([]);
  const [retention, setRetention] = React.useState(0);
  const [loading, setLoading] = React.useState(false);

  const load = React.useCallback(() => {
    setLoading(true);
    api
      .c2Builds()
      .then((r) => {
        setBuilds(r.builds ?? []);
        setRetention(r.retention ?? 0);
      })
      .catch((e: unknown) => toast.error(e instanceof Error ? e.message : String(e)))
      .finally(() => setLoading(false));
  }, []);

  React.useEffect(() => {
    load();
  }, [load, refreshKey]);

  return (
    <Card size="sm">
      <CardHeader>
        <CardTitle className="flex items-center justify-between gap-2 text-sm">
          <span>{t("Built artifacts")}</span>
          <Button type="button" variant="outline" size="sm" onClick={load} disabled={loading}>
            <RefreshCwIcon className={"size-3.5 " + (loading ? "animate-spin" : "")} />
            {t("Refresh")}
          </Button>
        </CardTitle>
        <CardDescription className="text-xs">
          {retention > 0
            ? t("The newest {n} artifacts are kept on disk; older builds are pruned automatically.", { n: retention })
            : t("Artifacts saved on the server under the platform data directory.")}
        </CardDescription>
      </CardHeader>
      <CardContent className="pt-0">
        {builds.length === 0 ? (
          <p className="text-muted-foreground text-xs">{t("No artifacts yet.")}</p>
        ) : (
          <div className="overflow-x-auto rounded-md border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("Name")}</TableHead>
                  <TableHead>{t("Size")}</TableHead>
                  <TableHead>{t("Built")}</TableHead>
                  <TableHead className="text-right">{t("Download")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {builds.map((b) => (
                  <TableRow key={b.name}>
                    <TableCell className="font-mono text-xs">{b.name}</TableCell>
                    <TableCell className="font-mono text-xs">{b.size.toLocaleString()}</TableCell>
                    <TableCell className="font-mono text-xs">{new Date(b.modified).toLocaleString()}</TableCell>
                    <TableCell className="text-right">
                      <a className="text-primary text-xs underline" href={api.c2BuildDownloadURL(b.name)} download={b.name}>
                        {t("Download")}
                      </a>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

function ListenersCard({ jobs, onChanged }: { jobs: SliverJob[]; onChanged: () => void }) {
  const [host, setHost] = React.useState("0.0.0.0");
  const [port, setPort] = React.useState("80");
  const [domain, setDomain] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  const start = async () => {
    setBusy(true);
    try {
      const r = await api.c2StartHTTPListener({ host, port: Number(port) || 80, domain });
      if (r.ok) {
        toast.success(t("HTTP listener started"));
        onChanged();
      } else {
        toast.error(r.error ?? t("start failed"));
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const stop = async (id: number) => {
    try {
      const r = await api.c2KillJob(id);
      if (r.ok) {
        toast.success(t("Listener stopped"));
        onChanged();
      } else {
        toast.error(r.error ?? t("stop failed"));
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <Card size="sm">
      <CardHeader>
        <CardTitle className="text-sm">{t("Listeners")}</CardTitle>
        <CardDescription className="text-xs">{t("C2 listeners running on the Sliver server.")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 pt-0">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-end">
          <div className="space-y-1">
            <Label className="text-xs text-muted-foreground">{t("Host")}</Label>
            <Input className="font-mono" value={host} onChange={(e) => setHost(e.target.value)} />
          </div>
          <div className="space-y-1">
            <Label className="text-xs text-muted-foreground">{t("Port")}</Label>
            <Input className="w-24 font-mono" value={port} onChange={(e) => setPort(e.target.value)} />
          </div>
          <div className="space-y-1 sm:flex-1">
            <Label className="text-xs text-muted-foreground">{t("Domain (optional)")}</Label>
            <Input value={domain} onChange={(e) => setDomain(e.target.value)} />
          </div>
          <Button type="button" onClick={() => void start()} disabled={busy}>
            {t("Start HTTP listener")}
          </Button>
        </div>
        <div className="overflow-x-auto rounded-md border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>#</TableHead>
                <TableHead>{t("Name")}</TableHead>
                <TableHead>{t("Protocol")}</TableHead>
                <TableHead>{t("Port")}</TableHead>
                <TableHead>{t("Domains")}</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {jobs.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="text-muted-foreground text-xs">
                    {t("No listeners running.")}
                  </TableCell>
                </TableRow>
              ) : (
                jobs.map((j) => (
                  <TableRow key={j.id}>
                    <TableCell className="text-xs">{j.id}</TableCell>
                    <TableCell className="text-xs">{j.name}</TableCell>
                    <TableCell className="text-xs">{j.protocol}</TableCell>
                    <TableCell className="text-xs">{j.port}</TableCell>
                    <TableCell className="text-xs">{(j.domains ?? []).join(", ")}</TableCell>
                    <TableCell>
                      <Button type="button" size="sm" variant="outline" onClick={() => void stop(j.id)}>
                        {t("Stop")}
                      </Button>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </div>
      </CardContent>
    </Card>
  );
}
