"use client";

import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { t } from "@/i18n";
import { api } from "@/lib/api";

function JsonList({ items, empty }: { items: unknown[] | null; empty: string }) {
  if (items === null) return <Skeleton className="h-16 w-full" />;
  if (items.length === 0) return <p className="text-muted-foreground text-xs">{empty}</p>;
  return (
    <div className="flex flex-col gap-2">
      {items.map((item, i) => (
        <pre
          key={i}
          className="max-h-40 overflow-auto rounded-md bg-muted/40 p-2 font-mono text-[11px] leading-relaxed"
        >
          {JSON.stringify(item, null, 2)}
        </pre>
      ))}
    </div>
  );
}

export function OffensiveTab({ taskId }: { taskId: string }) {
  const [mode, setMode] = React.useState("standard");
  const [options, setOptions] = React.useState<Record<string, unknown>>({});
  const [savingMode, setSavingMode] = React.useState(false);
  const [captureAddr, setCaptureAddr] = React.useState("");
  const [egress, setEgress] = React.useState<{
    configured: boolean;
    mode?: string;
    proxies?: any[];
    jump_hosts?: any[];
  } | null>(null);
  const [egressClash, setEgressClash] = React.useState("");
  const [egressJump, setEgressJump] = React.useState("");
  const [egressMode, setEgressMode] = React.useState("proxy");
  const [egressSaving, setEgressSaving] = React.useState(false);
  const [chains, setChains] = React.useState<any[] | null>(null);
  const [chainsBusy, setChainsBusy] = React.useState(false);
  const [schema, setSchema] = React.useState<any>(null);
  const [schemaHost, setSchemaHost] = React.useState("");
  const [schemaBusy, setSchemaBusy] = React.useState(false);
  const [probeKind, setProbeKind] = React.useState("graphql");
  const [probeUrl, setProbeUrl] = React.useState("");
  const [probeOptions, setProbeOptions] = React.useState("{}");
  const [probeResult, setProbeResult] = React.useState<any>(null);
  const [probeBusy, setProbeBusy] = React.useState(false);
  const [swarm, setSwarm] = React.useState<any>(null);
  const [swarmBusy, setSwarmBusy] = React.useState(false);
  const [scheduleName, setScheduleName] = React.useState("");
  const [scheduleTargets, setScheduleTargets] = React.useState("");
  const [scheduleInterval, setScheduleInterval] = React.useState("3600");
  const [oob, setOob] = React.useState<unknown[] | null>(null);
  const [states, setStates] = React.useState<unknown[] | null>(null);
  const [domains, setDomains] = React.useState<unknown[] | null>(null);
  const [angles, setAngles] = React.useState<unknown[] | null>(null);
  const [error, setError] = React.useState("");

  const load = React.useCallback(() => {
    Promise.all([
      api.taskExecutionMode(taskId),
      api.taskOOB(taskId),
      api.taskAttackState(taskId),
      api.taskCoverageDomains(taskId),
      api.taskFailedAngles(taskId, 50),
      api.taskEgress(taskId),
    ])
      .then(([m, o, s, d, a, e]) => {
        setMode(m.mode || "standard");
        setOptions((m.options as Record<string, unknown>) ?? {});
        setOob(o);
        setStates(s);
        setDomains(d);
        setAngles(a);
        setEgress(e);
        if (e.mode) setEgressMode(e.mode);
        setError("");
      })
      .catch((e) => setError((e as Error).message));
  }, [taskId]);

  React.useEffect(() => {
    load();
  }, [load]);

  async function saveMode(next: string) {
    setSavingMode(true);
    try {
      const res = await api.setTaskExecutionMode(taskId, next === "standard" ? "" : next, options);
      setMode(res.mode || "standard");
      setOptions((res.options as Record<string, unknown>) ?? {});
      setError("");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSavingMode(false);
    }
  }

  async function toggleFlag(flag: string, value: boolean) {
    const next = { ...options, [flag]: value };
    setOptions(next);
    try {
      const currentMode = mode === "standard" ? "" : mode;
      const res = await api.setTaskExecutionMode(taskId, currentMode, next);
      setOptions((res.options as Record<string, unknown>) ?? next);
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function startCapture() {
    try {
      const res = await api.startBrowserCapture(taskId);
      setCaptureAddr(res.proxy_addr);
      setError("");
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function saveEgress() {
    setEgressSaving(true);
    try {
      const res = await api.setTaskEgress(taskId, {
        clash: egressClash,
        jump: egressJump,
        mode: egressMode,
      });
      setEgress(res);
      setEgressClash("");
      setEgressJump("");
      setError("");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setEgressSaving(false);
    }
  }

  async function clearEgress() {
    try {
      await api.clearTaskEgress(taskId);
      setEgress({ configured: false });
      setError("");
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function stopCapture() {
    try {
      await api.stopBrowserCapture(taskId);
      setCaptureAddr("");
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function buildChains() {
    setChainsBusy(true);
    try {
      const res = await api.advancedChains(taskId);
      setChains(res.chains || []);
      setError("");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setChainsBusy(false);
    }
  }

  async function inferSchema() {
    setSchemaBusy(true);
    try {
      const res = await api.advancedSurfaceSchema(taskId, schemaHost);
      setSchema(res);
      setError("");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSchemaBusy(false);
    }
  }

  async function runAdvancedProbe() {
    setProbeBusy(true);
    try {
      let opts: unknown = {};
      if (probeOptions.trim()) opts = JSON.parse(probeOptions);
      const res = await api.advancedProbe(taskId, { kind: probeKind, url: probeUrl, options: opts });
      setProbeResult(res);
      setError("");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setProbeBusy(false);
    }
  }

  async function loadSwarm() {
    setSwarmBusy(true);
    try {
      setSwarm(await api.swarmStatus());
      setError("");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setSwarmBusy(false);
    }
  }

  async function addSchedule() {
    const targets = scheduleTargets
      .split(/[\n,]+/)
      .map((x) => x.trim())
      .filter(Boolean);
    if (!scheduleName.trim() || targets.length === 0) return;
    try {
      await api.addSwarmSchedule({
        name: scheduleName.trim(),
        targets,
        interval_seconds: Math.max(30, Number(scheduleInterval) || 3600),
        enabled: true,
      });
      setScheduleName("");
      setScheduleTargets("");
      await loadSwarm();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  return (
    <div className="flex min-w-0 flex-col gap-4">
      {error ? <p className="text-destructive text-sm">{error}</p> : null}
      <Card>
        <CardHeader>
          <CardTitle>{t("Execution mode")}</CardTitle>
          <CardDescription>
            {t("Fast CTF skips production pacing and goal decomposition; lean mode whitelists tools and caps output.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center gap-2">
          {(["standard", "fast_ctf", "lean"] as const).map((m) => (
            <Button
              key={m}
              size="sm"
              variant={mode === m ? "default" : "outline"}
              disabled={savingMode}
              onClick={() => void saveMode(m)}
            >
              {m === "standard" ? t("Standard") : m === "fast_ctf" ? t("Fast CTF") : t("Lean")}
            </Button>
          ))}
          <label className="ml-2 flex items-center gap-1.5 text-xs">
            <input
              type="checkbox"
              checked={Boolean(options.skip_goal_decomposition)}
              onChange={(e) => void toggleFlag("skip_goal_decomposition", e.target.checked)}
            />
            {t("Skip goal decomposition")}
          </label>
          <Badge variant="secondary">{mode}</Badge>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Task browser capture")}</CardTitle>
          <CardDescription>
            {t("Starts a loopback proxy bound to this task so browser traffic is recorded against this task.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center gap-2">
          <Button size="sm" onClick={() => void startCapture()}>
            {t("Start capture")}
          </Button>
          <Button size="sm" variant="outline" onClick={() => void stopCapture()}>
            {t("Stop capture")}
          </Button>
          {captureAddr ? <code className="text-xs">HTTP_PROXY=http://{captureAddr}</code> : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Task egress route")}</CardTitle>
          <CardDescription>
            {t(
              "Configure a per-task Clash/mihomo proxy pool or SSH jump chain used by probes, impersonation and browser traffic.",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <Badge variant={egress?.configured ? "default" : "secondary"}>
              {egress?.configured ? t("Configured") : t("Not configured")}
            </Badge>
            {egress?.configured && egress.mode ? <Badge variant="secondary">{egress.mode}</Badge> : null}
            {egress?.configured ? (
              <span className="text-muted-foreground">
                {t("Proxies")}: {egress.proxies?.length ?? 0} · {t("Jump hosts")}: {egress.jump_hosts?.length ?? 0}
              </span>
            ) : null}
          </div>
          <div className="flex flex-wrap gap-2">
            {(["proxy", "direct", "tunnel"] as const).map((m) => (
              <Button
                key={m}
                size="sm"
                variant={egressMode === m ? "default" : "outline"}
                onClick={() => setEgressMode(m)}
              >
                {m}
              </Button>
            ))}
          </div>
          <textarea
            className="min-h-24 w-full rounded-md border bg-background p-2 font-mono text-xs"
            placeholder={t("Clash subscription YAML")}
            value={egressClash}
            onChange={(e) => setEgressClash(e.target.value)}
          />
          <Input
            placeholder={t("SSH jump chain (user@host:port,...)")}
            value={egressJump}
            onChange={(e) => setEgressJump(e.target.value)}
          />
          <div className="flex flex-wrap gap-2">
            <Button size="sm" disabled={egressSaving} onClick={() => void saveEgress()}>
              {egressSaving ? t("Saving…") : t("Save egress route")}
            </Button>
            <Button size="sm" variant="outline" onClick={() => void clearEgress()}>
              {t("Clear")}
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Exploit chain plan")}</CardTitle>
          <CardDescription>
            {t("Build executable exploit chains from this task's confirmed findings and validate next-step probes.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          <div className="flex items-center gap-2">
            <Button size="sm" disabled={chainsBusy} onClick={() => void buildChains()}>
              {chainsBusy ? t("Building…") : t("Build chain plan")}
            </Button>
            {chains ? <Badge variant="secondary">{t("{count} chains", { count: chains.length })}</Badge> : null}
          </div>
          {chains && chains.length > 0 ? <JsonList items={chains} empty={t("No chains synthesized")} /> : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Traffic surface schema")}</CardTitle>
          <CardDescription>
            {t(
              "Infer an OpenAPI-style schema from recorded traffic and spot undocumented endpoints and shadow parameters.",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <Input
              className="max-w-xs"
              placeholder={t("Host filter (optional)")}
              value={schemaHost}
              onChange={(e) => setSchemaHost(e.target.value)}
            />
            <Button size="sm" disabled={schemaBusy} onClick={() => void inferSchema()}>
              {schemaBusy ? t("Inferring…") : t("Infer schema")}
            </Button>
            {schema ? (
              <Badge variant="secondary">{t("{count} records", { count: schema.records_used ?? 0 })}</Badge>
            ) : null}
          </div>
          {schema ? (
            <pre className="max-h-64 overflow-auto rounded-md bg-muted/40 p-2 font-mono text-[11px]">
              {JSON.stringify(schema.schema ?? schema, null, 2)}
            </pre>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Advanced offensive probes")}</CardTitle>
          <CardDescription>
            {t(
              "Run GraphQL, WebSocket, HTTP/2, gRPC-Web, AI/LLM red-team, MCP, cloud, identity and Web3 probes against a target.",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <select
              className="h-8 rounded-md border bg-background px-2 text-xs"
              value={probeKind}
              onChange={(e) => setProbeKind(e.target.value)}
            >
              {[
                "graphql",
                "ws",
                "http2",
                "grpc_web",
                "ai_redteam",
                "ai_mcp",
                "cloud_metadata",
                "cloud_s3",
                "cloud_iam",
                "k8s",
                "identity_jwt",
                "identity_jwt_accept",
                "identity_oauth",
                "identity_oidc",
                "saml",
                "web3_storage",
                "web3_abi",
              ].map((k) => (
                <option key={k} value={k}>
                  {k}
                </option>
              ))}
            </select>
            <Input
              className="max-w-md"
              placeholder={t("Target URL (http://, https://, ws://)")}
              value={probeUrl}
              onChange={(e) => setProbeUrl(e.target.value)}
            />
            <Button size="sm" disabled={probeBusy} onClick={() => void runAdvancedProbe()}>
              {probeBusy ? t("Running…") : t("Run probe")}
            </Button>
          </div>
          <textarea
            className="min-h-16 w-full rounded-md border bg-background p-2 font-mono text-xs"
            placeholder={t("Options JSON (headers, token, messages, credentials…)")}
            value={probeOptions}
            onChange={(e) => setProbeOptions(e.target.value)}
          />
          {probeResult ? (
            <pre className="max-h-64 overflow-auto rounded-md bg-muted/40 p-2 font-mono text-[11px]">
              {JSON.stringify(probeResult, null, 2)}
            </pre>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("Swarm & continuous monitoring")}</CardTitle>
          <CardDescription>
            {t("Worker-fleet nodes, task leases, scheduled re-scans and new-asset drift triggers.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="outline" disabled={swarmBusy} onClick={() => void loadSwarm()}>
              {swarmBusy ? t("Loading…") : t("Refresh swarm status")}
            </Button>
            {swarm ? (
              <>
                <Badge variant="secondary">{t("{count} nodes", { count: swarm.nodes?.length ?? 0 })}</Badge>
                <Badge variant="secondary">{t("{count} schedules", { count: swarm.schedules?.length ?? 0 })}</Badge>
              </>
            ) : null}
          </div>
          <div className="flex flex-wrap gap-2">
            <Input
              className="max-w-xs"
              placeholder={t("Schedule name")}
              value={scheduleName}
              onChange={(e) => setScheduleName(e.target.value)}
            />
            <Input
              className="max-w-xs"
              placeholder={t("Targets (comma separated)")}
              value={scheduleTargets}
              onChange={(e) => setScheduleTargets(e.target.value)}
            />
            <Input
              className="max-w-28"
              placeholder={t("Interval (s)")}
              value={scheduleInterval}
              onChange={(e) => setScheduleInterval(e.target.value)}
            />
            <Button size="sm" onClick={() => void addSchedule()}>
              {t("Add schedule")}
            </Button>
          </div>
          {swarm ? (
            <pre className="max-h-48 overflow-auto rounded-md bg-muted/40 p-2 font-mono text-[11px]">
              {JSON.stringify(swarm, null, 2)}
            </pre>
          ) : null}
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>{t("OOB callbacks")}</CardTitle>
          </CardHeader>
          <CardContent>
            <JsonList items={oob} empty={t("No OOB callbacks recorded")} />
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>{t("Attack state")}</CardTitle>
          </CardHeader>
          <CardContent>
            <JsonList items={states} empty={t("No proven host accesses yet")} />
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>{t("Coverage domains")}</CardTitle>
          </CardHeader>
          <CardContent>
            <JsonList items={domains} empty={t("No coverage domains mapped")} />
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>{t("Failed angles")}</CardTitle>
          </CardHeader>
          <CardContent>
            <JsonList items={angles} empty={t("No failed angles recorded")} />
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
