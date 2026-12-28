"use client";

import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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
    ])
      .then(([m, o, s, d, a]) => {
        setMode(m.mode || "standard");
        setOptions((m.options as Record<string, unknown>) ?? {});
        setOob(o);
        setStates(s);
        setDomains(d);
        setAngles(a);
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

  async function stopCapture() {
    try {
      await api.stopBrowserCapture(taskId);
      setCaptureAddr("");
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
