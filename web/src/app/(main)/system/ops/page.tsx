"use client";

import { useEffect, useState } from "react";

import { PageHeader } from "@/components/page-header";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";

type Dict = Record<string, any>;

export default function OpsPage() {
  const [data, setData] = useState<Dict | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    api
      .opsOverview()
      .then((d) => setData(d))
      .catch(() => setError(t("Failed to load operations overview")));
  }, []);

  if (error) return <div className="p-6 text-sm text-destructive">{error}</div>;
  if (!data) return <div className="p-6 text-sm text-muted-foreground">{t("Loading…")}</div>;

  const funnel = data.verification_funnel ?? {};
  const usage: Dict[] = data.usage_by_profile ?? [];
  const daily: Dict[] = data.daily_tokens ?? [];
  const audit: Dict[] = data.recent_audit ?? [];
  const evals: Dict[] = data.recent_eval_runs ?? [];
  const retention = data.retention ?? {};

  return (
    <div className="space-y-4 p-6">
      <PageHeader title={t("Operations")} description={t("Verification, usage, cost, audit and evaluation overview")} />
      <Card>
        <CardHeader>{t("Verification funnel")}</CardHeader>
        <CardContent className="grid grid-cols-2 gap-3 text-sm md:grid-cols-4">
          {Object.entries(funnel).map(([k, v]) => (
            <div key={k}>
              <div className="text-muted-foreground">{k}</div>
              <div className="text-lg font-medium">{String(v)}</div>
            </div>
          ))}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>{t("Token usage and cost by profile")}</CardHeader>
        <CardContent className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-muted-foreground">
                <th>{t("Profile")}</th>
                <th>{t("Model")}</th>
                <th>{t("Calls")}</th>
                <th>{t("Input")}</th>
                <th>{t("Output")}</th>
                <th>{t("Cost (EUR)")}</th>
              </tr>
            </thead>
            <tbody>
              {usage.map((u, i) => (
                <tr key={i}>
                  <td>{u.profile_name ?? u.profile ?? "—"}</td>
                  <td>{u.model ?? "—"}</td>
                  <td>{u.calls ?? 0}</td>
                  <td>{u.input_tokens ?? 0}</td>
                  <td>{u.output_tokens ?? 0}</td>
                  <td>{u.cost_eur != null ? Number(u.cost_eur).toFixed(2) : "—"}</td>
                </tr>
              ))}
              {usage.length === 0 && (
                <tr>
                  <td colSpan={6} className="text-muted-foreground">
                    {t("No data")}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>{t("Daily token usage")}</CardHeader>
        <CardContent className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-muted-foreground">
                <th>{t("Day")}</th>
                <th>{t("Input")}</th>
                <th>{t("Output")}</th>
                <th>{t("Cache read")}</th>
              </tr>
            </thead>
            <tbody>
              {daily.map((d, i) => (
                <tr key={i}>
                  <td>{d.day}</td>
                  <td>{d.input_tokens ?? 0}</td>
                  <td>{d.output_tokens ?? 0}</td>
                  <td>{d.cache_read_tokens ?? 0}</td>
                </tr>
              ))}
              {daily.length === 0 && (
                <tr>
                  <td colSpan={4} className="text-muted-foreground">
                    {t("No data")}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </CardContent>
      </Card>
      <div className="grid gap-4 md:grid-cols-2">
        <Card>
          <CardHeader>{t("Recent audit events")}</CardHeader>
          <CardContent className="space-y-1 text-sm">
            {audit.map((e) => (
              <div key={e.id} className="flex justify-between gap-2">
                <span>
                  {e.actor} · {e.action} · {e.target}
                </span>
                <span className="text-muted-foreground">{String(e.ts ?? "").slice(0, 19)}</span>
              </div>
            ))}
            {audit.length === 0 && <div className="text-muted-foreground">{t("No data")}</div>}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>{t("Recent evaluation runs")}</CardHeader>
          <CardContent className="space-y-1 text-sm">
            {evals.map((r) => (
              <div key={r.id} className="flex justify-between gap-2">
                <span>
                  {r.suite} · {r.prompt_version || "—"} · {r.verdict}
                </span>
                <span className="text-muted-foreground">{String(r.created_at ?? "").slice(0, 19)}</span>
              </div>
            ))}
            {evals.length === 0 && <div className="text-muted-foreground">{t("No data")}</div>}
          </CardContent>
        </Card>
      </div>
      <Card>
        <CardHeader>{t("Retention")}</CardHeader>
        <CardContent className="text-sm text-muted-foreground">
          {retention.enabled ? t("Enabled") : t("Disabled")} · {t("Activity")} {retention.activity_days}d ·{" "}
          {t("LLM records")} {retention.llm_records_days}d · {t("LLM usage")} {retention.llm_usage_days}d · {t("Audit")}{" "}
          {retention.audit_days}d
        </CardContent>
      </Card>
    </div>
  );
}
