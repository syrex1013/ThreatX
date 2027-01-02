"use client";

import { useCallback, useEffect, useState } from "react";

import { PageHeader } from "@/components/page-header";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { api } from "@/lib/api";

type Dict = Record<string, any>;

export default function IssueIntegrationsPage() {
  const [items, setItems] = useState<Dict[]>([]);
  const [name, setName] = useState("");
  const [kind, setKind] = useState("github");
  const [config, setConfig] = useState("{}");
  const [msg, setMsg] = useState("");

  const load = useCallback(() => {
    api
      .integrations()
      .then((r) => setItems(r.integrations ?? []))
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function save() {
    setMsg("");
    try {
      const parsed = JSON.parse(config || "{}");
      await api.saveIntegration({ name, kind, config: parsed, enabled: true });
      setName("");
      setConfig("{}");
      setMsg(t("Integration saved"));
      load();
    } catch (e) {
      setMsg(String(e));
    }
  }

  return (
    <div className="space-y-4 p-6">
      <PageHeader
        title={t("Issue integrations")}
        description={t("GitHub Issues, Jira, Slack and generic webhooks for findings")}
      />
      {msg && <div className="text-sm text-muted-foreground">{msg}</div>}
      <Card>
        <CardHeader>{t("Add integration")}</CardHeader>
        <CardContent className="space-y-2">
          <Input placeholder={t("Name")} value={name} onChange={(e) => setName(e.target.value)} />
          <select
            className="w-full rounded border bg-background px-2 py-1 text-sm"
            value={kind}
            onChange={(e) => setKind(e.target.value)}
          >
            <option value="github">github</option>
            <option value="jira">jira</option>
            <option value="slack">slack</option>
            <option value="generic">generic</option>
          </select>
          <textarea
            className="h-28 w-full rounded border bg-background p-2 font-mono text-xs"
            value={config}
            onChange={(e) => setConfig(e.target.value)}
            placeholder='{"token":"...","repo":"owner/repo"}'
          />
          <Button onClick={save}>{t("Save")}</Button>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>{t("Configured integrations")}</CardHeader>
        <CardContent className="space-y-2 text-sm">
          {items.map((it) => (
            <div key={it.id} className="flex items-center justify-between gap-2">
              <span>
                {it.name} · {it.kind} {it.enabled ? "" : `· ${t("Disabled")}`}
              </span>
              <Button size="sm" variant="outline" onClick={() => api.deleteIntegration(it.id).then(load)}>
                {t("Delete")}
              </Button>
            </div>
          ))}
          {items.length === 0 && <div className="text-muted-foreground">{t("No data")}</div>}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>{t("SARIF export")}</CardHeader>
        <CardContent className="text-sm text-muted-foreground">
          {t("Findings can be exported as SARIF 2.1 at")} <code>/api/reports/sarif?task_id=&lt;id&gt;</code>
        </CardContent>
      </Card>
    </div>
  );
}
