"use client";

import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { api } from "@/lib/api";

export function OffensiveToolsPanel() {
  const [protocols, setProtocols] = React.useState<any[]>([]);
  const [vulndb, setVulndb] = React.useState<Record<string, unknown> | null>(null);
  const [auditPath, setAuditPath] = React.useState("");
  const [auditRepo, setAuditRepo] = React.useState("");
  const [auditBusy, setAuditBusy] = React.useState(false);
  const [auditFindings, setAuditFindings] = React.useState<any[] | null>(null);
  const [fofaQuery, setFofaQuery] = React.useState("");
  const [fofaBusy, setFofaBusy] = React.useState(false);
  const [fofaResult, setFofaResult] = React.useState<any | null>(null);
  const [implant, setImplant] = React.useState("i1");
  const [callback, setCallback] = React.useState("");
  const [platform, setPlatform] = React.useState("bash");
  const [payload, setPayload] = React.useState<any | null>(null);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    api
      .protocols()
      .then(setProtocols)
      .catch(() => undefined);
    api
      .vulndbVersion()
      .then(setVulndb)
      .catch(() => undefined);
  }, []);

  async function runAudit() {
    if (!auditPath.trim() && !auditRepo.trim()) return;
    setAuditBusy(true);
    setError("");
    try {
      const res = await api.scanAudit({
        path: auditPath.trim() || undefined,
        repo_url: auditRepo.trim() || undefined,
      });
      setAuditFindings(res.findings ?? []);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setAuditBusy(false);
    }
  }

  async function runFofa() {
    if (!fofaQuery.trim()) return;
    setFofaBusy(true);
    setError("");
    try {
      setFofaResult(await api.fofaPreview({ query: fofaQuery.trim(), page_size: 20, max_pages: 1 }));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setFofaBusy(false);
    }
  }

  async function generatePayload() {
    if (!callback.trim()) return;
    setError("");
    try {
      setPayload(await api.c2Payload({ implant_id: implant.trim() || "i1", platform, callback_url: callback.trim() }));
    } catch (e) {
      setError((e as Error).message);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("Offensive toolkit")}</CardTitle>
        <CardDescription>
          {t("Bundled protocol adapters, KEV catalog, white-box SAST scan, FOFA preview and C2 payload generation.")}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {error ? <p className="text-destructive text-xs">{error}</p> : null}
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <Badge variant="secondary">
            {t("Protocol adapters")}: {protocols.length}
          </Badge>
          {vulndb ? (
            <Badge variant="secondary">
              KEV: {String(vulndb.catalog_version ?? "?")} ({String(vulndb.count ?? "?")})
            </Badge>
          ) : null}
          <span className="text-muted-foreground">{protocols.map((p) => p.name).join(", ")}</span>
        </div>

        <div className="grid gap-3 lg:grid-cols-2">
          <div className="flex flex-col gap-2 rounded-md border p-3">
            <span className="text-xs font-medium">{t("White-box SAST scan")}</span>
            <Input
              placeholder={t("Local source path")}
              value={auditPath}
              onChange={(e) => setAuditPath(e.target.value)}
            />
            <Input
              placeholder={t("https://github.com/org/repo or https://gitlab.com/org/repo")}
              value={auditRepo}
              onChange={(e) => setAuditRepo(e.target.value)}
            />
            <div>
              <Button size="sm" onClick={() => void runAudit()} disabled={auditBusy}>
                {auditBusy ? t("Scanning…") : t("Run 57-rule scan")}
              </Button>
            </div>
            {auditFindings ? (
              <pre className="max-h-48 overflow-auto rounded bg-muted p-2 font-mono text-[11px]">
                {JSON.stringify(auditFindings.slice(0, 30), null, 2)}
              </pre>
            ) : null}
          </div>

          <div className="flex flex-col gap-2 rounded-md border p-3">
            <span className="text-xs font-medium">{t("FOFA asset preview")}</span>
            <Input
              placeholder={t("FOFA query (uses FOFA_EMAIL / FOFA_KEY server env)")}
              value={fofaQuery}
              onChange={(e) => setFofaQuery(e.target.value)}
            />
            <div>
              <Button size="sm" onClick={() => void runFofa()} disabled={fofaBusy}>
                {fofaBusy ? t("Querying…") : t("Preview assets")}
              </Button>
            </div>
            {fofaResult ? (
              <pre className="max-h-48 overflow-auto rounded bg-muted p-2 font-mono text-[11px]">
                {JSON.stringify(fofaResult, null, 2)}
              </pre>
            ) : null}
          </div>

          <div className="flex flex-col gap-2 rounded-md border p-3 lg:col-span-2">
            <span className="text-xs font-medium">{t("C2 payload generator")}</span>
            <div className="grid gap-2 sm:grid-cols-3">
              <Input placeholder="implant_id" value={implant} onChange={(e) => setImplant(e.target.value)} />
              <Input
                placeholder="platform: bash | powershell"
                value={platform}
                onChange={(e) => setPlatform(e.target.value)}
              />
              <Input
                placeholder="callback URL (http://127.0.0.1:9000)"
                value={callback}
                onChange={(e) => setCallback(e.target.value)}
              />
            </div>
            <div>
              <Button size="sm" onClick={() => void generatePayload()}>
                {t("Generate payload")}
              </Button>
            </div>
            {payload ? (
              <pre className="max-h-48 overflow-auto rounded bg-muted p-2 font-mono text-[11px] whitespace-pre-wrap">
                {`sha256: ${payload.sha256}\n\n${payload.script}`}
              </pre>
            ) : null}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
