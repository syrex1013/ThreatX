"use client";

import * as React from "react";

import { DownloadIcon, FileTextIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";

const PLATFORMS = ["hackerone", "bugcrowd", "immunefi", "generic"] as const;

export function FindingEvidenceActions({ findingId }: { findingId: string }) {
  const [platform, setPlatform] = React.useState<(typeof PLATFORMS)[number]>("hackerone");
  const [busy, setBusy] = React.useState(false);
  const [reportBusy, setReportBusy] = React.useState(false);
  const [markdown, setMarkdown] = React.useState("");
  const [redacted, setRedacted] = React.useState("");
  const [duplicates, setDuplicates] = React.useState<any[]>([]);

  async function downloadBundle() {
    setBusy(true);
    try {
      await api.downloadFindingEvidenceBundle(findingId);
      toast.success(t("Evidence bundle downloaded"));
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function prepareReport() {
    setReportBusy(true);
    try {
      const res = await api.findingReportAssistant(findingId, platform);
      setMarkdown(res.markdown || "");
      setRedacted(res.redacted_markdown || "");
      setDuplicates(res.duplicates || []);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setReportBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-sm">{t("Evidence bundle & report assistant")}</CardTitle>
        <CardDescription>
          {t(
            "Download a signed evidence zip (HAR, raw captures, curl replay, manifest) or prepare a platform submission with duplicate checks.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="outline" disabled={busy} onClick={() => void downloadBundle()}>
            <DownloadIcon /> {busy ? t("Preparing…") : t("Download signed evidence bundle")}
          </Button>
          <select
            className="h-8 rounded-md border bg-background px-2 text-xs"
            value={platform}
            onChange={(e) => setPlatform(e.target.value as (typeof PLATFORMS)[number])}
          >
            {PLATFORMS.map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </select>
          <Button size="sm" disabled={reportBusy} onClick={() => void prepareReport()}>
            <FileTextIcon /> {reportBusy ? t("Generating…") : t("Prepare submission")}
          </Button>
        </div>
        {duplicates.length > 0 ? (
          <div className="rounded-md border bg-muted/30 p-2 text-xs">
            <b>{t("Possible duplicates")}:</b>{" "}
            {duplicates
              .slice(0, 5)
              .map((d: any) => `#${d.id} (${Math.round((d.score || 0) * 100)}%)`)
              .join(", ")}
          </div>
        ) : null}
        {markdown ? (
          <div className="grid gap-2">
            <Textarea className="min-h-48 font-mono text-xs" readOnly value={redacted || markdown} />
            <div className="flex justify-end">
              <Button
                size="sm"
                variant="outline"
                onClick={() => {
                  void navigator.clipboard?.writeText(redacted || markdown);
                  toast.success(t("Submission copied"));
                }}
              >
                {t("Copy redacted submission")}
              </Button>
            </div>
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}
