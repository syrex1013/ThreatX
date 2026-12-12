"use client";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import type { Engagement } from "@/lib/types";

export function ProgramTab({
  engagement,
  onRefetchProgram,
}: {
  engagement: Engagement;
  onRefetchProgram: () => Promise<void>;
}) {
  if (!engagement.bug_bounty) return null;

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-3">
        <CardTitle className="text-base">{t("Bug bounty program")}</CardTitle>
        <Button size="sm" variant="outline" onClick={() => void onRefetchProgram()}>
          {t("Refetch program")}
        </Button>
      </CardHeader>
      <CardContent className="space-y-2 text-sm">
        <p>
          {t("Platform")}: {engagement.program_platform || "—"}
        </p>
        {engagement.program_url ? (
          <p>
            <a href={engagement.program_url} target="_blank" rel="noopener noreferrer" className="hover:underline">
              {engagement.program_url}
            </a>
          </p>
        ) : null}
        {engagement.hackerone_username ? (
          <p className="text-muted-foreground">
            {t("HackerOne username")}: @{engagement.hackerone_username}
          </p>
        ) : null}
        {engagement.bugcrowd_username ? (
          <p className="text-muted-foreground">
            {t("Bugcrowd username")}: @{engagement.bugcrowd_username}
          </p>
        ) : null}
        <p className="text-muted-foreground">
          {t("In-scope hosts")} ({(engagement.program_hosts ?? []).length}):{" "}
          {(engagement.program_hosts ?? []).slice(0, 20).join(", ") || "—"}
        </p>
        {engagement.program_fetched_at ? (
          <p className="text-muted-foreground">
            {t("Program fetched at")} {engagement.program_fetched_at}
            {engagement.program_fetch_error ? (
              <span className="text-destructive"> — {engagement.program_fetch_error}</span>
            ) : null}
          </p>
        ) : engagement.program_fetch_error ? (
          <p className="text-destructive">{engagement.program_fetch_error}</p>
        ) : null}
      </CardContent>
    </Card>
  );
}
