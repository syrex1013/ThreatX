"use client";

import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";

type Recording = {
  id: number;
  status: string;
  command: string;
  path: string;
  hash: string;
  created_at: string;
};

export function FindingRecordingsPanel({ findingId }: { findingId: string }) {
  const [items, setItems] = React.useState<Recording[] | null>(null);
  const [error, setError] = React.useState("");

  React.useEffect(() => {
    let active = true;
    api
      .findingRecordings(findingId)
      .then((rows) => {
        if (active) setItems(rows as Recording[]);
      })
      .catch((e) => {
        if (active) setError((e as Error).message);
      });
    return () => {
      active = false;
    };
  }, [findingId]);

  if (error) return <p className="text-destructive text-xs">{error}</p>;
  if (items === null) return null;
  if (items.length === 0) return null;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-sm">{t("Retest recordings")}</CardTitle>
        <CardDescription>
          {t("PoC replay recordings. Failed replays are discarded automatically; only successful recordings are kept.")}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col divide-y">
        {items.map((r) => (
          <div key={r.id} className="flex flex-wrap items-center gap-2 py-2 text-xs">
            <Badge
              variant={r.status === "recorded" ? "default" : r.status === "discarded" ? "destructive" : "secondary"}
            >
              {r.status}
            </Badge>
            <span className="text-muted-foreground">{r.created_at}</span>
            {r.path ? <code className="max-w-full truncate rounded bg-muted px-1.5 py-0.5">{r.path}</code> : null}
            {r.hash ? <code className="text-[10px] text-muted-foreground">{r.hash.slice(0, 12)}</code> : null}
          </div>
        ))}
      </CardContent>
    </Card>
  );
}
