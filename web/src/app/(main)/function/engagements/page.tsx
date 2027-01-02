"use client";

import * as React from "react";

import Link from "next/link";

import { PencilIcon, PlusIcon, SearchIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { EngagementFormSheet } from "@/app/(main)/function/engagements/_components/engagement-form";
import { companyScopeSummary } from "@/app/(main)/function/tasks/page";
import { PageHeader } from "@/components/page-header";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Company, Engagement } from "@/lib/types";
import { refreshOnUIEvents } from "@/lib/ui-events";

function dateRangeText(engagement: Engagement): string {
  if (!engagement.starts_on && !engagement.ends_on) return "—";
  return `${engagement.starts_on ?? "—"} – ${engagement.ends_on ?? "—"}`;
}

export default function EngagementsPage() {
  const [engagements, setEngagements] = React.useState<Engagement[]>([]);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  const [search, setSearch] = React.useState("");
  const [formOpen, setFormOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<Engagement | null>(null);
  const [deleting, setDeleting] = React.useState<Engagement | null>(null);

  const companiesByID = React.useMemo(() => new Map(companies.map((c) => [c.id, c])), [companies]);

  const refresh = React.useCallback(() => {
    return Promise.all([api.engagements(), api.companies()])
      .then(([nextEngagements, nextCompanies]) => {
        setEngagements(nextEngagements);
        setCompanies(nextCompanies);
      })
      .catch((error) => {
        toast.error(t("Failed to load engagements"));
        console.error(error);
      })
      .finally(() => setLoaded(true));
  }, []);

  React.useEffect(() => {
    void refresh();
  }, [refresh]);

  React.useEffect(() => refreshOnUIEvents(["engagements", "assets"], refresh, 5000), [refresh]);

  const filtered = React.useMemo(() => {
    const q = search.trim().toLocaleLowerCase();
    if (!q) return engagements;
    return engagements.filter((item) => {
      const searchable = [
        item.name,
        item.description,
        item.hackerone_username,
        item.bugcrowd_username,
        item.program_platform,
        ...item.company_ids.map((id) => companiesByID.get(id)?.name ?? ""),
      ];
      return searchable.some((value) => value.toLocaleLowerCase().includes(q));
    });
  }, [companiesByID, engagements, search]);

  async function confirmDelete() {
    if (!deleting) return;
    try {
      await api.deleteEngagement(deleting.id);
      toast.success(t("Delete"));
      setDeleting(null);
      void refresh();
    } catch (error) {
      toast.error(t("Delete failed: {error}", { error: (error as Error).message }));
    }
  }

  const activeCount = engagements.filter((item) => item.status === "active").length;
  const archivedCount = engagements.filter((item) => item.status === "archived").length;
  const totalTasks = engagements.reduce((sum, item) => sum + (item.task_count ?? 0), 0);

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <PageHeader
        title={t("Engagements")}
        actions={
          <Button
            size="sm"
            onClick={() => {
              setEditing(null);
              setFormOpen(true);
            }}
          >
            <PlusIcon data-icon="inline-start" />
            {t("New engagement")}
          </Button>
        }
      />

      <div className="mb-3 grid gap-3 sm:grid-cols-3">
        <Card className="px-4 py-3">
          <p className="text-muted-foreground text-xs">{t("Active")}</p>
          <p className="font-semibold text-xl tabular-nums">{activeCount}</p>
        </Card>
        <Card className="px-4 py-3">
          <p className="text-muted-foreground text-xs">{t("Archived")}</p>
          <p className="font-semibold text-xl tabular-nums">{archivedCount}</p>
        </Card>
        <Card className="px-4 py-3">
          <p className="text-muted-foreground text-xs">{t("Total tasks")}</p>
          <p className="font-semibold text-xl tabular-nums">{totalTasks}</p>
        </Card>
      </div>

      <div className="mb-3 flex items-center gap-2">
        <div className="relative max-w-sm flex-1">
          <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            className="h-9 pl-8"
            placeholder={t("Search engagements")}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
      </div>

      <Card className="flex min-h-0 flex-1 flex-col overflow-hidden py-0">
        <div className="min-h-0 flex-1 overflow-auto">
          <Table>
            <TableHeader className="sticky top-0 z-10 bg-card">
              <TableRow>
                <TableHead>{t("Name")}</TableHead>
                <TableHead>{t("Status")}</TableHead>
                <TableHead>{t("Starts on")}</TableHead>
                <TableHead>{t("Companies")}</TableHead>
                <TableHead className="w-24 text-right">{t("Tasks")}</TableHead>
                <TableHead className="w-36 text-right">{t("Actions")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {filtered.map((engagement) => {
                const linked = engagement.company_ids
                  .map((id) => companiesByID.get(id))
                  .filter((c): c is Company => !!c);
                const visible = linked.slice(0, 3);
                const more = linked.length - visible.length;
                return (
                  <TableRow key={engagement.id}>
                    <TableCell>
                      <Link
                        href={`/function/engagements/detail?id=${engagement.id}`}
                        className="font-medium hover:underline"
                      >
                        {engagement.name}
                      </Link>
                      {engagement.hackerone_username ? (
                        <div className="text-muted-foreground text-xs">@{engagement.hackerone_username}</div>
                      ) : null}
                    </TableCell>
                    <TableCell>
                      <Badge variant={engagement.status === "active" ? "default" : "secondary"}>
                        {engagement.status === "active" ? t("Active") : t("Archived")}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-muted-foreground text-sm">{dateRangeText(engagement)}</TableCell>
                    <TableCell>
                      {visible.length === 0 ? (
                        <span className="text-muted-foreground text-xs">—</span>
                      ) : (
                        <div className="flex flex-wrap gap-1">
                          {visible.map((company) => (
                            <Badge
                              key={company.id}
                              variant="secondary"
                              className="max-w-[10rem] truncate"
                              title={companyScopeSummary(company)}
                            >
                              {company.name}
                            </Badge>
                          ))}
                          {more > 0 && (
                            <Badge variant="outline" className="tabular-nums">
                              +{more}
                            </Badge>
                          )}
                        </div>
                      )}
                    </TableCell>
                    <TableCell className="text-right text-sm tabular-nums">{engagement.task_count}</TableCell>
                    <TableCell className="text-right">
                      <div className="flex items-center justify-end gap-1.5">
                        <Button
                          variant="ghost"
                          size="icon"
                          className="size-7"
                          aria-label={t("Edit engagement")}
                          onClick={() => {
                            setEditing(engagement);
                            setFormOpen(true);
                          }}
                        >
                          <PencilIcon className="size-3.5" />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          className="size-7 text-muted-foreground hover:text-destructive"
                          aria-label={t("Delete")}
                          onClick={() => setDeleting(engagement)}
                        >
                          <Trash2Icon className="size-3.5" />
                        </Button>
                      </div>
                    </TableCell>
                  </TableRow>
                );
              })}
              {loaded && filtered.length === 0 && (
                <TableRow>
                  <TableCell colSpan={6} className="py-10 text-center text-muted-foreground text-sm">
                    {t("No engagements yet.")}
                  </TableCell>
                </TableRow>
              )}
              {!loaded && (
                <TableRow>
                  <TableCell colSpan={6} className="py-10 text-center text-muted-foreground text-sm">
                    {t("Loading…")}
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </div>
      </Card>

      <EngagementFormSheet
        open={formOpen}
        onOpenChange={setFormOpen}
        engagement={editing}
        companies={companies}
        onSaved={() => refresh()}
      />

      <AlertDialog open={deleting != null} onOpenChange={(open) => !open && setDeleting(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("Delete engagement?")}</AlertDialogTitle>
            <AlertDialogDescription>
              {t("Tasks in this engagement will become unassigned. Companies are not affected.")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={() => void confirmDelete()}>{t("Delete")}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
