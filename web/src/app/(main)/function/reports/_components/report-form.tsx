"use client";

import * as React from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import {
  Sheet,
  SheetClose,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Engagement, Finding, Report, ReportScopeKind, ReportStatus, Task } from "@/lib/types";

export interface ReportPreselect {
  taskId?: string;
  engagementId?: number;
}

interface ReportFormValues {
  title: string;
  scope_kind: ReportScopeKind;
  target_name: string;
  client_name: string;
  tester_name: string;
  tester_email: string;
  scope_urls: string;
  auth_note: string;
  methodology: string;
  report_date: string;
  status: ReportStatus;
  planning_text: string;
  execution_text: string;
  reporting_text: string;
  additional_notes: string;
}

function valuesFromReport(report?: Report | null): ReportFormValues {
  return {
    title: report?.title ?? "",
    scope_kind: report?.scope_kind ?? "task",
    target_name: report?.target_name ?? "",
    client_name: report?.client_name ?? "",
    tester_name: report?.tester_name ?? "",
    tester_email: report?.tester_email ?? "",
    scope_urls: report?.scope_urls ?? "",
    auth_note: report?.auth_note ?? "",
    methodology: report?.methodology ?? "",
    report_date: report?.report_date ?? "",
    status: report?.status ?? "draft",
    planning_text: report?.planning_text ?? "",
    execution_text: report?.execution_text ?? "",
    reporting_text: report?.reporting_text ?? "",
    additional_notes: report?.additional_notes ?? "",
  };
}

export function ReportFormSheet({
  open,
  onOpenChange,
  report,
  tasks,
  engagements,
  preselect,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  report?: Report | null;
  tasks: Task[];
  engagements: Engagement[];
  preselect?: ReportPreselect | null;
  onSaved: (report: Report) => void;
}) {
  const editing = report != null;
  const [values, setValues] = React.useState<ReportFormValues>(() => valuesFromReport(report));
  const [scopeId, setScopeId] = React.useState<string>("");
  const [candidates, setCandidates] = React.useState<Finding[]>([]);
  const [selected, setSelected] = React.useState<Set<string>>(new Set());
  const [candidatesLoading, setCandidatesLoading] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const sheetContentRef = React.useRef<HTMLDivElement>(null);

  React.useEffect(() => {
    if (!open) return;
    const base = valuesFromReport(report);
    if (!report && preselect) {
      if (preselect.taskId) {
        base.scope_kind = "task";
        setScopeId(preselect.taskId);
      } else if (preselect.engagementId != null) {
        base.scope_kind = "engagement";
        setScopeId(String(preselect.engagementId));
      } else {
        setScopeId("");
      }
    } else {
      setScopeId(
        report?.task_id != null
          ? String(report.task_id)
          : report?.engagement_id != null
            ? String(report.engagement_id)
            : "",
      );
    }
    setValues(base);
    setCandidates([]);
    setSelected(new Set());
  }, [open, report, preselect]);

  React.useEffect(() => {
    if (!open || editing || !scopeId) return;
    let cancelled = false;
    setCandidatesLoading(true);
    const params = values.scope_kind === "task" ? { taskId: scopeId } : { engagementId: Number(scopeId) };
    api
      .reportCandidates(params)
      .then((r) => {
        if (cancelled) return;
        setCandidates(r.findings);
        setSelected(new Set(r.findings.map((f) => f.finding_id ?? f.id)));
      })
      .catch((error) => {
        if (!cancelled) toast.error(t("Failed to load findings: {error}", { error: (error as Error).message }));
      })
      .finally(() => {
        if (!cancelled) setCandidatesLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [editing, open, scopeId, values.scope_kind]);

  function setScopeKind(kind: ReportScopeKind) {
    setValues((prev) => ({ ...prev, scope_kind: kind }));
    setScopeId("");
    setCandidates([]);
    setSelected(new Set());
  }

  function toggleFinding(id: string, checked: boolean) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  }

  async function submit() {
    const title = values.title.trim();
    if (!title) {
      toast.error(t("Title required"));
      return;
    }
    setSaving(true);
    try {
      const common = {
        target_name: values.target_name,
        client_name: values.client_name,
        tester_name: values.tester_name,
        tester_email: values.tester_email,
        scope_urls: values.scope_urls,
        auth_note: values.auth_note,
        methodology: values.methodology,
        report_date: values.report_date || undefined,
        status: values.status,
      };
      let saved: Report;
      if (editing && report) {
        saved = await api.updateReport(report.id, {
          ...common,
          title,
          planning_text: values.planning_text,
          execution_text: values.execution_text,
          reporting_text: values.reporting_text,
          additional_notes: values.additional_notes,
        });
        toast.success(t("Save"));
      } else {
        if (!scopeId) {
          toast.error(t("Select a task or engagement"));
          return;
        }
        saved = await api.createReport({
          ...common,
          title,
          scope_kind: values.scope_kind,
          task_id: values.scope_kind === "task" ? Number(scopeId) : null,
          engagement_id: values.scope_kind === "engagement" ? Number(scopeId) : null,
          finding_ids: [...selected].map(Number),
        });
        toast.success(t("New report"));
      }
      onOpenChange(false);
      onSaved(saved);
    } catch (error) {
      toast.error(t(editing ? "Save failed: {error}" : "Create failed: {error}", { error: (error as Error).message }));
    } finally {
      setSaving(false);
    }
  }

  const textField = (
    id: string,
    label: string,
    key: keyof ReportFormValues,
    opts?: { textarea?: boolean; placeholder?: string; description?: string; type?: string },
  ) => (
    <Field key={key}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      {opts?.textarea ? (
        <Textarea
          id={id}
          className="min-h-24"
          placeholder={opts.placeholder}
          value={values[key] as string}
          onChange={(e) => setValues((prev) => ({ ...prev, [key]: e.target.value }))}
        />
      ) : (
        <Input
          id={id}
          type={opts?.type}
          className="h-11 sm:h-9"
          placeholder={opts?.placeholder}
          value={values[key] as string}
          onChange={(e) => setValues((prev) => ({ ...prev, [key]: e.target.value }))}
        />
      )}
      {opts?.description ? <FieldDescription>{opts.description}</FieldDescription> : null}
    </Field>
  );

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        ref={sheetContentRef}
        className="grid h-full w-full! max-w-none! grid-rows-[auto_minmax(0,1fr)_auto] gap-0 overflow-hidden p-0 sm:w-[36rem]! sm:max-w-[36rem]!"
      >
        <SheetHeader className="border-b p-6">
          <SheetTitle>{editing ? t("Edit report") : t("New report")}</SheetTitle>
          <SheetDescription>{t("Reports")}</SheetDescription>
        </SheetHeader>
        <div className="min-h-0 overflow-y-auto p-6">
          <div className="grid gap-5">
            {textField("report-title", t("Title"), "title")}

            {!editing ? (
              <>
                <Field>
                  <FieldLabel htmlFor="report-scope-kind">{t("Scope")}</FieldLabel>
                  <Select value={values.scope_kind} onValueChange={(v) => setScopeKind(v as ReportScopeKind)}>
                    <SelectTrigger id="report-scope-kind" className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="task">{t("Task")}</SelectItem>
                      <SelectItem value="engagement">{t("Engagement")}</SelectItem>
                    </SelectContent>
                  </Select>
                </Field>
                <Field>
                  <FieldLabel htmlFor="report-scope-picker">
                    {values.scope_kind === "task" ? t("Task") : t("Engagement")}
                  </FieldLabel>
                  <Select value={scopeId || undefined} onValueChange={setScopeId}>
                    <SelectTrigger id="report-scope-picker" className="w-full">
                      <SelectValue placeholder={t("Select")} />
                    </SelectTrigger>
                    <SelectContent>
                      {values.scope_kind === "task"
                        ? tasks.map((task) => (
                            <SelectItem key={task.id} value={task.id}>
                              {(task.name ?? "").trim() || task.description}
                            </SelectItem>
                          ))
                        : engagements.map((eng) => (
                            <SelectItem key={eng.id} value={String(eng.id)}>
                              {eng.name}
                            </SelectItem>
                          ))}
                    </SelectContent>
                  </Select>
                </Field>
                {scopeId ? (
                  <Field>
                    <FieldLabel>{t("Findings")}</FieldLabel>
                    <FieldDescription>{t("Verified findings only")}</FieldDescription>
                    {candidatesLoading ? (
                      <p className="text-muted-foreground text-sm">{t("Loading…")}</p>
                    ) : candidates.length === 0 ? (
                      <p className="text-muted-foreground text-sm">{t("No verified findings")}</p>
                    ) : (
                      <div className="grid gap-2">
                        {candidates.map((f) => {
                          const id = f.finding_id ?? f.id;
                          return (
                            <label key={id} htmlFor={`report-finding-${id}`} className="flex items-start gap-2 text-sm">
                              <Checkbox
                                id={`report-finding-${id}`}
                                checked={selected.has(id)}
                                onCheckedChange={(c) => toggleFinding(id, c === true)}
                              />
                              <span>
                                <span className="font-medium">{f.name?.trim() || f.vulnclass}</span>{" "}
                                <span className="text-muted-foreground">({f.severity})</span>
                              </span>
                            </label>
                          );
                        })}
                      </div>
                    )}
                  </Field>
                ) : null}
              </>
            ) : null}

            {textField("report-target", t("Target name"), "target_name")}
            {textField("report-client", t("Client"), "client_name")}
            {textField("report-tester-name", t("Tester name"), "tester_name")}
            {textField("report-tester-email", t("Tester email"), "tester_email")}
            {textField("report-scope-urls", t("Scope URLs"), "scope_urls", {
              textarea: true,
              description: t("One URL per line"),
            })}
            {textField("report-auth", t("HTTP Basic Auth"), "auth_note")}
            {textField("report-methodology", t("Methodology"), "methodology")}
            {textField("report-date", t("Report date"), "report_date", { type: "date" })}

            <Field>
              <FieldLabel htmlFor="report-status">{t("Status")}</FieldLabel>
              <Select
                value={values.status}
                onValueChange={(status) => setValues((prev) => ({ ...prev, status: status as ReportStatus }))}
              >
                <SelectTrigger id="report-status" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="draft">{t("Draft")}</SelectItem>
                  <SelectItem value="final">{t("Final")}</SelectItem>
                </SelectContent>
              </Select>
            </Field>

            {editing ? (
              <>
                {textField("report-planning", t("Planning"), "planning_text", { textarea: true })}
                {textField("report-execution", t("Execution"), "execution_text", { textarea: true })}
                {textField("report-reporting", t("Reporting"), "reporting_text", { textarea: true })}
                {textField("report-notes", t("Additional Notes"), "additional_notes", {
                  textarea: true,
                  description: t("One bullet per line"),
                })}
              </>
            ) : null}
          </div>
        </div>
        <SheetFooter className="flex-row justify-end gap-2 border-t p-4">
          <SheetClose asChild>
            <Button type="button" variant="outline" disabled={saving}>
              {t("Cancel")}
            </Button>
          </SheetClose>
          <Button type="button" disabled={saving} onClick={() => void submit()}>
            {saving ? t("Loading…") : t(editing ? "Save" : "New report")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
