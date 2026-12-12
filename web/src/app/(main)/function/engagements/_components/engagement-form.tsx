"use client";

import * as React from "react";

import { toast } from "sonner";

import { CompanyPicker } from "@/app/(main)/function/tasks/page";
import { Button } from "@/components/ui/button";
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
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { parseCompanyScopeText } from "@/lib/company-scope";
import type { Company, Engagement, EngagementStatus } from "@/lib/types";

export type EngagementFormValues = {
  name: string;
  description: string;
  status: EngagementStatus;
  hackerone_username: string;
  bug_bounty: boolean;
  program_url: string;
  bugcrowd_username: string;
  program_platform: string;
  program_fetched_at?: string;
  program_fetch_error: string;
  program_hosts: string[];
  starts_on: string;
  ends_on: string;
  company_ids: number[];
};

function platformFromProgramURL(raw: string): string {
  const value = raw.trim();
  if (!value) return "";
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" || url.username || url.password) return "";
    const host = url.hostname.toLowerCase();
    if (host === "bugcrowd.com" || host.endsWith(".bugcrowd.com")) return "bugcrowd";
    if (host === "hackerone.com" || host.endsWith(".hackerone.com")) return "hackerone";
  } catch {
    return "";
  }
  return "";
}

function valuesFromEngagement(engagement?: Engagement | null): EngagementFormValues {
  return {
    name: engagement?.name ?? "",
    description: engagement?.description ?? "",
    status: engagement?.status ?? "active",
    hackerone_username: engagement?.hackerone_username ?? "",
    bug_bounty: engagement?.bug_bounty ?? false,
    program_url: engagement?.program_url ?? "",
    bugcrowd_username: engagement?.bugcrowd_username ?? "",
    program_platform: engagement?.program_platform ?? "",
    program_fetched_at: engagement?.program_fetched_at,
    program_fetch_error: engagement?.program_fetch_error ?? "",
    program_hosts: engagement?.program_hosts ?? [],
    starts_on: engagement?.starts_on ?? "",
    ends_on: engagement?.ends_on ?? "",
    company_ids: engagement?.company_ids ?? [],
  };
}

export function EngagementFormSheet({
  open,
  onOpenChange,
  engagement,
  companies,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  engagement?: Engagement | null;
  companies: Company[];
  onSaved: (engagement: Engagement) => void;
}) {
  const editing = engagement != null;
  const [values, setValues] = React.useState<EngagementFormValues>(() => valuesFromEngagement(engagement));
  const [saving, setSaving] = React.useState(false);
  const [companiesState, setCompaniesState] = React.useState(companies);
  const [showNewCompany, setShowNewCompany] = React.useState(false);
  const [newCompanyName, setNewCompanyName] = React.useState("");
  const [newCompanyScope, setNewCompanyScope] = React.useState("");
  const [creatingCompany, setCreatingCompany] = React.useState(false);
  const [refetching, setRefetching] = React.useState(false);
  const sheetContentRef = React.useRef<HTMLDivElement>(null);

  // biome-ignore lint/correctness/useExhaustiveDependencies: companies intentionally read on open only; inline creates extend local state.
  React.useEffect(() => {
    if (open) {
      setValues(valuesFromEngagement(engagement));
      setCompaniesState(companies);
      setShowNewCompany(false);
      setNewCompanyName("");
      setNewCompanyScope("");
    }
  }, [open, engagement]);

  async function createInlineCompany() {
    const name = newCompanyName.trim();
    if (!name) {
      toast.error(t("Name cannot be empty"));
      return;
    }
    setCreatingCompany(true);
    try {
      const rules = newCompanyScope.trim() ? parseCompanyScopeText(newCompanyScope).rules : [];
      const res = await api.createCompany(name, rules);
      let company: Company | undefined;
      try {
        company = (await api.companies()).find((c) => c.id === res.id);
      } catch {
        company = undefined;
      }
      company = company ?? { id: res.id, name, asset_count: 0 };
      setCompaniesState((prev) => (prev.some((c) => c.id === company!.id) ? prev : [...prev, company!]));
      setValues((prev) =>
        prev.company_ids.includes(company!.id) ? prev : { ...prev, company_ids: [...prev.company_ids, company!.id] },
      );
      setShowNewCompany(false);
      setNewCompanyName("");
      setNewCompanyScope("");
      toast.success(t("Company created, {added} scopes added", { added: res.scope_added ?? rules.length }));
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setCreatingCompany(false);
    }
  }

  async function refetchProgram() {
    if (!engagement) return;
    setRefetching(true);
    try {
      const refetched = await api.refetchEngagementProgram(engagement.id);
      setValues((prev) => ({
        ...prev,
        bug_bounty: refetched.bug_bounty,
        program_url: refetched.program_url,
        program_platform: refetched.program_platform,
        program_fetched_at: refetched.program_fetched_at,
        program_fetch_error: refetched.program_fetch_error,
        program_hosts: refetched.program_hosts ?? [],
      }));
      toast.success(t("Save"));
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setRefetching(false);
    }
  }

  async function submit() {
    const name = values.name.trim();
    if (!name) {
      toast.error(t("Name cannot be empty"));
      return;
    }
    if (values.bug_bounty && !values.program_url.trim()) {
      toast.error(t("Program URL is required when bug bounty is enabled"));
      return;
    }
    if (values.program_url.trim() && !platformFromProgramURL(values.program_url)) {
      toast.error(t("Program URL must be a bugcrowd.com or hackerone.com URL"));
      return;
    }
    if (values.starts_on && values.ends_on && values.ends_on < values.starts_on) {
      toast.error(t("Ends on must be on or after Starts on"));
      return;
    }
    setSaving(true);
    try {
      const starts_on = values.starts_on || null;
      const ends_on = values.ends_on || null;
      let saved: Engagement;
      if (editing && engagement) {
        saved = await api.updateEngagement(engagement.id, {
          name,
          description: values.description,
          status: values.status,
          hackerone_username: values.hackerone_username.trim(),
          bug_bounty: values.bug_bounty,
          program_url: values.program_url.trim(),
          bugcrowd_username: values.bugcrowd_username.trim(),
          starts_on,
          ends_on,
        });
        const prev = [...(engagement.company_ids ?? [])].sort().join(",");
        const next = [...values.company_ids].sort().join(",");
        if (prev !== next) {
          saved = await api.setEngagementCompanies(engagement.id, values.company_ids);
        }
        toast.success(t("Save"));
      } else {
        saved = await api.createEngagement({
          name,
          description: values.description,
          status: values.status,
          hackerone_username: values.hackerone_username.trim(),
          bug_bounty: values.bug_bounty,
          program_url: values.program_url.trim(),
          bugcrowd_username: values.bugcrowd_username.trim(),
          starts_on,
          ends_on,
          company_ids: values.company_ids,
        });
        toast.success(t("New engagement"));
      }
      onOpenChange(false);
      onSaved(saved);
    } catch (error) {
      toast.error(t(editing ? "Save failed: {error}" : "Create failed: {error}", { error: (error as Error).message }));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        ref={sheetContentRef}
        className="grid h-full w-full! max-w-none! grid-rows-[auto_minmax(0,1fr)_auto] gap-0 overflow-hidden p-0 sm:w-[32rem]! sm:max-w-[32rem]!"
      >
        <SheetHeader className="border-b p-6">
          <SheetTitle>{editing ? t("Edit engagement") : t("New engagement")}</SheetTitle>
          <SheetDescription>{t("Linked companies")}</SheetDescription>
        </SheetHeader>
        <div className="min-h-0 overflow-y-auto p-6">
          <div className="grid gap-5">
            <Field>
              <FieldLabel htmlFor="engagement-name">{t("Name")}</FieldLabel>
              <Input
                id="engagement-name"
                className="h-11 sm:h-9"
                value={values.name}
                onChange={(e) => setValues((prev) => ({ ...prev, name: e.target.value }))}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="engagement-description">{t("Description")}</FieldLabel>
              <Textarea
                id="engagement-description"
                className="min-h-24"
                value={values.description}
                onChange={(e) => setValues((prev) => ({ ...prev, description: e.target.value }))}
              />
            </Field>
            <div className="grid gap-5 rounded-md border p-4">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <FieldLabel htmlFor="engagement-bug-bounty">{t("Bug bounty program")}</FieldLabel>
                  <FieldDescription>
                    {t(
                      "Fetch and enforce the program's published guidelines and scope in every task in this engagement.",
                    )}
                  </FieldDescription>
                </div>
                <Switch
                  id="engagement-bug-bounty"
                  checked={values.bug_bounty}
                  onCheckedChange={(bug_bounty) => setValues((prev) => ({ ...prev, bug_bounty }))}
                />
              </div>
              {values.bug_bounty ? (
                <Field>
                  <FieldLabel htmlFor="engagement-program-url">{t("Program URL")}</FieldLabel>
                  <Input
                    id="engagement-program-url"
                    className="h-11 sm:h-9"
                    placeholder="https://hackerone.com/<program>"
                    value={values.program_url}
                    onChange={(e) => setValues((prev) => ({ ...prev, program_url: e.target.value }))}
                  />
                  <FieldDescription>
                    {platformFromProgramURL(values.program_url)
                      ? platformFromProgramURL(values.program_url)
                      : t("Enter a bugcrowd.com or hackerone.com URL")}
                  </FieldDescription>
                </Field>
              ) : null}
              <div className={values.bug_bounty ? "grid gap-5 sm:grid-cols-2" : "grid gap-5"}>
                <Field>
                  <FieldLabel htmlFor="engagement-hackerone-username">{t("HackerOne username")}</FieldLabel>
                  <Input
                    id="engagement-hackerone-username"
                    className="h-11 sm:h-9"
                    placeholder="username"
                    value={values.hackerone_username}
                    onChange={(e) => setValues((prev) => ({ ...prev, hackerone_username: e.target.value }))}
                  />
                </Field>
                {values.bug_bounty ? (
                  <Field>
                    <FieldLabel htmlFor="engagement-bugcrowd-username">{t("Bugcrowd username")}</FieldLabel>
                    <Input
                      id="engagement-bugcrowd-username"
                      className="h-11 sm:h-9"
                      placeholder="username"
                      value={values.bugcrowd_username}
                      onChange={(e) => setValues((prev) => ({ ...prev, bugcrowd_username: e.target.value }))}
                    />
                  </Field>
                ) : null}
              </div>
              <FieldDescription>
                {t("Shown to planner and worker agents; test accounts are named HackerOne <username>.")}
              </FieldDescription>
              {values.bug_bounty ? (
                <>
                  <FieldDescription>
                    {t(
                      "Test logins <username>@wearehackerone.com and <username>@bugcrowdninja.com are seeded (sealed) into every task in this engagement.",
                    )}
                  </FieldDescription>
                  {editing && values.program_fetched_at ? (
                    <div className="grid gap-2">
                      <FieldDescription>
                        {t("Program fetched at")} {values.program_fetched_at}
                        {values.program_fetch_error ? (
                          <span className="text-destructive"> — {values.program_fetch_error}</span>
                        ) : null}
                      </FieldDescription>
                      <div>
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={refetching}
                          onClick={() => void refetchProgram()}
                        >
                          {t("Refetch program")}
                        </Button>
                      </div>
                    </div>
                  ) : editing ? null : (
                    <FieldDescription>
                      {t("Guidelines and scope are fetched from the program page after save.")}
                    </FieldDescription>
                  )}
                </>
              ) : null}
            </div>
            <Field>
              <FieldLabel htmlFor="engagement-status">{t("Status")}</FieldLabel>
              <Select
                value={values.status}
                onValueChange={(status) => setValues((prev) => ({ ...prev, status: status as EngagementStatus }))}
              >
                <SelectTrigger id="engagement-status" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="active">{t("Active")}</SelectItem>
                  <SelectItem value="archived">{t("Archived")}</SelectItem>
                </SelectContent>
              </Select>
            </Field>
            <div className="grid gap-5 sm:grid-cols-2">
              <Field>
                <FieldLabel htmlFor="engagement-starts-on">{t("Starts on")}</FieldLabel>
                <Input
                  id="engagement-starts-on"
                  type="date"
                  className="h-11 sm:h-9"
                  value={values.starts_on}
                  onChange={(e) => setValues((prev) => ({ ...prev, starts_on: e.target.value }))}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="engagement-ends-on">{t("Ends on")}</FieldLabel>
                <Input
                  id="engagement-ends-on"
                  type="date"
                  className="h-11 sm:h-9"
                  value={values.ends_on}
                  onChange={(e) => setValues((prev) => ({ ...prev, ends_on: e.target.value }))}
                />
              </Field>
            </div>
            <Field>
              <FieldLabel htmlFor="task-companies">{t("Linked companies")}</FieldLabel>
              <CompanyPicker
                companies={companiesState}
                value={values.company_ids}
                onValueChange={(company_ids) => setValues((prev) => ({ ...prev, company_ids }))}
                portalContainer={sheetContentRef}
              />
              <FieldDescription>{t("Companies")}</FieldDescription>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="w-fit px-0"
                onClick={() => setShowNewCompany((prev) => !prev)}
              >
                {t("New company")}
              </Button>
              {showNewCompany ? (
                <div className="grid gap-3 rounded-md border p-3">
                  <Field>
                    <FieldLabel htmlFor="engagement-new-company-name">{t("Name")}</FieldLabel>
                    <Input
                      id="engagement-new-company-name"
                      className="h-11 sm:h-9"
                      value={newCompanyName}
                      onChange={(e) => setNewCompanyName(e.target.value)}
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="engagement-new-company-scope">{t("Scope")}</FieldLabel>
                    <Textarea
                      id="engagement-new-company-scope"
                      className="min-h-20"
                      value={newCompanyScope}
                      onChange={(e) => setNewCompanyScope(e.target.value)}
                    />
                  </Field>
                  <div className="flex justify-end gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={creatingCompany}
                      onClick={() => setShowNewCompany(false)}
                    >
                      {t("Cancel")}
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      disabled={creatingCompany}
                      onClick={() => void createInlineCompany()}
                    >
                      {creatingCompany ? t("Loading…") : t("Create")}
                    </Button>
                  </div>
                </div>
              ) : null}
            </Field>
          </div>
        </div>
        <SheetFooter className="flex-row justify-end gap-2 border-t p-4">
          <SheetClose asChild>
            <Button type="button" variant="outline" disabled={saving}>
              {t("Cancel")}
            </Button>
          </SheetClose>
          <Button type="button" disabled={saving} onClick={() => void submit()}>
            {saving ? t("Loading…") : t(editing ? "Save" : "New engagement")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
