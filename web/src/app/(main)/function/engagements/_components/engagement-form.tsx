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
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Company, Engagement, EngagementStatus } from "@/lib/types";

export type EngagementFormValues = {
  name: string;
  description: string;
  status: EngagementStatus;
  hackerone_username: string;
  starts_on: string;
  ends_on: string;
  company_ids: number[];
};

function valuesFromEngagement(engagement?: Engagement | null): EngagementFormValues {
  return {
    name: engagement?.name ?? "",
    description: engagement?.description ?? "",
    status: engagement?.status ?? "active",
    hackerone_username: engagement?.hackerone_username ?? "",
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
  const sheetContentRef = React.useRef<HTMLDivElement>(null);

  React.useEffect(() => {
    if (open) setValues(valuesFromEngagement(engagement));
  }, [open, engagement]);

  async function submit() {
    const name = values.name.trim();
    if (!name) {
      toast.error(t("Name cannot be empty"));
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
            <Field>
              <FieldLabel htmlFor="engagement-hackerone-username">{t("HackerOne username")}</FieldLabel>
              <Input
                id="engagement-hackerone-username"
                className="h-11 sm:h-9"
                placeholder="username"
                value={values.hackerone_username}
                onChange={(e) => setValues((prev) => ({ ...prev, hackerone_username: e.target.value }))}
              />
              <FieldDescription>
                {t("Shown to planner and worker agents; test accounts are named HackerOne <username>.")}
              </FieldDescription>
            </Field>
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
                companies={companies}
                value={values.company_ids}
                onValueChange={(company_ids) => setValues((prev) => ({ ...prev, company_ids }))}
                portalContainer={sheetContentRef}
              />
              <FieldDescription>{t("Companies")}</FieldDescription>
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
