"use client";

import * as React from "react";

import { CompanyPicker, companyScopeSummary } from "@/app/(main)/function/tasks/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { t } from "@/i18n";
import type { Company, Engagement } from "@/lib/types";

export function CompaniesTab({
  engagement,
  companies,
  onSaveCompanies,
  savingCompanies,
}: {
  engagement: Engagement;
  companies: Company[];
  onSaveCompanies: (companyIDs: number[]) => Promise<void>;
  savingCompanies: boolean;
}) {
  const [manageOpen, setManageOpen] = React.useState(false);
  const [draftCompanyIDs, setDraftCompanyIDs] = React.useState<number[]>([]);
  const companiesByID = React.useMemo(() => new Map(companies.map((c) => [c.id, c])), [companies]);
  const linkedCompanies = engagement.company_ids
    .map((companyID) => companiesByID.get(companyID))
    .filter((c): c is Company => !!c);

  return (
    <>
      <Card>
        <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-3">
          <CardTitle className="text-base">{t("Companies")}</CardTitle>
          <Button
            size="sm"
            variant="outline"
            onClick={() => {
              setDraftCompanyIDs([...(engagement.company_ids ?? [])]);
              setManageOpen(true);
            }}
          >
            {t("Manage companies")}
          </Button>
        </CardHeader>
        <CardContent>
          {linkedCompanies.length === 0 ? (
            <p className="text-muted-foreground text-sm">—</p>
          ) : (
            <div className="flex flex-wrap gap-2">
              {linkedCompanies.map((company) => (
                <Badge key={company.id} variant="secondary" className="max-w-full whitespace-normal">
                  <span className="font-medium">{company.name}</span>
                  <span className="ml-1 font-normal text-muted-foreground">· {companyScopeSummary(company)}</span>
                </Badge>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Dialog open={manageOpen} onOpenChange={setManageOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>{t("Manage companies")}</DialogTitle>
            <DialogDescription>{t("Linked companies")}</DialogDescription>
          </DialogHeader>
          <CompanyPicker companies={companies} value={draftCompanyIDs} onValueChange={setDraftCompanyIDs} />
          <DialogFooter>
            <Button variant="outline" onClick={() => setManageOpen(false)}>
              {t("Cancel")}
            </Button>
            <Button
              disabled={savingCompanies}
              onClick={() =>
                void onSaveCompanies(draftCompanyIDs).then(() => {
                  setManageOpen(false);
                })
              }
            >
              {t("Save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
