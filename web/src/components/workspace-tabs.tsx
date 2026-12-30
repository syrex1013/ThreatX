"use client";

import type { ReactNode } from "react";

import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { cn } from "@/lib/utils";

export type WorkspaceTabDef = {
  value: string;
  label: ReactNode;
  badge?: ReactNode;
  content: ReactNode;
};

export function WorkspaceTabs({
  value,
  onValueChange,
  tabs,
  className,
}: {
  value: string;
  onValueChange: (v: string) => void;
  tabs: WorkspaceTabDef[];
  className?: string;
}) {
  return (
    <Tabs value={value} onValueChange={onValueChange} className={cn("min-w-0 gap-4", className)} data-slot="workspace-tabs">
      <div className="sticky top-0 z-10 -mx-1 bg-background/95 px-1 pb-2 backdrop-blur-sm">
        <TabsList variant="line" className="h-auto w-full justify-start gap-1 overflow-x-auto p-0">
          {tabs.map((tab) => (
            <TabsTrigger key={tab.value} value={tab.value} className="shrink-0 whitespace-nowrap">
              {tab.label}
              {tab.badge}
            </TabsTrigger>
          ))}
        </TabsList>
      </div>
      {tabs.map((tab) => (
        <TabsContent key={tab.value} value={tab.value} className="min-w-0 focus-visible:outline-none">
          {tab.content}
        </TabsContent>
      ))}
    </Tabs>
  );
}