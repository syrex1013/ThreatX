import type { ReactNode } from "react";

import { PageTransition } from "@/components/page-transition";
import { t } from "@/i18n";

export default function AuthLayout({ children }: { readonly children: ReactNode }) {
  return (
    <PageTransition>
      <div className="auth-screen min-h-dvh bg-background md:grid md:grid-cols-[1fr_420px]">
        <aside
          className="auth-screen relative hidden border-r border-border/50 bg-muted/20 md:flex md:flex-col md:justify-end md:p-10 lg:p-14"
          aria-label="ThreatX"
        >
          <div className="relative z-[1] mt-auto flex flex-col gap-4">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src="/logo.svg" alt="" width={56} height={56} className="size-14" aria-hidden />
            <p className="text-2xl font-semibold tracking-tight text-foreground">ThreatX</p>
          </div>
        </aside>
        <div className="relative flex min-h-dvh flex-col md:min-h-dvh md:overflow-y-auto">
          <a className="workspace-skip" href="#auth-content">
            {t("Skip to content")}
          </a>
          <div className="flex flex-1 flex-col justify-center p-5 sm:p-8 md:p-8 lg:p-10">
            <div className="mb-6 flex justify-center md:sr-only md:mb-0">
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img src="/logo.svg" alt="ThreatX" width={44} height={44} className="size-11" />
            </div>
            {children}
          </div>
        </div>
      </div>
    </PageTransition>
  );
}