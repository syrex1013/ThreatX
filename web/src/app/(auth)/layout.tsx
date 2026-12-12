import type { ReactNode } from "react";

import { PageTransition } from "@/components/page-transition";

export default function AuthLayout({ children }: { readonly children: ReactNode }) {
  return <PageTransition>{children}</PageTransition>;
}
