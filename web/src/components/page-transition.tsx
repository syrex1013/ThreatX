"use client";

import type { ReactNode } from "react";

import { usePathname } from "next/navigation";

import { motion, useReducedMotion } from "framer-motion";

export function PageTransition({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const reduce = useReducedMotion();

  if (reduce) return <div className="workspace-view">{children}</div>;

  return (
    <motion.div
      key={pathname}
      data-enter=""
      className="workspace-view"
      initial={{ opacity: 0, y: 4 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.18, ease: "easeOut" }}
    >
      {children}
    </motion.div>
  );
}
