"use client";

import { useEffect } from "react";

import { getHomeRoute } from "@/lib/operator-preferences";

export default function Home() {
  useEffect(() => {
    window.location.replace(getHomeRoute());
  }, []);
  return null;
}