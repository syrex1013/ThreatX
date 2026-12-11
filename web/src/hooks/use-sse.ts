"use client";

import { useEffect, useRef, useState } from "react";

import { openSSE } from "@/lib/api";
import type { SSEStream } from "@/lib/sse";

export type SSEConnState = "connected" | "reconnecting" | "idle";

/** Thin connection-state wrapper around openSSE. Named-event listeners stay at the call site. */
export function useSSE(
  path: string | null,
  handlers?: { onMessage?: (e: MessageEvent) => void },
): { state: SSEConnState; close: () => void } {
  const [state, setState] = useState<SSEConnState>(path ? "reconnecting" : "idle");
  const streamRef = useRef<SSEStream | null>(null);
  const onMessageRef = useRef(handlers?.onMessage);
  onMessageRef.current = handlers?.onMessage;

  useEffect(() => {
    if (!path) {
      setState("idle");
      streamRef.current?.close();
      streamRef.current = null;
      return;
    }

    const stream = openSSE(path);
    streamRef.current = stream;
    setState("reconnecting");
    stream.onopen = () => setState("connected");
    stream.onerror = () => setState("reconnecting");
    stream.onmessage = (e) => onMessageRef.current?.(e);

    return () => {
      stream.close();
      if (streamRef.current === stream) streamRef.current = null;
    };
  }, [path]);

  return {
    state,
    close: () => {
      streamRef.current?.close();
      streamRef.current = null;
      setState("idle");
    },
  };
}
