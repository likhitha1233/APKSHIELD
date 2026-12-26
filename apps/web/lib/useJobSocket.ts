"use client";

import { useEffect, useRef, useState } from "react";
import type { WebSocketStatusMessage } from "./types";

const WS_URL = process.env.NEXT_PUBLIC_WS_URL ?? "ws://localhost:8000";

/**
 * Subscribes to the orchestrator's per-job WebSocket stream and returns the
 * most recent status message plus the full ordered history received this
 * session. Reconnects with backoff if the connection drops - a demo running
 * for the ~90s+ sandbox dwell window shouldn't die on one dropped frame.
 */
export function useJobSocket(jobId: string | null) {
  const [latest, setLatest] = useState<WebSocketStatusMessage | null>(null);
  const [history, setHistory] = useState<WebSocketStatusMessage[]>([]);
  const [connected, setConnected] = useState(false);
  const retryDelay = useRef(1000);

  useEffect(() => {
    if (!jobId) return;

    let socket: WebSocket | null = null;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let cancelled = false;

    function connect() {
      socket = new WebSocket(`${WS_URL}/ws/jobs/${jobId}`);

      socket.onopen = () => {
        if (cancelled) return;
        setConnected(true);
        retryDelay.current = 1000;
      };

      socket.onmessage = (event) => {
        if (cancelled) return;
        try {
          const message: WebSocketStatusMessage = JSON.parse(event.data);
          setLatest(message);
          setHistory((prev) => [...prev, message]);
        } catch {
          // Ignore malformed frames rather than crashing the pipeline view.
        }
      };

      socket.onclose = () => {
        if (cancelled) return;
        setConnected(false);
        retryTimer = setTimeout(() => {
          retryDelay.current = Math.min(retryDelay.current * 2, 15000);
          connect();
        }, retryDelay.current);
      };

      socket.onerror = () => {
        socket?.close();
      };
    }

    connect();

    return () => {
      cancelled = true;
      if (retryTimer) clearTimeout(retryTimer);
      socket?.close();
    };
  }, [jobId]);

  return { latest, history, connected };
}
