import { useCallback, useEffect, useRef, useState } from "react";

import { alertStream, listAlerts } from "../lib/api";
import { SseParser } from "../lib/sse";
import type { Alert } from "../types";

export type StreamStatus = "connecting" | "live" | "reconnecting" | "offline";

export interface StreamControls {
  status: StreamStatus;
  lastError: string | null;
  reconnect: () => void;
}

export function useAlertStream(
  onAlert: (alert: Alert) => void,
  enabled: boolean = true
): StreamControls {
  const [status, setStatus] = useState<StreamStatus>("connecting");
  const [lastError, setLastError] = useState<string | null>(null);
  const [generation, setGeneration] = useState(0);
  const onAlertRef = useRef(onAlert);

  useEffect(() => {
    onAlertRef.current = onAlert;
  }, [onAlert]);

  const reconnect = useCallback(() => {
    setGeneration((value) => value + 1);
  }, []);

  useEffect(() => {
    if (!enabled) {
      setStatus("offline");
      return undefined;
    }
    let cancelled = false;
    let timer: number | undefined;
    let controller = new AbortController();
    let attempt = 0;

    const pollFallback = async (): Promise<void> => {
      try {
        const page = await listAlerts({ limit: 100 });
        for (const alert of page.items) {
          onAlertRef.current(alert);
        }
      } catch {
        return;
      }
    };

    const scheduleReconnect = (message: string): void => {
      attempt += 1;
      setStatus(attempt >= 3 ? "offline" : "reconnecting");
      setLastError(message);
      const delay = Math.min(15000, 1000 * Math.pow(2, Math.min(attempt, 4)));
      timer = window.setTimeout(() => {
        if (!cancelled) {
          controller = new AbortController();
          void connect();
        }
      }, delay);
    };

    const connect = async (): Promise<void> => {
      if (cancelled) {
        return;
      }
      setStatus(attempt === 0 ? "connecting" : "reconnecting");
      try {
        const response = await alertStream(controller.signal);
        if (!response.ok || response.body === null) {
          throw new Error("stream unavailable (" + response.status + ")");
        }
        attempt = 0;
        setStatus("live");
        setLastError(null);
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        const parser = new SseParser();
        while (!cancelled) {
          const { value, done } = await reader.read();
          if (done) {
            break;
          }
          for (const frame of parser.push(decoder.decode(value, { stream: true }))) {
            if (frame.event !== "alert") {
              continue;
            }
            try {
              onAlertRef.current(JSON.parse(frame.data) as Alert);
            } catch {
              setLastError("discarded a malformed alert frame");
            }
          }
        }
        if (!cancelled) {
          scheduleReconnect("stream closed");
          await pollFallback();
        }
      } catch (error) {
        if (cancelled) {
          return;
        }
        scheduleReconnect(error instanceof Error ? error.message : "stream failed");
        await pollFallback();
      }
    };

    void connect();

    return () => {
      cancelled = true;
      controller.abort();
      if (timer !== undefined) {
        window.clearTimeout(timer);
      }
    };
  }, [generation, enabled]);

  return { status, lastError, reconnect };
}
