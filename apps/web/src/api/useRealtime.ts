import { useEffect, useRef, useState } from "react";
import { api } from "./client";

export interface RealtimeEvent {
  event_id: string;
  channel: string;
  event_type: string;
  is_simulation: boolean;
  published_at: string;
  payload: Record<string, any>;
}

export type WsStatus = "connected" | "reconnecting" | "stale";

export function useRealtime(enabled: boolean, onEvent?: (ev: RealtimeEvent) => void) {
  const [status, setStatus] = useState<WsStatus>("reconnecting");
  const [events, setEvents] = useState<RealtimeEvent[]>([]);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);
  const seenIds = useRef<Set<string>>(new Set());
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;

  useEffect(() => {
    if (!enabled) return;
    let ws: WebSocket | null = null;
    let timer: number | null = null;
    let attempt = 0;
    let unmounted = false;

    const connect = () => {
      if (unmounted) return;
      const token = api.getAccessToken();
      if (!token) {
        setStatus("stale");
        return;
      }
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const url = `${proto}//${window.location.host}/ws/stream?token=${encodeURIComponent(token)}`;
      ws = new WebSocket(url);

      ws.onopen = () => {
        attempt = 0;
        setStatus("connected");
      };

      ws.onmessage = (msg) => {
        try {
          const data = JSON.parse(msg.data);
          setLastUpdated(new Date().toISOString());
          if (data.event_type === "snapshot" && Array.isArray(data.events)) {
            const fresh: RealtimeEvent[] = [];
            for (const ev of data.events) {
              if (!seenIds.current.has(ev.event_id)) {
                seenIds.current.add(ev.event_id);
                fresh.push(ev);
              }
            }
            if (fresh.length) {
              setEvents((prev) => [...fresh.reverse(), ...prev].slice(0, 40));
            }
            return;
          }
          if (data.event_id && !seenIds.current.has(data.event_id)) {
            seenIds.current.add(data.event_id);
            setEvents((prev) => [data as RealtimeEvent, ...prev].slice(0, 40));
            onEventRef.current?.(data as RealtimeEvent);
          }
        } catch {
          // ignore malformed messages
        }
      };

      ws.onclose = () => {
        if (unmounted) return;
        setStatus(attempt > 1 ? "stale" : "reconnecting");
        const delay = Math.min(15000, 1000 * Math.pow(2, attempt));
        attempt += 1;
        timer = window.setTimeout(connect, delay);
      };

      ws.onerror = () => {
        ws?.close();
      };
    };

    connect();
    return () => {
      unmounted = true;
      if (timer) window.clearTimeout(timer);
      ws?.close();
    };
  }, [enabled]);

  return { status, events, lastUpdated };
}
