import type { Alert } from "../types";

export const MAX_FEED_SIZE = 250;

export function compareAlerts(a: Alert, b: Alert): number {
  const byTime = b.last_seen.localeCompare(a.last_seen);
  if (byTime !== 0) {
    return byTime;
  }
  return a.id.localeCompare(b.id);
}

export function mergeAlert(alerts: Alert[], incoming: Alert, maxSize: number = MAX_FEED_SIZE): Alert[] {
  const index = alerts.findIndex((item) => item.id === incoming.id);
  const next = alerts.slice();
  if (index === -1) {
    next.push(incoming);
  } else {
    next[index] = incoming;
  }
  next.sort(compareAlerts);
  return next.slice(0, maxSize);
}

export function mergeAlerts(
  alerts: Alert[],
  incoming: Alert[],
  maxSize: number = MAX_FEED_SIZE
): Alert[] {
  return incoming.reduce((current, alert) => mergeAlert(current, alert, maxSize), alerts);
}

export function formatRelativeTime(iso: string, now: Date = new Date()): string {
  const timestamp = Date.parse(iso);
  if (Number.isNaN(timestamp)) {
    return "unknown";
  }
  const seconds = Math.max(0, Math.round((now.getTime() - timestamp) / 1000));
  if (seconds < 10) {
    return "just now";
  }
  if (seconds < 60) {
    return seconds + "s ago";
  }
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) {
    return minutes + "m ago";
  }
  const hours = Math.floor(minutes / 60);
  if (hours < 24) {
    return hours + "h ago";
  }
  const days = Math.floor(hours / 24);
  return days + "d ago";
}

export function formatScore(score: number): string {
  return Math.round(score).toString();
}
