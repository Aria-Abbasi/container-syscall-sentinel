import type { Alert, Severity } from "../types";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

export const SEVERITY_RANK: Record<Severity, number> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3
};

export interface AlertFilter {
  severities: Severity[];
  containerId: string | null;
  query: string;
}

export function severityRank(severity: Severity): number {
  return SEVERITY_RANK[severity];
}

export function filterAlerts(alerts: Alert[], filter: AlertFilter): Alert[] {
  const query = filter.query.trim().toLowerCase();
  return alerts.filter((alert) => {
    if (filter.severities.length > 0 && !filter.severities.includes(alert.severity)) {
      return false;
    }
    if (filter.containerId !== null && alert.container_id !== filter.containerId) {
      return false;
    }
    if (query === "") {
      return true;
    }
    const haystack = [
      alert.comm,
      alert.summary,
      alert.rule_name,
      alert.container_name ?? "",
      alert.severity,
      alert.tags.join(" ")
    ]
      .join(" ")
      .toLowerCase();
    return haystack.includes(query);
  });
}

export function countBySeverity(alerts: Alert[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { low: 0, medium: 0, high: 0, critical: 0 };
  for (const alert of alerts) {
    counts[alert.severity] += 1;
  }
  return counts;
}

export function highestSeverity(alerts: Alert[]): Severity | null {
  let best: Severity | null = null;
  for (const alert of alerts) {
    if (best === null || severityRank(alert.severity) > severityRank(best)) {
      best = alert.severity;
    }
  }
  return best;
}
