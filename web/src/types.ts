export type Severity = "low" | "medium" | "high" | "critical";

export interface Alert {
  id: string;
  rule_id: string;
  rule_name: string;
  kind: string;
  severity: Severity;
  score: number;
  container_id: string | null;
  container_name: string | null;
  pid: number;
  comm: string;
  summary: string;
  details: Record<string, unknown>;
  event_id: string;
  count: number;
  first_seen: string;
  last_seen: string;
  tags: string[];
}

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface ProcessNode {
  pid: number;
  ppid: number;
  comm: string;
  uid: number;
  container_id: string | null;
  argv: string[];
  exe: string | null;
}

export interface ProcessResponse {
  generated_at: string;
  count: number;
  nodes: ProcessNode[];
}

export interface RuleMatch {
  [key: string]: unknown;
}

export interface Rule {
  id: string;
  name: string;
  description: string;
  kind: string;
  severity: Severity;
  score: number;
  enabled: boolean;
  tags: string[];
  match: RuleMatch;
  allowlist: RuleMatch[];
  aggregation: {
    group_by: string;
    window_seconds: number;
  };
}

export interface RuleList {
  version: number;
  scoring: Record<string, number>;
  rules: Rule[];
}

export interface Container {
  id: string;
  name: string;
  image: string;
  labels: Record<string, string>;
  alert_count: number;
  alert_events: number;
  first_seen: string | null;
  last_seen: string | null;
}

export interface TopRule {
  rule_id: string;
  rule_name: string;
  count: number;
}

export interface Stats {
  total_events: number;
  total_alerts: number;
  total_containers: number;
  by_severity: Record<Severity, number>;
  top_rules: TopRule[];
  top_containers: Array<{ container_id: string; count: number }>;
  events_last_hour: number;
  engine: Record<string, unknown>;
  monitor: Record<string, unknown>;
}
