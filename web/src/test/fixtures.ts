import type { Alert, ProcessNode, Rule } from "../types";

export function makeAlert(overrides: Partial<Alert> = {}): Alert {
  const base: Alert = {
    id: "alert-1",
    rule_id: "interactive-shell-in-web",
    rule_name: "Interactive shell inside a web container",
    kind: "exec",
    severity: "high",
    score: 82,
    container_id: "container-web",
    container_name: "web-frontend",
    pid: 101,
    comm: "bash",
    summary: "bash executed in web-frontend: bash -i",
    details: {},
    event_id: "event-1",
    count: 1,
    first_seen: "2022-02-16T12:00:00.000+00:00",
    last_seen: "2022-02-16T12:00:00.000+00:00",
    tags: ["execution"]
  };
  return { ...base, ...overrides };
}

export function makeNode(overrides: Partial<ProcessNode> = {}): ProcessNode {
  const base: ProcessNode = {
    pid: 100,
    ppid: 1,
    comm: "nginx",
    uid: 101,
    container_id: "container-web",
    argv: ["nginx", "-g", "daemon off;"],
    exe: "/usr/sbin/nginx"
  };
  return { ...base, ...overrides };
}

export function makeRule(overrides: Partial<Rule> = {}): Rule {
  const base: Rule = {
    id: "interactive-shell-in-web",
    name: "Interactive shell inside a web container",
    description: "A shell binary executed inside a web container.",
    kind: "exec",
    severity: "high",
    score: 72,
    enabled: true,
    tags: ["execution"],
    match: { comm_in: ["bash", "sh"] },
    allowlist: [],
    aggregation: { group_by: "container", window_seconds: 120 }
  };
  return { ...base, ...overrides };
}
