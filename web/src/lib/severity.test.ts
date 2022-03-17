import { describe, expect, it } from "vitest";

import { makeAlert } from "../test/fixtures";
import { countBySeverity, filterAlerts, highestSeverity, severityRank } from "./severity";

const alerts = [
  makeAlert({
    id: "alert-critical",
    severity: "critical",
    container_id: "container-web",
    comm: "cat",
    summary: "cat opened /etc/shadow",
    tags: ["credential-access"],
    last_seen: "2022-02-16T12:03:00.000+00:00"
  }),
  makeAlert({
    id: "alert-high",
    severity: "high",
    container_id: "container-worker",
    container_name: "worker",
    comm: "curl",
    summary: "curl connected to 8.8.8.8:4444/tcp",
    last_seen: "2022-02-16T12:02:00.000+00:00"
  }),
  makeAlert({
    id: "alert-medium",
    severity: "medium",
    container_id: "container-worker",
    container_name: "worker",
    comm: "apt-get",
    summary: "apt-get executed",
    last_seen: "2022-02-16T12:01:00.000+00:00"
  })
];

describe("severity helpers", () => {
  it("ranks critical above high above medium above low", () => {
    expect(severityRank("critical")).toBeGreaterThan(severityRank("high"));
    expect(severityRank("high")).toBeGreaterThan(severityRank("medium"));
    expect(severityRank("medium")).toBeGreaterThan(severityRank("low"));
  });

  it("filters by selected severities", () => {
    const filtered = filterAlerts(alerts, {
      severities: ["critical", "medium"],
      containerId: null,
      query: ""
    });
    expect(filtered.map((alert) => alert.id)).toEqual(["alert-critical", "alert-medium"]);
  });

  it("filters by container", () => {
    const filtered = filterAlerts(alerts, {
      severities: [],
      containerId: "container-worker",
      query: ""
    });
    expect(filtered.map((alert) => alert.id)).toEqual(["alert-high", "alert-medium"]);
  });

  it("searches summary, comm, rule name, and tags", () => {
    const bySummary = filterAlerts(alerts, {
      severities: [],
      containerId: null,
      query: "shadow"
    });
    expect(bySummary.map((alert) => alert.id)).toEqual(["alert-critical"]);

    const byTag = filterAlerts(alerts, {
      severities: [],
      containerId: null,
      query: "credential-access"
    });
    expect(byTag.map((alert) => alert.id)).toEqual(["alert-critical"]);

    const byComm = filterAlerts(alerts, { severities: [], containerId: null, query: "APT" });
    expect(byComm.map((alert) => alert.id)).toEqual(["alert-medium"]);
  });

  it("returns every alert when no filter is active", () => {
    expect(filterAlerts(alerts, { severities: [], containerId: null, query: "  " })).toHaveLength(3);
  });

  it("counts alerts per severity", () => {
    expect(countBySeverity(alerts)).toEqual({ low: 0, medium: 1, high: 1, critical: 1 });
  });

  it("finds the highest severity and handles empty lists", () => {
    expect(highestSeverity(alerts)).toBe("critical");
    expect(highestSeverity([alerts[2]])).toBe("medium");
    expect(highestSeverity([])).toBeNull();
  });
});
