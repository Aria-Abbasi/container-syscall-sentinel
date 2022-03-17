import { describe, expect, it } from "vitest";

import { makeAlert } from "../test/fixtures";
import { formatRelativeTime, formatScore, mergeAlert, mergeAlerts } from "./alerts";

describe("alert feed helpers", () => {
  it("inserts a new alert ordered by last_seen", () => {
    const older = makeAlert({ id: "older", last_seen: "2022-02-16T12:00:00.000+00:00" });
    const newer = makeAlert({ id: "newer", last_seen: "2022-02-16T12:05:00.000+00:00" });
    expect(mergeAlert([older], newer).map((alert) => alert.id)).toEqual(["newer", "older"]);
  });

  it("updates an existing aggregate without duplicating it", () => {
    const first = makeAlert({ id: "aggregate", count: 1 });
    const updated = makeAlert({
      id: "aggregate",
      count: 3,
      last_seen: "2022-02-16T12:04:00.000+00:00"
    });
    const feed = mergeAlert([first], updated);
    expect(feed).toHaveLength(1);
    expect(feed[0].count).toBe(3);
    expect(feed[0].last_seen).toBe("2022-02-16T12:04:00.000+00:00");
  });

  it("merges batches and trims the feed to the maximum size", () => {
    const existing = [makeAlert({ id: "a", last_seen: "2022-02-16T12:01:00.000+00:00" })];
    const incoming = [
      makeAlert({ id: "b", last_seen: "2022-02-16T12:02:00.000+00:00" }),
      makeAlert({ id: "c", last_seen: "2022-02-16T12:03:00.000+00:00" })
    ];
    const feed = mergeAlerts(existing, incoming, 2);
    expect(feed.map((alert) => alert.id)).toEqual(["c", "b"]);
  });

  it("formats relative timestamps across scales", () => {
    const now = new Date("2022-02-16T12:10:00.000Z");
    expect(formatRelativeTime("2022-02-16T12:09:55.000Z", now)).toBe("just now");
    expect(formatRelativeTime("2022-02-16T12:09:20.000Z", now)).toBe("40s ago");
    expect(formatRelativeTime("2022-02-16T12:05:00.000Z", now)).toBe("5m ago");
    expect(formatRelativeTime("2022-02-16T09:10:00.000Z", now)).toBe("3h ago");
    expect(formatRelativeTime("2022-02-14T12:10:00.000Z", now)).toBe("2d ago");
  });

  it("returns unknown for unparseable timestamps", () => {
    expect(formatRelativeTime("not-a-date")).toBe("unknown");
  });

  it("rounds scores for display", () => {
    expect(formatScore(82.4)).toBe("82");
    expect(formatScore(100)).toBe("100");
  });
});
