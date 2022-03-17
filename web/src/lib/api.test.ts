import { afterEach, describe, expect, it, vi } from "vitest";

import {
  ApiError,
  alertStream,
  getApiToken,
  listAlerts,
  listProcesses,
  setApiToken,
  setRuleEnabled,
  toQuery
} from "./api";

function jsonResponse(body: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body
  } as unknown as Response;
}

afterEach(() => {
  setApiToken(null);
  vi.unstubAllGlobals();
});

describe("API client", () => {
  it("encodes only defined query parameters", () => {
    expect(toQuery({ limit: 25, offset: 0, severity: undefined, container_id: "abc" })).toBe(
      "?limit=25&offset=0&container_id=abc"
    );
    expect(toQuery({})).toBe("");
  });

  it("builds the paginated alert request", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ items: [], total: 0, limit: 25, offset: 50 }));
    vi.stubGlobal("fetch", fetchMock);
    const page = await listAlerts({
      limit: 25,
      offset: 50,
      severity: "critical",
      containerId: "container-web",
      minScore: 80
    });
    expect(page.total).toBe(0);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toContain("/api/alerts?");
    expect(url).toContain("limit=25");
    expect(url).toContain("offset=50");
    expect(url).toContain("severity=critical");
    expect(url).toContain("container_id=container-web");
    expect(url).toContain("min_score=80");
    expect((init.headers as Headers).get("Accept")).toBe("application/json");
  });

  it("requests the process tree", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue(jsonResponse({ generated_at: "2022-02-16T12:00:00Z", count: 0, nodes: [] }));
    vi.stubGlobal("fetch", fetchMock);
    const response = await listProcesses();
    expect(response.count).toBe(0);
    expect(fetchMock.mock.calls[0][0]).toBe("/api/processes");
  });

  it("sends PATCH updates for rule toggles", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ id: "rule-1", enabled: false }));
    vi.stubGlobal("fetch", fetchMock);
    const updated = await setRuleEnabled("rule-1", false);
    expect(updated.enabled).toBe(false);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("/api/rules/rule-1");
    expect(init.method).toBe("PATCH");
    expect(init.body).toBe('{"enabled":false}');
    expect((init.headers as Headers).get("Content-Type")).toBe("application/json");
  });

  it("maps structured error payloads to ApiError", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        jsonResponse({ error: { code: "not_found", message: "rule not found" } }, 404)
      )
    );
    await expect(setRuleEnabled("missing", false)).rejects.toMatchObject({
      name: "ApiError",
      status: 404,
      code: "not_found",
      message: "rule not found"
    });
  });

  it("stores a bearer token and attaches it to API requests", async () => {
    setApiToken("supersecret-token");
    expect(getApiToken()).toBe("supersecret-token");
    const fetchMock = vi
      .fn()
      .mockResolvedValue(jsonResponse({ items: [], total: 0, limit: 25, offset: 0 }));
    vi.stubGlobal("fetch", fetchMock);
    await listAlerts({ limit: 25 });
    const init = fetchMock.mock.calls[0][1] as RequestInit;
    expect((init.headers as Headers).get("Authorization")).toBe("Bearer supersecret-token");
  });

  it("attaches the bearer token to the SSE request and never puts it in a URL", async () => {
    setApiToken("supersecret-token");
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, body: {} } as unknown as Response);
    vi.stubGlobal("fetch", fetchMock);
    await alertStream(new AbortController().signal);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("/api/alerts/stream");
    expect(url).not.toContain("token=");
    expect((init.headers as Record<string, string>).Authorization).toBe(
      "Bearer supersecret-token"
    );
  });

  it("clears a stored token", () => {
    setApiToken("supersecret-token");
    setApiToken(null);
    expect(getApiToken()).toBeNull();
  });

  it("falls back to a generic error for non-JSON bodies", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: false,
        status: 502,
        json: async () => {
          throw new Error("not json");
        }
      } as unknown as Response)
    );
    await expect(listProcesses()).rejects.toBeInstanceOf(ApiError);
  });
});
