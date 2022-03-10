import type {
  Alert,
  Container,
  Page,
  ProcessResponse,
  Rule,
  RuleList,
  Stats
} from "../types";

const TOKEN_STORAGE_KEY = "sentinel.api.token";
let apiToken: string | null = null;

function tokenStorage(): Storage | null {
  try {
    if (typeof window === "undefined" || window.sessionStorage === undefined) {
      return null;
    }
    return window.sessionStorage;
  } catch {
    return null;
  }
}

export function setApiToken(token: string | null): void {
  const trimmed = token === null ? "" : token.trim();
  apiToken = trimmed === "" ? null : trimmed;
  const storage = tokenStorage();
  if (storage === null) {
    return;
  }
  try {
    if (apiToken === null) {
      storage.removeItem(TOKEN_STORAGE_KEY);
    } else {
      storage.setItem(TOKEN_STORAGE_KEY, apiToken);
    }
  } catch {
    return;
  }
}

export function getApiToken(): string | null {
  if (apiToken !== null) {
    return apiToken;
  }
  const storage = tokenStorage();
  if (storage === null) {
    return null;
  }
  try {
    const stored = storage.getItem(TOKEN_STORAGE_KEY);
    if (stored !== null && stored.trim() !== "") {
      apiToken = stored.trim();
      return apiToken;
    }
  } catch {
    return null;
  }
  return null;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

export function toQuery(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") {
      search.set(key, String(value));
    }
  }
  const encoded = search.toString();
  return encoded === "" ? "" : "?" + encoded;
}

async function fetchJson<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  headers.set("Accept", "application/json");
  if (init?.body !== undefined && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const token = getApiToken();
  if (token !== null) {
    headers.set("Authorization", "Bearer " + token);
  }
  const response = await fetch(path, { ...(init ?? {}), headers });
  if (!response.ok) {
    let code = "http_error";
    let message = "request failed with status " + response.status;
    try {
      const body = (await response.json()) as {
        error?: { code?: string; message?: string };
      };
      if (body.error?.code) {
        code = body.error.code;
      }
      if (body.error?.message) {
        message = body.error.message;
      }
    } catch {
      message = "request failed with status " + response.status;
    }
    throw new ApiError(message, response.status, code);
  }
  return (await response.json()) as T;
}

export interface AlertQuery {
  limit?: number;
  offset?: number;
  severity?: string;
  containerId?: string;
  ruleId?: string;
  minScore?: number;
}

export function listAlerts(query: AlertQuery = {}): Promise<Page<Alert>> {
  return fetchJson<Page<Alert>>(
    "/api/alerts" +
      toQuery({
        limit: query.limit ?? 50,
        offset: query.offset ?? 0,
        severity: query.severity,
        container_id: query.containerId,
        rule_id: query.ruleId,
        min_score: query.minScore
      })
  );
}

export function listRules(): Promise<RuleList> {
  return fetchJson<RuleList>("/api/rules");
}

export function setRuleEnabled(ruleId: string, enabled: boolean): Promise<Rule> {
  return fetchJson<Rule>("/api/rules/" + encodeURIComponent(ruleId), {
    method: "PATCH",
    body: JSON.stringify({ enabled })
  });
}

export function listContainers(): Promise<Container[]> {
  return fetchJson<Container[]>("/api/containers");
}

export function listProcesses(): Promise<ProcessResponse> {
  return fetchJson<ProcessResponse>("/api/processes");
}

export function getStats(): Promise<Stats> {
  return fetchJson<Stats>("/api/stats");
}

export function alertStream(signal: AbortSignal): Promise<Response> {
  const headers: Record<string, string> = { Accept: "text/event-stream" };
  const token = getApiToken();
  if (token !== null) {
    headers.Authorization = "Bearer " + token;
  }
  return fetch("/api/alerts/stream", { headers, signal });
}
