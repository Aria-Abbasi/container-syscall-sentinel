import { useCallback, useEffect, useMemo, useState } from "react";

import { AlertFeed } from "./components/AlertFeed";
import { ContainerList } from "./components/ContainerList";
import { ProcessTree } from "./components/ProcessTree";
import { RuleInspector } from "./components/RuleInspector";
import { SeverityFilter } from "./components/SeverityFilter";
import { StatsBar } from "./components/StatsBar";
import { StatusPill } from "./components/StatusPill";
import { TokenGate } from "./components/TokenGate";
import { useAlertStream } from "./hooks/useAlertStream";
import { mergeAlert, mergeAlerts } from "./lib/alerts";
import {
  ApiError,
  getStats,
  listAlerts,
  listContainers,
  listProcesses,
  listRules,
  setApiToken,
  setRuleEnabled
} from "./lib/api";
import { countBySeverity, filterAlerts, highestSeverity } from "./lib/severity";
import { buildProcessTree } from "./lib/tree";
import type { Alert, Container, ProcessNode, Rule, Severity, Stats } from "./types";

const PAGE_SIZE = 50;

export default function App(): JSX.Element {
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [rules, setRules] = useState<Rule[]>([]);
  const [containers, setContainers] = useState<Container[]>([]);
  const [processes, setProcesses] = useState<ProcessNode[]>([]);
  const [stats, setStats] = useState<Stats | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [feedError, setFeedError] = useState<string | null>(null);
  const [ruleError, setRuleError] = useState<string | null>(null);
  const [pendingRuleId, setPendingRuleId] = useState<string | null>(null);
  const [selectedSeverities, setSelectedSeverities] = useState<Severity[]>([]);
  const [selectedContainer, setSelectedContainer] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [tab, setTab] = useState<"alerts" | "rules">("alerts");
  const [hasMore, setHasMore] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [refreshToken, setRefreshToken] = useState(0);
  const [tokenRequired, setTokenRequired] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const handleAlert = useCallback((alert: Alert) => {
    setAlerts((current) => mergeAlert(current, alert));
  }, []);

  const stream = useAlertStream(handleAlert, !tokenRequired);

  const handleToken = useCallback(
    (token: string) => {
      setApiToken(token);
      setTokenRequired(false);
      setAuthError(null);
      setLoadError(null);
      setRefreshToken((value) => value + 1);
      stream.reconnect();
    },
    [stream.reconnect]
  );

  const load = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const [alertPage, ruleList, containerList, processResponse, statsPayload] =
        await Promise.all([
          listAlerts({ limit: PAGE_SIZE }),
          listRules(),
          listContainers(),
          listProcesses(),
          getStats()
        ]);
      setAlerts((current) => mergeAlerts(current, alertPage.items));
      setHasMore(alertPage.items.length < alertPage.total);
      setRules(ruleList.rules);
      setContainers(containerList);
      setProcesses(processResponse.nodes);
      setStats(statsPayload);
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        setTokenRequired(true);
        setAuthError(error.message);
      } else {
        setLoadError(error instanceof Error ? error.message : "failed to load dashboard");
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, refreshToken]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      void (async () => {
        try {
          const [containerList, processResponse, statsPayload] = await Promise.all([
            listContainers(),
            listProcesses(),
            getStats()
          ]);
          setContainers(containerList);
          setProcesses(processResponse.nodes);
          setStats(statsPayload);
        } catch {
          return;
        }
      })();
    }, 12000);
    return () => window.clearInterval(timer);
  }, []);

  const loadOlder = useCallback(async () => {
    setLoadingMore(true);
    setFeedError(null);
    try {
      const page = await listAlerts({ limit: PAGE_SIZE, offset: alerts.length });
      setAlerts((current) => mergeAlerts(current, page.items));
      setHasMore(alerts.length + page.items.length < page.total);
    } catch (error) {
      setFeedError(error instanceof Error ? error.message : "failed to load older alerts");
    } finally {
      setLoadingMore(false);
    }
  }, [alerts.length]);

  const toggleRule = useCallback(async (rule: Rule, enabled: boolean) => {
    setPendingRuleId(rule.id);
    setRuleError(null);
    try {
      const updated = await setRuleEnabled(rule.id, enabled);
      setRules((current) => current.map((item) => (item.id === updated.id ? updated : item)));
    } catch (error) {
      setRuleError(error instanceof Error ? error.message : "failed to update rule");
    } finally {
      setPendingRuleId(null);
    }
  }, []);

  const counts = useMemo(() => countBySeverity(alerts), [alerts]);
  const filtered = useMemo(
    () =>
      filterAlerts(alerts, {
        severities: selectedSeverities,
        containerId: selectedContainer,
        query
      }),
    [alerts, selectedSeverities, selectedContainer, query]
  );
  const tree = useMemo(() => buildProcessTree(processes), [processes]);
  const containerNames = useMemo(() => {
    const mapping: Record<string, string> = {};
    for (const container of containers) {
      mapping[container.id] = container.name;
    }
    return mapping;
  }, [containers]);
  const worst = highestSeverity(filtered);

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">
            S
          </span>
          <div>
            <h1>Container Syscall Sentinel</h1>
            <p>eBPF and /proc runtime anomaly detection</p>
          </div>
        </div>
        <div className="topbar-actions">
          <StatusPill status={stream.status} />
          <button
            type="button"
            className="ghost-button"
            onClick={() => setRefreshToken((value) => value + 1)}
          >
            Refresh
          </button>
        </div>
      </header>

      {stream.status !== "live" && stream.lastError ? (
        <div className="stream-banner" role="status">
          <span>
            Live stream {stream.status}: {stream.lastError}
          </span>
          <button type="button" className="tiny-button" onClick={stream.reconnect}>
            Reconnect
          </button>
        </div>
      ) : null}

      {tokenRequired ? <TokenGate error={authError} onSubmit={handleToken} /> : null}

      <StatsBar stats={stats} />

      <div className="toolbar">
        <div className="tabs" role="tablist" aria-label="Dashboard views">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "alerts"}
            className={"tab" + (tab === "alerts" ? " tab-active" : "")}
            onClick={() => setTab("alerts")}
          >
            Alerts
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "rules"}
            className={"tab" + (tab === "rules" ? " tab-active" : "")}
            onClick={() => setTab("rules")}
          >
            Rules
          </button>
        </div>
        {tab === "alerts" ? (
          <input
            className="search"
            type="search"
            placeholder="Search alerts by command, rule, container..."
            aria-label="Search alerts"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
          />
        ) : null}
        {tab === "alerts" ? (
          <SeverityFilter
            selected={selectedSeverities}
            counts={counts}
            onChange={setSelectedSeverities}
          />
        ) : null}
      </div>

      {loadError ? (
        <div className="error-banner" role="alert">
          <p>{loadError}</p>
          <button
            type="button"
            className="tiny-button"
            onClick={() => setRefreshToken((value) => value + 1)}
          >
            Retry
          </button>
        </div>
      ) : null}

      <main className="layout">
        <aside className="sidebar">
          <ContainerList
            containers={containers}
            selected={selectedContainer}
            onSelect={setSelectedContainer}
          />
        </aside>
        <div className="content">
          {tab === "alerts" ? (
            <>
              <ProcessTree nodes={tree} containerNames={containerNames} />
              <AlertFeed
                alerts={filtered}
                loading={loading}
                error={feedError}
                hasMore={hasMore}
                loadingMore={loadingMore}
                onLoadMore={() => void loadOlder()}
                onRetry={() => setRefreshToken((value) => value + 1)}
              />
            </>
          ) : (
            <RuleInspector
              rules={rules}
              pendingRuleId={pendingRuleId}
              error={ruleError}
              onToggle={(rule, enabled) => void toggleRule(rule, enabled)}
            />
          )}
        </div>
      </main>

      <footer className="footer">
        <span>{stats ? stats.total_events.toLocaleString() + " events ingested" : "awaiting collector"}</span>
        <span>
          {filtered.length} alerts shown
          {worst ? " / highest " + worst : ""}
        </span>
        <span>{stream.status === "live" ? "SSE stream connected" : "SSE stream " + stream.status}</span>
      </footer>
    </div>
  );
}
