import { formatRelativeTime, formatScore } from "../lib/alerts";
import type { Alert } from "../types";

interface Props {
  alerts: Alert[];
  loading: boolean;
  error: string | null;
  hasMore: boolean;
  loadingMore: boolean;
  onLoadMore: () => void;
  onRetry: () => void;
}

export function AlertFeed({
  alerts,
  loading,
  error,
  hasMore,
  loadingMore,
  onLoadMore,
  onRetry
}: Props): JSX.Element {
  return (
    <section className="panel alert-feed" aria-label="Alert feed">
      <header className="panel-header">
        <h2>Alert feed</h2>
        <span className="panel-meta">{alerts.length} shown</span>
      </header>
      {loading ? (
        <div className="skeleton-list" aria-hidden="true">
          <span className="skeleton-row" />
          <span className="skeleton-row" />
          <span className="skeleton-row" />
        </div>
      ) : null}
      {error ? (
        <div className="error-banner" role="alert">
          <p>{error}</p>
          <button type="button" className="tiny-button" onClick={onRetry}>
            Retry
          </button>
        </div>
      ) : null}
      {!loading && error === null && alerts.length === 0 ? (
        <div className="empty-state">
          <h3>No matching alerts</h3>
          <p>
            The rule engine has not fired for this view. Clear filters or keep the stream open
            while the collector observes syscalls.
          </p>
        </div>
      ) : null}
      <ul className="alert-list">
        {alerts.map((alert) => (
          <li key={alert.id} className={"alert-row alert-" + alert.severity}>
            <div className={"alert-severity alert-severity-" + alert.severity}>{alert.severity}</div>
            <div className="alert-body">
              <div className="alert-title">
                <span className="alert-rule">{alert.rule_name}</span>
                <span className="alert-score">score {formatScore(alert.score)}</span>
                {alert.count > 1 ? <span className="alert-count">x{alert.count}</span> : null}
              </div>
              <p className="alert-summary">{alert.summary}</p>
              <div className="alert-meta">
                <span>{alert.container_name ?? "host"}</span>
                <span>pid {alert.pid}</span>
                <time dateTime={alert.last_seen}>{formatRelativeTime(alert.last_seen)}</time>
              </div>
            </div>
          </li>
        ))}
      </ul>
      {hasMore ? (
        <button type="button" className="load-more" onClick={onLoadMore} disabled={loadingMore}>
          {loadingMore ? "Loading..." : "Load older alerts"}
        </button>
      ) : null}
    </section>
  );
}
