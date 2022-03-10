import { SEVERITIES } from "../lib/severity";
import type { Stats } from "../types";

export function StatsBar({ stats }: { stats: Stats | null }): JSX.Element {
  const bySeverity = stats?.by_severity ?? { low: 0, medium: 0, high: 0, critical: 0 };
  const total = SEVERITIES.reduce((sum, severity) => sum + bySeverity[severity], 0);
  const cards = [
    { label: "Alerts", value: stats?.total_alerts ?? 0 },
    { label: "Events", value: stats?.total_events ?? 0 },
    { label: "Events / hour", value: stats?.events_last_hour ?? 0 },
    { label: "Containers", value: stats?.total_containers ?? 0 }
  ];
  return (
    <section className="stats-bar" aria-label="Runtime statistics">
      <div className="stat-cards">
        {cards.map((card) => (
          <article key={card.label} className="stat-card">
            <span className="stat-value">{card.value.toLocaleString()}</span>
            <span className="stat-label">{card.label}</span>
          </article>
        ))}
      </div>
      <div className="severity-strip" aria-label="Alerts by severity">
        {SEVERITIES.map((severity) => {
          const share = total === 0 ? 0 : Math.round((bySeverity[severity] / total) * 100);
          return (
            <span
              key={severity}
              className={"severity-segment segment-" + severity}
              style={{ width: Math.max(share, total === 0 ? 25 : 0) + "%" }}
              title={severity + ": " + bySeverity[severity]}
            >
              {share > 12 ? bySeverity[severity] : ""}
            </span>
          );
        })}
      </div>
    </section>
  );
}
