import { formatScore } from "../lib/alerts";
import type { Rule } from "../types";

interface Props {
  rules: Rule[];
  pendingRuleId: string | null;
  error: string | null;
  onToggle: (rule: Rule, enabled: boolean) => void;
}

function formatMatchValue(value: unknown): string {
  if (Array.isArray(value)) {
    return value.map((item) => String(item)).join(", ");
  }
  if (typeof value === "boolean") {
    return value ? "yes" : "no";
  }
  return String(value);
}

export function RuleInspector({ rules, pendingRuleId, error, onToggle }: Props): JSX.Element {
  const enabledCount = rules.filter((rule) => rule.enabled).length;
  return (
    <section className="panel rule-inspector" aria-label="Detection rules">
      <header className="panel-header">
        <h2>Detection rules</h2>
        <span className="panel-meta">
          {enabledCount}/{rules.length} enabled
        </span>
      </header>
      {error ? (
        <div className="error-banner" role="alert">
          <p>{error}</p>
        </div>
      ) : null}
      {rules.length === 0 ? (
        <div className="empty-state">
          <h3>No rules loaded</h3>
          <p>Check SENTINEL_RULES_PATH or the bundled default_rules.yaml.</p>
        </div>
      ) : null}
      <ul className="rule-list">
        {rules.map((rule) => (
          <li key={rule.id} className={"rule-card" + (rule.enabled ? "" : " rule-disabled")}>
            <div className="rule-head">
              <div>
                <h3>{rule.name}</h3>
                <code>{rule.id}</code>
              </div>
              <label className="switch">
                <input
                  type="checkbox"
                  checked={rule.enabled}
                  disabled={pendingRuleId === rule.id}
                  aria-label={"Enable " + rule.name}
                  onChange={(event) => onToggle(rule, event.target.checked)}
                />
                <span className="switch-track" aria-hidden="true" />
              </label>
            </div>
            <p className="rule-description">{rule.description}</p>
            <div className="rule-badges">
              <span className={"badge badge-" + rule.severity}>{rule.severity}</span>
              <span className="badge">score {formatScore(rule.score)}</span>
              <span className="badge">{rule.kind}</span>
              <span className="badge">
                {rule.aggregation.group_by} / {rule.aggregation.window_seconds}s
              </span>
              {rule.tags.map((tag) => (
                <span key={tag} className="badge badge-tag">
                  {tag}
                </span>
              ))}
            </div>
            <dl className="rule-match">
              {Object.entries(rule.match).map(([key, value]) => (
                <div key={key}>
                  <dt>{key}</dt>
                  <dd>{formatMatchValue(value)}</dd>
                </div>
              ))}
            </dl>
            {rule.allowlist.length > 0 ? (
              <p className="rule-allowlist">
                Allowlist: {rule.allowlist.length} entr{rule.allowlist.length === 1 ? "y" : "ies"}
              </p>
            ) : null}
          </li>
        ))}
      </ul>
    </section>
  );
}
