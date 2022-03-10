import { SEVERITIES } from "../lib/severity";
import type { Severity } from "../types";

interface Props {
  selected: Severity[];
  counts: Record<Severity, number>;
  onChange: (next: Severity[]) => void;
}

export function SeverityFilter({ selected, counts, onChange }: Props): JSX.Element {
  const toggle = (severity: Severity): void => {
    if (selected.includes(severity)) {
      onChange(selected.filter((item) => item !== severity));
    } else {
      onChange([...selected, severity]);
    }
  };

  return (
    <div className="severity-filter" role="group" aria-label="Filter alerts by severity">
      {SEVERITIES.map((severity) => {
        const active = selected.includes(severity);
        return (
          <button
            key={severity}
            type="button"
            className={"chip chip-" + severity + (active ? " chip-active" : "")}
            aria-pressed={active}
            onClick={() => toggle(severity)}
          >
            <span className="chip-label">{severity}</span>
            <span className="chip-count">{counts[severity]}</span>
          </button>
        );
      })}
      {selected.length > 0 ? (
        <button type="button" className="chip chip-clear" onClick={() => onChange([])}>
          Clear
        </button>
      ) : null}
    </div>
  );
}
