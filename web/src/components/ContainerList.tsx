import type { Container } from "../types";

interface Props {
  containers: Container[];
  selected: string | null;
  onSelect: (containerId: string | null) => void;
}

export function ContainerList({ containers, selected, onSelect }: Props): JSX.Element {
  const totalAlerts = containers.reduce((sum, container) => sum + container.alert_count, 0);
  return (
    <nav className="container-list" aria-label="Container grouping">
      <header className="panel-header">
        <h2>Containers</h2>
        <span className="panel-meta">{containers.length}</span>
      </header>
      <button
        type="button"
        className={"container-item" + (selected === null ? " container-item-active" : "")}
        aria-pressed={selected === null}
        onClick={() => onSelect(null)}
      >
        <span className="container-name">All containers</span>
        <span className="container-count">{totalAlerts}</span>
      </button>
      {containers.length === 0 ? (
        <p className="empty-inline">No containers registered yet. POST /api/containers to label a workload.</p>
      ) : (
        <ul className="container-items">
          {containers.map((container) => (
            <li key={container.id}>
              <button
                type="button"
                className={"container-item" + (selected === container.id ? " container-item-active" : "")}
                aria-pressed={selected === container.id}
                onClick={() => onSelect(container.id)}
                title={container.id}
              >
                <span className="container-name">{container.name}</span>
                <span className="container-count">{container.alert_count}</span>
                <span className="container-image">{container.image || "unknown image"}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </nav>
  );
}
