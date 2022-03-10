import type { StreamStatus } from "../hooks/useAlertStream";

const LABELS: Record<StreamStatus, string> = {
  connecting: "Connecting",
  live: "Live",
  reconnecting: "Reconnecting",
  offline: "Offline"
};

export function StatusPill({ status }: { status: StreamStatus }): JSX.Element {
  return (
    <span className={"status-pill status-" + status} role="status" aria-live="polite">
      <span className="status-dot" aria-hidden="true" />
      {LABELS[status]}
    </span>
  );
}
