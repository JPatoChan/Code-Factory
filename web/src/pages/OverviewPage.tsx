import { Button, Card, EmptyState, StatusIndicator, Table, type Column } from "../components/ui";
import type { Dependency } from "../lib/api";
import { useStatus } from "../lib/useStatus";
import { PageHeader } from "./PlaceholderPage";

const LABELS: Record<string, string> = {
  orchestrator: "Orchestrator (Go)",
  postgres: "PostgreSQL",
  redis: "Redis",
  remediation: "Remediation service",
};

const columns: Column<Dependency>[] = [
  { header: "Component", render: (d) => LABELS[d.name] ?? d.name },
  {
    header: "Status",
    render: (d) => (
      <StatusIndicator
        tone={d.status === "up" ? "ok" : "error"}
        label={d.status === "up" ? "Operational" : "Unreachable"}
      />
    ),
  },
];

export function OverviewPage() {
  const { state, refresh } = useStatus();
  const refreshButton = <Button onClick={refresh}>Refresh</Button>;

  return (
    <>
      <PageHeader title="Overview" description="Platform and service health." />
      <Card title="Service health" actions={refreshButton}>
        {state.phase === "loading" && (
          <p className="muted" role="status">
            Checking services…
          </p>
        )}
        {state.phase === "error" && (
          <EmptyState
            title="Orchestrator unreachable"
            description={`Service health could not be retrieved: ${state.message}`}
          />
        )}
        {state.phase === "ready" && (
          <>
            <div className="health-summary">
              <StatusIndicator
                tone={state.status.status === "operational" ? "ok" : "error"}
                label={
                  state.status.status === "operational" ? "All systems operational" : "Degraded"
                }
              />
              <span className="muted">
                Checked {new Date(state.status.checked_at).toLocaleTimeString()}
              </span>
            </div>
            <Table
              caption="Dependency status"
              columns={columns}
              rows={[{ name: "orchestrator", status: "up" }, ...state.status.dependencies]}
              rowKey={(d) => d.name}
            />
          </>
        )}
      </Card>
      <Card title="Security activity">
        <EmptyState
          title="No activity yet"
          description="Findings, remediation jobs, and pull requests will be summarized here once those capabilities are implemented."
        />
      </Card>
    </>
  );
}
