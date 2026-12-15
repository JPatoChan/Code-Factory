import { Button, Card, EmptyState, StatusIndicator, Table, type Column } from "../components/ui";
import type { Dependency } from "../lib/api";
import { useStatus } from "../lib/useStatus";
import { PageHeader } from "./PlaceholderPage";
import { useEffect, useState } from "react";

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

interface RepositoryRisk {
  repository_id: number;
  name: string;
  risk_score: number | null;
  unique_findings: number;
}

interface DashboardMetrics {
  repositories: number;
  total_findings: number;
  open_findings?: number;
  remediated_findings?: number;
  unique_findings?: number;
  findings_critical: number;
  findings_high: number;
  findings_medium: number;
  findings_low: number;
  repository_risk?: RepositoryRisk[];
  highest_repo_risk?: number;
  demo_data_indicator: string;
  demo_data_description: string;
}

export function OverviewPage() {
  const { state, refresh } = useStatus();
  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [metricsLoading, setMetricsLoading] = useState(false);
  const [metricsError, setMetricsError] = useState<string | null>(null);

  useEffect(() => {
    const fetchMetrics = async () => {
      setMetricsLoading(true);
      setMetricsError(null);
      try {
        const res = await fetch("/api/v1/dashboard/metrics");
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const json = await res.json();
        setMetrics(json.data as DashboardMetrics);
      } catch (err) {
        setMetricsError(err instanceof Error ? err.message : "Failed to load metrics");
      } finally {
        setMetricsLoading(false);
      }
    };
    fetchMetrics();
  }, []);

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
        {metricsLoading && (
          <p className="muted">Loading metrics…</p>
        )}
        {metricsError && (
          <EmptyState
            title="Could not load metrics"
            description={metricsError}
          />
        )}
        {metrics && (
          <>
            <div style={{ marginBottom: "1.5rem" }}>
              <p style={{ marginBottom: "0.5rem", fontSize: "0.875rem", color: "#a8b5c2" }}>
                {metrics.demo_data_description}
              </p>
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))", gap: "1rem", marginBottom: "1.5rem" }}>
              <div style={{ padding: "1rem", backgroundColor: "#202e38", borderRadius: "6px", border: "1px solid rgba(255,255,255,0.08)" }}>
                <div style={{ fontSize: "0.875rem", color: "#a8b5c2", marginBottom: "0.5rem" }}>Repositories</div>
                <div style={{ fontSize: "1.5rem", fontWeight: "600" }}>{metrics.repositories}</div>
              </div>
              <div style={{ padding: "1rem", backgroundColor: "#202e38", borderRadius: "6px", border: "1px solid rgba(255,255,255,0.08)" }}>
                <div style={{ fontSize: "0.875rem", color: "#a8b5c2", marginBottom: "0.5rem" }}>Unique Findings</div>
                <div style={{ fontSize: "1.5rem", fontWeight: "600" }}>{metrics.unique_findings ?? "—"}</div>
              </div>
              <div style={{ padding: "1rem", backgroundColor: "#202e38", borderRadius: "6px", border: "1px solid rgba(255,255,255,0.08)" }}>
                <div style={{ fontSize: "0.875rem", color: "#a8b5c2", marginBottom: "0.5rem" }}>Total Findings</div>
                <div style={{ fontSize: "1.5rem", fontWeight: "600" }}>{metrics.total_findings}</div>
                {metrics.open_findings !== undefined && (
                  <div style={{ fontSize: "0.75rem", color: "#a8b5c2" }}>
                    {metrics.open_findings} open · {metrics.remediated_findings ?? 0} remediated
                  </div>
                )}
              </div>
              <div style={{ padding: "1rem", backgroundColor: "#352127", borderRadius: "6px", border: "1px solid rgba(255,255,255,0.08)" }}>
                <div style={{ fontSize: "0.875rem", color: "#fca5a5", marginBottom: "0.5rem" }}>Critical</div>
                <div style={{ fontSize: "1.5rem", fontWeight: "600", color: "#f87171" }}>{metrics.findings_critical}</div>
              </div>
              <div style={{ padding: "1rem", backgroundColor: "#352b1e", borderRadius: "6px", border: "1px solid rgba(255,255,255,0.08)" }}>
                <div style={{ fontSize: "0.875rem", color: "#fdba74", marginBottom: "0.5rem" }}>High</div>
                <div style={{ fontSize: "1.5rem", fontWeight: "600", color: "#fb923c" }}>{metrics.findings_high}</div>
              </div>
              <div style={{ padding: "1rem", backgroundColor: "#302e1d", borderRadius: "6px", border: "1px solid rgba(255,255,255,0.08)" }}>
                <div style={{ fontSize: "0.875rem", color: "#fde68a", marginBottom: "0.5rem" }}>Medium</div>
                <div style={{ fontSize: "1.5rem", fontWeight: "600", color: "#facc15" }}>{metrics.findings_medium}</div>
              </div>
              <div style={{ padding: "1rem", backgroundColor: "#1b332c", borderRadius: "6px", border: "1px solid rgba(255,255,255,0.08)" }}>
                <div style={{ fontSize: "0.875rem", color: "#86efac", marginBottom: "0.5rem" }}>Low</div>
                <div style={{ fontSize: "1.5rem", fontWeight: "600", color: "#4ade80" }}>{metrics.findings_low}</div>
              </div>
            </div>
            <Card title="Repository risk">
              <p style={{ fontSize: "0.8rem", color: "#a8b5c2" }}>
                Heuristic risk scores (0–100) weighting severity, category, CVSS, and credential
                exposure — distinct from standardized CVSS.
              </p>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))", gap: "1rem" }}>
                {(metrics.repository_risk ?? []).map((r) => (
                  <div key={r.repository_id} style={{ padding: "1rem", backgroundColor: "#202e38", borderRadius: "6px", border: "1px solid rgba(255,255,255,0.08)" }}>
                    <div style={{ fontSize: "0.875rem", color: "#a8b5c2", marginBottom: "0.5rem" }}>{r.name}</div>
                    {r.risk_score == null ? (
                      <div style={{ fontSize: "1rem", fontWeight: "600", color: "#64748b" }}>Unassessed</div>
                    ) : (
                      <div style={{
                        fontSize: "1.5rem",
                        fontWeight: "600",
                        color: r.risk_score >= 80 ? "#f87171" : r.risk_score >= 50 ? "#facc15" : "#4ade80",
                      }}>
                        {r.risk_score}
                      </div>
                    )}
                    <div style={{ fontSize: "0.75rem", color: "#a8b5c2" }}>
                      {r.unique_findings} unique finding{r.unique_findings === 1 ? "" : "s"}
                    </div>
                  </div>
                ))}
              </div>
            </Card>
          </>
        )}
      </Card>
    </>
  );
}
