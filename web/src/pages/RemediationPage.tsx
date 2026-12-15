import { useEffect, useState } from "react";
import { Button, Card, EmptyState } from "../components/ui";
import { PageHeader } from "./PlaceholderPage";

export interface Proposal {
  id: number;
  repository_id: number;
  finding_id: number;
  provider: string;
  model?: string;
  status: "proposed" | "approved" | "rejected" | "failed" | "unsupported" | "validating" | "validated" | "validation_failed" | "pr_created";
  title: string;
  explanation: string;
  diff: string;
  affected_files: string[];
  redacted: boolean;
  error_message?: string;
  requested_by: string;
  decided_by?: string;
  decided_at?: string;
  decision_reason?: string;
  source_commit?: string;
  pr_url?: string;
  pr_number?: number;
  pr_branch?: string;
  created_at: string;
}

export interface Validation {
  id: number;
  proposal_id: number;
  status: "running" | "passed" | "failed" | "stale" | "error";
  source_commit: string;
  observed_commit: string;
  patch_applied: boolean;
  target_resolved: boolean;
  new_findings_count: number;
  new_findings: string[];
  scanner: string;
  tests_status: string;
  tests_output: string;
  error_message?: string;
  started_at: string;
  completed_at?: string;
}

interface ApiResponse<T> {
  data?: T;
  error?: { code: string; message: string };
}

const statusColors: Record<Proposal["status"], string> = {
  proposed: "#3b82f6",
  approved: "#10b981",
  rejected: "#6b7280",
  failed: "#ef4444",
  unsupported: "#f59e0b",
  validating: "#8b5cf6",
  validated: "#059669",
  validation_failed: "#dc2626",
  pr_created: "#0ea5e9",
};

function ValidationSummary({ v }: { v: Validation }) {
  const ok = (b: boolean) => (b ? "✓" : "✗");
  const color = v.status === "passed" ? "#86efac" : v.status === "running" ? "#c4b5fd" : "#fca5a5";
  return (
    <div style={{ fontSize: "0.8rem", border: "1px solid #30414c", borderRadius: "6px", padding: "0.5rem 0.75rem", marginBottom: "0.5rem" }}>
      <div style={{ color, fontWeight: 600, textTransform: "uppercase" }}>Validation #{v.id}: {v.status}</div>
      <div style={{ color: "#a8b5c2" }}>
        {ok(v.patch_applied)} patch applied · {ok(v.target_resolved)} finding resolved ({v.scanner} re-scan) ·{" "}
        {v.new_findings_count} new finding{v.new_findings_count === 1 ? "" : "s"} · tests: {v.tests_status}
        {v.observed_commit ? ` · revision ${v.observed_commit.slice(0, 12)}` : ""}
      </div>
      {(v.new_findings ?? []).length > 0 && (
        <ul style={{ margin: "0.25rem 0 0 1rem", color: "#fca5a5" }}>
          {(v.new_findings ?? []).map((f) => <li key={f}>{f}</li>)}
        </ul>
      )}
      {v.error_message && <div style={{ color: "#fca5a5" }}>{v.error_message}</div>}
      {v.tests_output && (
        <details style={{ marginTop: "0.25rem" }}>
          <summary style={{ cursor: "pointer", color: "#a8b5c2" }}>Test output</summary>
          <pre style={{ whiteSpace: "pre-wrap", fontSize: "0.75rem", maxHeight: "12rem", overflow: "auto" }}>{v.tests_output}</pre>
        </details>
      )}
    </div>
  );
}

export function DiffView({ diff }: { diff: string }) {
  if (!diff) return <p style={{ color: "#a8b5c2" }}>No patch generated.</p>;
  return (
    <pre
      aria-label="Unified diff"
      style={{
        background: "#111a21",
        border: "1px solid #30414c",
        borderRadius: "6px",
        padding: "0.75rem",
        overflowX: "auto",
        fontSize: "0.8rem",
        lineHeight: 1.45,
        margin: 0,
      }}
    >
      {diff.split("\n").map((line, i) => {
        let color = "#cbd5e1";
        let background = "transparent";
        if (line.startsWith("+++") || line.startsWith("---")) color = "#94a3b8";
        else if (line.startsWith("@@")) color = "#67e8f9";
        else if (line.startsWith("+")) { color = "#86efac"; background = "rgba(34,197,94,0.12)"; }
        else if (line.startsWith("-")) { color = "#fca5a5"; background = "rgba(239,68,68,0.12)"; }
        return (
          <div key={i} style={{ color, background, whiteSpace: "pre" }}>
            {line || " "}
          </div>
        );
      })}
    </pre>
  );
}

export function RemediationPage() {
  const [proposals, setProposals] = useState<Proposal[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [expanded, setExpanded] = useState<number | null>(null);
  const [filter, setFilter] = useState<string>("");

  const [reload, setReload] = useState(0);
  const refresh = () => setReload((n) => n + 1);
  const [validations, setValidations] = useState<Record<number, Validation[]>>({});

  const loadValidations = async (id: number) => {
    const res = await fetch(`/api/v1/remediation-proposals/${id}/validations`);
    const body: ApiResponse<Validation[]> = await res.json();
    if (res.ok && Array.isArray(body.data)) {
      const runs = body.data.filter((v) => typeof v.status === "string" && "patch_applied" in v);
      setValidations((prev) => ({ ...prev, [id]: runs }));
    }
  };

  const validate = async (id: number) => {
    try {
      setBusyId(id);
      setError(null);
      const res = await fetch(`/api/v1/remediation-proposals/${id}/validate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ decided_by: "reviewer" }),
      });
      const body: ApiResponse<Validation> = await res.json();
      if (!res.ok || body.error) throw new Error(body.error?.message || "Validation failed to run");
      setExpanded(id);
      await loadValidations(id);
      refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Validation failed to run");
    } finally {
      setBusyId(null);
    }
  };

  const openPullRequest = async (p: Proposal) => {
    if (!window.confirm(`Push branch codefactory/fix-${p.finding_id}-${p.id} and open a pull request? The PR will not be merged automatically.`)) return;
    try {
      setBusyId(p.id);
      setError(null);
      const res = await fetch(`/api/v1/remediation-proposals/${p.id}/pull-request`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ decided_by: "reviewer", authorized: true }),
      });
      const body: ApiResponse<Proposal> = await res.json();
      if (!res.ok || body.error) throw new Error(body.error?.message || "Failed to create pull request");
      refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create pull request");
    } finally {
      setBusyId(null);
    }
  };

  useEffect(() => {
    let active = true;
    const qs = filter ? `?status=${encodeURIComponent(filter)}` : "";
    async function load() {
      try {
        const res = await fetch(`/api/v1/remediation-proposals${qs}`);
        const body: ApiResponse<Proposal[]> = await res.json();
        if (!res.ok || body.error) throw new Error(body.error?.message || "Failed to load proposals");
        if (active) {
          setProposals(body.data ?? []);
          setError(null);
        }
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : "Failed to load proposals");
      } finally {
        if (active) setLoading(false);
      }
    }
    void load();
    return () => { active = false; };
  }, [filter, reload]);

  const decide = async (id: number, action: "approve" | "reject") => {
    let reason: string | null = null;
    if (action === "reject") {
      reason = window.prompt("Reason for rejecting this proposal (optional):") ?? "";
    }
    try {
      setBusyId(id);
      setError(null);
      const res = await fetch(`/api/v1/remediation-proposals/${id}/${action}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ decided_by: "reviewer", reason: reason || undefined }),
      });
      const body: ApiResponse<Proposal> = await res.json();
      if (!res.ok || body.error) throw new Error(body.error?.message || `Failed to ${action} proposal`);
      refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to ${action} proposal`);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <>
      <PageHeader
        title="Remediation"
        description="LLM-assisted fix proposals for findings in authorized repositories. Approve, validate in a disposable sandbox, then open a pull request — nothing is merged automatically."
      />

      {error && (
        <Card title="Error" actions={<button onClick={() => setError(null)}>Dismiss</button>}>
          <p style={{ color: "#f87171" }}>{error}</p>
        </Card>
      )}

      <div style={{ marginBottom: "1rem", display: "flex", gap: "0.5rem", alignItems: "center" }}>
        <label htmlFor="proposal-status" style={{ fontSize: "0.875rem", color: "#a8b5c2" }}>Status</label>
        <select
          id="proposal-status"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          style={{ padding: "0.35rem", borderRadius: "4px", background: "#202e38", color: "#e2e8f0", border: "1px solid #30414c" }}
        >
          <option value="">All</option>
          {Object.keys(statusColors).map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
        <Button onClick={refresh} disabled={loading}>Refresh</Button>
      </div>

      {loading ? (
        <Card title="Loading"><p>Loading proposals...</p></Card>
      ) : proposals.length === 0 ? (
        <Card>
          <EmptyState
            title="No remediation proposals"
            description="Open a finding on the Security Findings page and choose “Propose fix” to generate a reviewable patch."
          />
        </Card>
      ) : (
        <div style={{ display: "grid", gap: "1rem" }}>
          {proposals.map((p) => (
            <Card key={p.id}>
              <div style={{ display: "flex", justifyContent: "space-between", gap: "1rem", alignItems: "flex-start" }}>
                <div style={{ flex: 1 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", flexWrap: "wrap" }}>
                    <h3 style={{ margin: 0, fontSize: "1.05rem" }}>#{p.id} {p.title || "(no title)"}</h3>
                    <span style={{
                      fontSize: "0.7rem", padding: "0.2rem 0.5rem", borderRadius: "4px", fontWeight: 600,
                      background: statusColors[p.status], color: "white", textTransform: "uppercase",
                    }}>
                      {p.status}
                    </span>
                    {p.redacted && (
                      <span style={{ fontSize: "0.7rem", color: "#fbbf24" }}>secret values redacted</span>
                    )}
                  </div>
                  <p style={{ fontSize: "0.8rem", color: "#a8b5c2", margin: "0.35rem 0" }}>
                    Finding #{p.finding_id} · Repository #{p.repository_id} · {p.provider}{p.model ? ` (${p.model})` : ""} ·{" "}
                    {p.affected_files.length ? p.affected_files.join(", ") : "no files"} · {new Date(p.created_at).toLocaleString()}
                  </p>
                  {p.error_message && <p style={{ color: "#fca5a5", fontSize: "0.85rem" }}>{p.error_message}</p>}
                  {p.decided_by && (
                    <p style={{ fontSize: "0.8rem", color: "#a8b5c2" }}>
                      {p.status} by {p.decided_by}{p.decision_reason ? ` — ${p.decision_reason}` : ""}
                    </p>
                  )}
                </div>
                <div style={{ display: "flex", gap: "0.5rem", flexShrink: 0 }}>
                  <Button
                    onClick={() => {
                      const next = expanded === p.id ? null : p.id;
                      setExpanded(next);
                      if (next !== null && !validations[p.id]) void loadValidations(p.id);
                    }}
                    aria-expanded={expanded === p.id}
                  >
                    {expanded === p.id ? "Hide details" : "View details"}
                  </Button>
                  {p.status === "proposed" && (
                    <Button variant="primary" onClick={() => void decide(p.id, "approve")} disabled={busyId === p.id}>
                      Approve
                    </Button>
                  )}
                  {(p.status === "approved" || p.status === "validation_failed" || p.status === "validated") && (
                    <Button variant="primary" onClick={() => void validate(p.id)} disabled={busyId === p.id}>
                      {busyId === p.id ? "Validating…" : p.status === "validated" ? "Re-validate" : "Validate"}
                    </Button>
                  )}
                  {p.status === "validated" && (
                    <Button variant="primary" onClick={() => void openPullRequest(p)} disabled={busyId === p.id}>
                      Create pull request
                    </Button>
                  )}
                  {p.pr_url && (
                    <a href={p.pr_url} target="_blank" rel="noreferrer" className="btn btn-secondary">
                      PR #{p.pr_number}
                    </a>
                  )}
                  {(p.status === "proposed" || p.status === "approved") && (
                    <Button onClick={() => void decide(p.id, "reject")} disabled={busyId === p.id} style={{ color: "#fca5a5" }}>
                      Reject
                    </Button>
                  )}
                </div>
              </div>
              {expanded === p.id && (
                <div style={{ marginTop: "0.75rem" }}>
                  {(validations[p.id] ?? []).length > 0 && (
                    <>
                      <strong>Validation runs</strong>
                      <div style={{ marginTop: "0.35rem" }}>
                        {(validations[p.id] ?? []).map((v) => <ValidationSummary key={v.id} v={v} />)}
                      </div>
                    </>
                  )}
                  {p.explanation && (
                    <>
                      <strong>Explanation</strong>
                      <p style={{ fontSize: "0.9rem" }}>{p.explanation}</p>
                    </>
                  )}
                  <DiffView diff={p.diff} />
                </div>
              )}
            </Card>
          ))}
        </div>
      )}
    </>
  );
}
