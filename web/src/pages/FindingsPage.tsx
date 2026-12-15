import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Card, EmptyState } from "../components/ui";
import { PageHeader } from "./PlaceholderPage";

interface Repository {
  id: number;
  owner: string;
  name: string;
  url: string;
}

interface Finding {
  id: number;
  repository_id: number;
  scanner: string;
  severity: string;
  category: string;
  rule_name: string;
  file_path: string;
  start_line?: number;
  description?: string;
  remediation_advice?: string;
  status: string;
  risk_score: number;
  cvss_score?: number;
  finding_group_id?: number;
}

interface FindingRow extends Finding {
  repository: string;
  demo: boolean;
}

// One row per unique vulnerability group; original detections stay intact.
interface GroupedRow extends FindingRow {
  detections: number;
  sources: string[];
}

const severityColors: Record<string, string> = {
  critical: "#f87171",
  high: "#fb923c",
  medium: "#facc15",
  low: "#4ade80",
  info: "#93c5fd",
};

const severityOrder: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const controlStyle = {
  background: "#202e38",
  color: "#e2e8f0",
  border: "1px solid #40515e",
  borderRadius: "6px",
  padding: "0.6rem",
  fontFamily: "inherit",
};

async function getData<T>(url: string): Promise<T> {
  const response = await fetch(url);
  const result = await response.json();
  if (!response.ok || result.error) {
    throw new Error(result.error?.message || `HTTP ${response.status}`);
  }
  return result.data as T;
}

export function FindingsPage() {
  const [findings, setFindings] = useState<FindingRow[]>([]);
  const [repos, setRepos] = useState<Repository[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [severity, setSeverity] = useState("all");
  const [scanner, setScanner] = useState("all");
  const [repository, setRepository] = useState("all");
  const [search, setSearch] = useState("");
  const [sortBy, setSortBy] = useState<"risk" | "severity">("risk");
  const [expanded, setExpanded] = useState<number | null>(null);

  useEffect(() => {
    let active = true;

    async function load() {
      try {
        const repositories =
          await getData<Repository[]>("/api/v1/repositories") || [];

        const groups = await Promise.all(
          repositories.map(async (repo) => {
            const records = await getData<Finding[]>(
              `/api/v1/repositories/${repo.id}/findings`
            ) || [];

            return records.map((finding) => ({
              ...finding,
              repository: `${repo.owner}/${repo.name}`,
              demo: repo.url.startsWith("https://github.com/demo-org/"),
            }));
          })
        );

        if (active) {
          setRepos(repositories);
          setFindings(groups.flat());
        }
      } catch (err) {
        if (active) {
          setError(err instanceof Error ? err.message : "Unable to load findings");
        }
      } finally {
        if (active) setLoading(false);
      }
    }

    void load();
    return () => { active = false; };
  }, []);

  // Collapse duplicates: one row per deduplication group, represented by its
  // highest-risk detection; detection count and scanner sources preserved.
  const rowMap = new Map<string, GroupedRow>();
  for (const f of findings) {
    const key = f.finding_group_id
      ? `g:${f.repository_id}:${f.finding_group_id}`
      : `f:${f.id}`;
    const existing = rowMap.get(key);
    if (!existing) {
      rowMap.set(key, { ...f, detections: 1, sources: [f.scanner] });
    } else {
      existing.detections += 1;
      if (!existing.sources.includes(f.scanner)) existing.sources.push(f.scanner);
      if ((f.risk_score ?? 0) > (existing.risk_score ?? 0)) {
        Object.assign(existing, f, {
          detections: existing.detections,
          sources: existing.sources,
        });
      }
    }
  }
  const rows = [...rowMap.values()];

  const filtered = rows.filter((f) =>
    (severity === "all" || f.severity.toLowerCase() === severity) &&
    (scanner === "all" || f.sources.includes(scanner)) &&
    (repository === "all" || String(f.repository_id) === repository) &&
    `${f.rule_name} ${f.file_path} ${f.repository} ${f.category}`
      .toLowerCase().includes(search.toLowerCase())
  ).sort((a, b) =>
    sortBy === "risk"
      ? (b.risk_score ?? 0) - (a.risk_score ?? 0)
      : (severityOrder[a.severity.toLowerCase()] ?? 99) -
        (severityOrder[b.severity.toLowerCase()] ?? 99)
  );

  return (
    <>
      <PageHeader
        title="Security Findings"
        description="Review, prioritize, and investigate security findings across registered repositories."
      />

      {findings.some((f) => f.demo) && (
        <p style={{ color: "#a8b5c2", fontSize: "0.85rem" }}>
          [DEMO] Includes synthetic security findings for demonstration purposes.
        </p>
      )}

      <div style={{
        display: "grid",
        gridTemplateColumns: "repeat(auto-fit, minmax(120px, 1fr))",
        gap: "0.75rem",
        marginBottom: "1rem",
      }}>
        {["all", "critical", "high", "medium", "low"].map((level) => (
          <button
            key={level}
            onClick={() => setSeverity(level)}
            style={{
              ...controlStyle,
              padding: "1rem",
              textAlign: "left",
              cursor: "pointer",
              borderColor: severity === level ? "#5eead4" : "#40515e",
            }}
          >
            <div style={{ fontSize: "0.8rem", textTransform: "capitalize" }}>
              {level === "all" ? "Unique Findings" : level}
            </div>
            <div style={{
              fontSize: "1.7rem",
              fontWeight: 600,
              color: severityColors[level] || "#e2e8f0",
            }}>
              {level === "all" ? rows.length :
                rows.filter((f) => f.severity.toLowerCase() === level).length}
            </div>
          </button>
        ))}
      </div>

      <Card title="Finding inventory">
        <div style={{
          display: "flex",
          flexWrap: "wrap",
          gap: "0.75rem",
          marginBottom: "1rem",
        }}>
          <input
            aria-label="Search findings"
            placeholder="Search findings..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            style={{ ...controlStyle, flex: 1, minWidth: "160px" }}
          />

          <select aria-label="Severity" style={controlStyle}
            value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="all">All severities</option>
            {Object.keys(severityColors).map((s) =>
              <option key={s} value={s}>{s}</option>
            )}
          </select>

          <select aria-label="Scanner" style={controlStyle}
            value={scanner} onChange={(e) => setScanner(e.target.value)}>
            <option value="all">All scanners</option>
            {[...new Set(findings.map((f) => f.scanner))].map((s) =>
              <option key={s} value={s}>{s}</option>
            )}
          </select>

          <select aria-label="Sort by" style={controlStyle}
            value={sortBy} onChange={(e) => setSortBy(e.target.value as "risk" | "severity")}>
            <option value="risk">Sort: Risk score</option>
            <option value="severity">Sort: Severity</option>
          </select>

          <select aria-label="Repository" style={controlStyle}
            value={repository} onChange={(e) => setRepository(e.target.value)}>
            <option value="all">All repositories</option>
            {repos.map((r) =>
              <option key={r.id} value={r.id}>{r.name}</option>
            )}
          </select>
        </div>

        {loading ? (
          <p>Loading security findings...</p>
        ) : error ? (
          <EmptyState title="Unable to load findings" description={error} />
        ) : filtered.length === 0 ? (
          <EmptyState
            title={findings.length === 0 ? "No security findings yet" : "No matching findings"}
            description="Findings from registered repositories will appear here."
          />
        ) : (
          <>
            <p style={{ color: "#a8b5c2", fontSize: "0.8rem" }}>
              Showing {filtered.length} of {rows.length} unique findings ({findings.length} scanner detections)
            </p>

            <div style={{ overflowX: "auto" }}>
              <table style={{
                width: "100%",
                borderCollapse: "collapse",
                textAlign: "left",
                fontSize: "0.85rem",
              }}>
                <thead>
                  <tr style={{ color: "#a8b5c2", background: "#202e38" }}>
                    {["Risk", "Severity", "Finding", "Repository", "Scanner", "Status"].map((h) =>
                      <th key={h} style={{ padding: "0.8rem" }}>{h}</th>
                    )}
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((f) => (
                    <FindingTableRow
                      key={f.id}
                      finding={f}
                      expanded={expanded === f.id}
                      toggle={() => setExpanded(expanded === f.id ? null : f.id)}
                    />
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </Card>
    </>
  );
}

function FindingTableRow({ finding: f, expanded, toggle }: {
  finding: GroupedRow;
  expanded: boolean;
  toggle: () => void;
}) {
  const [proposing, setProposing] = useState(false);
  const [proposal, setProposal] = useState<{ id: number; status: string; error_message?: string } | null>(null);
  const [proposeError, setProposeError] = useState<string | null>(null);

  const proposeFix = async () => {
    try {
      setProposing(true);
      setProposeError(null);
      const res = await fetch(`/api/v1/findings/${f.id}/remediation-proposals`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ decided_by: "reviewer" }),
      });
      const body = (await res.json()) as { data?: { id: number; status: string; error_message?: string }; error?: { message: string } };
      if (!res.ok || !body.data) throw new Error(body.error?.message || "Failed to generate proposal");
      setProposal(body.data);
    } catch (err) {
      setProposeError(err instanceof Error ? err.message : "Failed to generate proposal");
    } finally {
      setProposing(false);
    }
  };

  const cell = {
    padding: "0.75rem",
    borderBottom: "1px solid #30414c",
    verticalAlign: "top" as const,
  };

  return (
    <>
      <tr>
        <td style={cell}>
          <span style={{
            fontWeight: 700,
            color: f.risk_score >= 80 ? "#f87171" : f.risk_score >= 50 ? "#facc15" : "#4ade80",
          }}>
            {f.risk_score ?? 0}
          </span>
        </td>
        <td style={cell}>
          <span style={{
            color: severityColors[f.severity.toLowerCase()] || "#a8b5c2",
            fontWeight: 600,
            textTransform: "uppercase",
            fontSize: "0.75rem",
          }}>
            {f.severity}
          </span>
        </td>
        <td style={cell}>
          <button onClick={toggle} aria-expanded={expanded} style={{
            background: "transparent",
            border: 0,
            color: "#e2e8f0",
            padding: 0,
            cursor: "pointer",
            fontWeight: 600,
            textAlign: "left",
          }}>
            {expanded ? "−" : "+"} {f.rule_name}
            {f.detections > 1 && (
              <span style={{ color: "#5eead4", fontSize: "0.75rem", marginLeft: "0.4rem" }}>
                ×{f.detections}
              </span>
            )}
          </button>
          <div style={{
            color: "#a8b5c2",
            fontSize: "0.75rem",
            marginTop: "0.3rem",
            overflowWrap: "anywhere",
          }}>
            {f.file_path}{f.start_line ? `:${f.start_line}` : ""}
          </div>
        </td>
        <td style={cell}>{f.repository.split("/").pop()}</td>
        <td style={cell}>{f.sources.join(", ")}</td>
        <td style={{ ...cell, color: "#5eead4" }}>{f.status}</td>
      </tr>
      {expanded && (
        <tr>
          <td colSpan={6} style={{ ...cell, background: "#202e38" }}>
            <strong>Description</strong>
            <p>{f.description || "No description available."}</p>
            <strong>Remediation guidance</strong>
            <p>{f.remediation_advice || "No remediation guidance available."}</p>
            <small>
              Category: {f.category} · Heuristic risk score: {f.risk_score ?? 0}/100
              {f.cvss_score != null ? ` · CVSS (standardized): ${f.cvss_score}` : " · CVSS: not reported"}
            </small>
            <div style={{ marginTop: "0.75rem", display: "flex", gap: "0.75rem", alignItems: "center", flexWrap: "wrap" }}>
              {f.status === "open" && (
                <button
                  onClick={() => void proposeFix()}
                  disabled={proposing}
                  className="btn btn-primary"
                >
                  {proposing ? "Generating…" : "Propose fix"}
                </button>
              )}
              {proposal && (
                <span style={{ fontSize: "0.8rem", color: proposal.status === "proposed" ? "#5eead4" : "#fbbf24" }}>
                  Proposal #{proposal.id} {proposal.status}
                  {proposal.error_message ? ` — ${proposal.error_message}` : ""} ·{" "}
                  <Link to="/jobs" style={{ color: "#93c5fd" }}>Review</Link>
                </span>
              )}
              {proposeError && <span style={{ fontSize: "0.8rem", color: "#fca5a5" }}>{proposeError}</span>}
            </div>
          </td>
        </tr>
      )}
    </>
  );
}
