import { useEffect, useState } from "react";
import { Card, EmptyState, Button } from "../components/ui";
import { PageHeader } from "./PlaceholderPage";

interface Repository {
  id: number;
  url: string;
  owner: string;
  name: string;
  authorized: boolean;
  has_token?: boolean;
  default_branch?: string;
  status: string;
  created_at: string;
  updated_at: string;
}

interface ApiResponse<T> {
  data?: T;
  error?: { code: string; message: string };
}

export function RepositoriesPage() {
  const [repositories, setRepositories] = useState<Repository[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showForm, setShowForm] = useState(false);
  const [formData, setFormData] = useState({ url: "", authorized: false });
  const [submitting, setSubmitting] = useState(false);
  const [editingId, setEditingId] = useState<number | null>(null);
  const [editData, setEditData] = useState({ authorized: false, default_branch: "", auth_token: "" });

  const [reload, setReload] = useState(0);
  const fetchRepositories = () => setReload((n) => n + 1);

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        const response = await fetch("/api/v1/repositories");
        const result: ApiResponse<Repository[]> = await response.json();
        if (!response.ok || result.error) {
          throw new Error(result.error?.message || "Failed to fetch repositories");
        }
        if (active) {
          setRepositories(result.data || []);
          setError(null);
        }
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : "Failed to fetch repositories");
      } finally {
        if (active) setLoading(false);
      }
    }
    void load();
    return () => { active = false; };
  }, [reload]);


  const startEdit = (repo: Repository) => {
    setEditingId(repo.id);
    setEditData({ authorized: repo.authorized, default_branch: repo.default_branch ?? "main", auth_token: "" });
  };

  const handleUpdate = async (e: React.FormEvent<HTMLFormElement>, id: number) => {
    e.preventDefault();
    try {
      setSubmitting(true);
      setError(null);
      const payload: Record<string, unknown> = {
        authorized: editData.authorized,
        default_branch: editData.default_branch,
      };
      if (editData.auth_token) payload.auth_token = editData.auth_token;
      const response = await fetch(`/api/v1/repositories/${id}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const result: ApiResponse<Repository> = await response.json();
      if (!response.ok || result.error) {
        throw new Error(result.error?.message || "Failed to update repository");
      }
      setEditingId(null);
      setEditData({ authorized: false, default_branch: "", auth_token: "" });
      fetchRepositories();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update repository");
    } finally {
      setSubmitting(false);
    }
  };

  const handleRegister = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!formData.url.trim()) {
      setError("Repository URL is required");
      return;
    }

    try {
      setSubmitting(true);
      setError(null);
      const response = await fetch("/api/v1/repositories", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: formData.url,
          authorized: formData.authorized,
          default_branch: "main",
        }),
      });

      const result: ApiResponse<Repository> = await response.json();

      if (!response.ok || result.error) {
        throw new Error(result.error?.message || "Failed to register repository");
      }

      setFormData({ url: "", authorized: false });
      setShowForm(false);
      fetchRepositories();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to register repository");
    } finally {
      setSubmitting(false);
    }
  };

  const handleDelete = async (id: number) => {
    if (!confirm("Are you sure you want to remove this repository?")) return;

    try {
      setError(null);
      const response = await fetch(`/api/v1/repositories/${id}`, { method: "DELETE" });

      if (!response.ok) {
        throw new Error("Failed to delete repository");
      }

      fetchRepositories();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete repository");
    }
  };

  return (
    <>
      <PageHeader
        title="Repositories"
        description="Register explicitly authorized repositories for security scanning. Only authorized repositories are scanned."
      />

      {error && (
        <Card title="Error" actions={<button onClick={() => setError(null)}>Dismiss</button>}>
          <p style={{ color: "#d32f2f" }}>{error}</p>
        </Card>
      )}

      <div style={{ marginBottom: "1.5rem", display: "flex", gap: "0.75rem" }}>
        <Button onClick={() => setShowForm(!showForm)} variant="primary">
          {showForm ? "Cancel" : "Register Repository"}
        </Button>
      </div>

      {showForm && (
        <Card title="Register New Repository">
          <form onSubmit={handleRegister} style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
            <div>
              <label style={{ display: "block", fontSize: "0.875rem", fontWeight: 500, marginBottom: "0.25rem" }}>
                Repository URL
              </label>
              <input
                type="url"
                placeholder="https://github.com/owner/repo"
                value={formData.url}
                onChange={(e) => setFormData({ ...formData, url: e.target.value })}
                disabled={submitting}
                required
                style={{
                  width: "100%",
                  padding: "0.5rem",
                  border: "1px solid #ccc",
                  borderRadius: "4px",
                  fontFamily: "inherit",
                }}
              />
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
              <input
                type="checkbox"
                id="authorized"
                checked={formData.authorized}
                onChange={(e) => setFormData({ ...formData, authorized: e.target.checked })}
                disabled={submitting}
              />
              <label htmlFor="authorized" style={{ fontSize: "0.875rem", fontWeight: 500 }}>
                Authorized for scanning
              </label>
            </div>

            <div style={{ display: "flex", gap: "0.5rem" }}>
              <Button type="submit" variant="primary" disabled={submitting}>
                {submitting ? "Registering..." : "Register"}
              </Button>
              <Button
                type="button"
                onClick={() => setShowForm(false)}
                variant="secondary"
                disabled={submitting}
              >
                Cancel
              </Button>
            </div>
          </form>
        </Card>
      )}

      {loading ? (
        <Card title="Loading">
          <div style={{ textAlign: "center", paddingBottom: "2rem" }}>Loading repositories...</div>
        </Card>
      ) : repositories.length === 0 ? (
        <Card>
          <EmptyState
            title="No repositories registered"
            description="Register a repository to start scanning for security findings."
          />
        </Card>
      ) : (
        <div style={{ display: "grid", gap: "1rem" }}>
          {repositories.map((repo) => (
            <Card key={repo.id}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
                <div style={{ flex: 1 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: "0.5rem" }}>
                    <h3 style={{ fontSize: "1.125rem", fontWeight: 600, margin: 0 }}>
                      {repo.owner}/{repo.name}
                    </h3>
                    <span
                      style={{
                        fontSize: "0.75rem",
                        padding: "0.25rem 0.5rem",
                        borderRadius: "4px",
                        fontWeight: 500,
                        ...{
                          backgroundColor:
                            repo.status === "active"
                              ? "#10b981"
                              : repo.status === "registered"
                                ? "#3b82f6"
                                : repo.status === "suspended"
                                  ? "#f59e0b"
                                  : "#ef4444",
                          color: "white",
                        },
                      }}
                    >
                      {repo.status}
                    </span>
                    {repo.authorized && (
                      <span
                        style={{
                          fontSize: "0.75rem",
                          padding: "0.25rem 0.5rem",
                          borderRadius: "4px",
                          backgroundColor: "#10b981",
                          color: "white",
                          fontWeight: 500,
                        }}
                      >
                        Authorized
                      </span>
                    )}
                  </div>
                  <p style={{ fontSize: "0.875rem", color: "#666", marginBottom: "0.75rem", wordBreak: "break-all" }}>
                    {repo.url}
                  </p>
                  <div style={{ fontSize: "0.75rem", color: "#999", display: "flex", flexDirection: "column", gap: "0.25rem" }}>
                    <p>Added {new Date(repo.created_at).toLocaleDateString()}</p>
                    <p>
                      Branch {repo.default_branch || "main"}
                      {repo.has_token ? " · Private token configured" : ""}
                    </p>
                  </div>
                  {editingId === repo.id && (
                    <form
                      onSubmit={(e) => handleUpdate(e, repo.id)}
                      aria-label={`Edit ${repo.owner}/${repo.name}`}
                      style={{ marginTop: "0.75rem", display: "flex", flexDirection: "column", gap: "0.5rem" }}
                    >
                      <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", fontSize: "0.875rem" }}>
                        <input
                          type="checkbox"
                          checked={editData.authorized}
                          onChange={(e) => setEditData({ ...editData, authorized: e.target.checked })}
                          disabled={submitting}
                        />
                        Authorized for scanning
                      </label>
                      <input
                        type="text"
                        aria-label="Default branch"
                        placeholder="Default branch"
                        value={editData.default_branch}
                        onChange={(e) => setEditData({ ...editData, default_branch: e.target.value })}
                        disabled={submitting}
                        style={{ padding: "0.4rem", border: "1px solid #ccc", borderRadius: "4px", fontFamily: "inherit" }}
                      />
                      <input
                        type="password"
                        aria-label="Access token"
                        placeholder={repo.has_token ? "Replace access token (leave blank to keep)" : "Access token for private repository (optional)"}
                        value={editData.auth_token}
                        onChange={(e) => setEditData({ ...editData, auth_token: e.target.value })}
                        disabled={submitting || !editData.authorized}
                        autoComplete="off"
                        style={{ padding: "0.4rem", border: "1px solid #ccc", borderRadius: "4px", fontFamily: "inherit" }}
                      />
                      <div style={{ display: "flex", gap: "0.5rem" }}>
                        <Button type="submit" variant="primary" disabled={submitting}>
                          {submitting ? "Saving..." : "Save"}
                        </Button>
                        <Button type="button" variant="secondary" onClick={() => setEditingId(null)} disabled={submitting}>
                          Cancel
                        </Button>
                      </div>
                    </form>
                  )}
                </div>
                <div style={{ display: "flex", gap: "0.5rem" }}>
                  <Button onClick={() => (editingId === repo.id ? setEditingId(null) : startEdit(repo))} variant="secondary" disabled={loading}>
                    {editingId === repo.id ? "Close" : "Edit"}
                  </Button>
                  <Button
                    onClick={() => handleDelete(repo.id)}
                    variant="secondary"
                    disabled={loading}
                    style={{ color: "#d32f2f" }}
                  >
                    Remove
                  </Button>
                </div>
              </div>
            </Card>
          ))}
        </div>
      )}
    </>
  );
}
