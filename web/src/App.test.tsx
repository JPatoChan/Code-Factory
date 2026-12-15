import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";

afterEach(() => vi.unstubAllGlobals());

function renderAt(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  );
}

describe("App shell", () => {
  it("renders all navigation entries", () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(() => new Promise(() => {})),
    );
    renderAt("/");
    const nav = screen.getByRole("navigation", { name: "Primary" });
    for (const label of [
      "Overview",
      "Repositories",
      "Security Findings",
      "Remediation",
      "Pull Requests",
      "Audit Log",
      "Settings",
    ]) {
      expect(nav).toHaveTextContent(label);
    }
  });

  it("shows real service health from the API", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        Response.json({
          data: {
            status: "degraded",
            service: "orchestrator",
            checked_at: new Date().toISOString(),
            dependencies: [{ name: "redis", status: "down", error: "unreachable" }],
          },
        }),
      ),
    );
    renderAt("/");
    expect(await screen.findByText("Degraded")).toBeInTheDocument();
    expect(screen.getByText("Unreachable")).toBeInTheDocument();
  });

  it("shows an error state when the API is unavailable", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new Error("network down");
      }),
    );
    renderAt("/");
    expect(await screen.findByText("Orchestrator unreachable")).toBeInTheDocument();
  });

  it("renders the security findings page", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => Response.json({ data: [] })),
    );

    renderAt("/findings");

    expect(
      screen.getByRole("heading", { name: "Security Findings" }),
    ).toBeInTheDocument();

    expect(
      await screen.findByText(/No security findings/i),
    ).toBeInTheDocument();
  });

  it("renders remediation proposals with a diff preview and approval controls", async () => {
    const proposal = {
      id: 7, repository_id: 1, finding_id: 9, provider: "mock", status: "proposed",
      title: "Remove hardcoded secret from config.py", explanation: "Use env vars.",
      diff: "--- a/config.py\n+++ b/config.py\n@@ -1,1 +1,1 @@\n-KEY = \"<REDACTED_SECRET>\"\n+KEY = os.environ[\"KEY\"]\n",
      affected_files: ["config.py"], redacted: true, requested_by: "api", created_at: new Date().toISOString(),
    };
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.endsWith("/approve") && init?.method === "POST") {
        return Response.json({ data: { ...proposal, status: "approved", decided_by: "reviewer" } });
      }
      return Response.json({ data: [proposal] });
    });
    vi.stubGlobal("fetch", fetchMock);

    renderAt("/jobs");
    expect(await screen.findByText(/Remove hardcoded secret/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "View diff" }));
    expect(screen.getByLabelText("Unified diff")).toHaveTextContent('KEY = os.environ["KEY"]');

    fireEvent.click(screen.getByRole("button", { name: "Approve" }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith("/api/v1/remediation-proposals/7/approve", expect.objectContaining({ method: "POST" })));
  });
});
