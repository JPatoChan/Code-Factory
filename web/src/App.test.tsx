import { render, screen } from "@testing-library/react";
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
      "Remediation Jobs",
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
});
