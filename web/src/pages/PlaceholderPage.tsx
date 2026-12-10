import { Card, EmptyState } from "../components/ui";
import { NAV_ITEMS } from "../nav";

const COPY: Record<string, string> = {
  "/repositories":
    "Repository authorization arrives with the GitHub App integration. Nothing is scanned unless explicitly authorized.",
  "/findings":
    "Findings will appear here once scanner integrations (Semgrep, Trivy, Gitleaks) are connected.",
  "/jobs": "Remediation jobs will be listed here once the remediation workflow is implemented.",
  "/pull-requests":
    "Generated fixes will be submitted as pull requests for human review. Nothing is merged automatically.",
  "/audit-log": "Audit events will be recorded here once workflows are implemented.",
  "/settings": "Configuration options will be available in a later phase.",
};

export function PlaceholderPage({ path }: { path: string }) {
  const item = NAV_ITEMS.find((i) => i.path === path);
  if (!item) return null;
  return (
    <>
      <PageHeader title={item.title} description={item.description} />
      <Card>
        <EmptyState
          title={`No ${item.title.toLowerCase()} yet`}
          description={COPY[path] ?? "Not implemented yet."}
        />
      </Card>
    </>
  );
}

export function PageHeader({ title, description }: { title: string; description: string }) {
  return (
    <header className="page-header">
      <h1>{title}</h1>
      <p>{description}</p>
    </header>
  );
}
