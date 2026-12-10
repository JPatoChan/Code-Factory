export interface NavItem {
  path: string;
  label: string;
  title: string;
  description: string;
}

export const NAV_ITEMS: NavItem[] = [
  { path: "/", label: "Overview", title: "Overview", description: "Platform and service health." },
  {
    path: "/repositories",
    label: "Repositories",
    title: "Repositories",
    description: "Repositories explicitly authorized for scanning and remediation.",
  },
  {
    path: "/findings",
    label: "Security Findings",
    title: "Security Findings",
    description: "Vulnerabilities detected in authorized repositories.",
  },
  {
    path: "/jobs",
    label: "Remediation Jobs",
    title: "Remediation Jobs",
    description: "Fix generation and isolated validation runs.",
  },
  {
    path: "/pull-requests",
    label: "Pull Requests",
    title: "Pull Requests",
    description: "Proposed fixes awaiting human review.",
  },
  {
    path: "/audit-log",
    label: "Audit Log",
    title: "Audit Log",
    description: "Immutable record of platform and reviewer actions.",
  },
  {
    path: "/settings",
    label: "Settings",
    title: "Settings",
    description: "Workspace, integrations, and policy configuration.",
  },
];
