package scanner

import (
	"context"
	"testing"

	"github.com/pakoanalytics/codefactory/orchestrator/internal/domain"
)

func TestRelPathNormalizesAcrossScanners(t *testing.T) {
	repo := "/tmp/scan_3_7/repo"
	cases := map[string]string{
		"/tmp/scan_3_7/repo/src/app.py": "src/app.py", // semgrep absolute
		"src/app.py":                    "src/app.py", // gitleaks relative
		"./requirements.txt":            "requirements.txt",
		"/requirements.txt":             "requirements.txt",
		"/etc/passwd":                   "etc/passwd", // outside repo: never left absolute
	}
	for in, want := range cases {
		if got := RelPath(repo, in); got != want {
			t.Errorf("RelPath(%q) = %q, want %q", in, got, want)
		}
	}
}

type memStore struct {
	existing *domain.Finding
	updated  *domain.Finding
	created  *domain.Finding
}

func (m *memStore) CreateFinding(_ context.Context, f *domain.Finding) (int64, error) {
	m.created = f
	return 42, nil
}
func (m *memStore) GetFindingByExternalID(context.Context, int64, string) (*domain.Finding, error) {
	return m.existing, nil
}
func (m *memStore) UpdateFinding(_ context.Context, f *domain.Finding) error { m.updated = f; return nil }

func TestPersistFindingsRescanPreservesCVSSAndTriage(t *testing.T) {
	cvss := 9.8
	st := &memStore{existing: &domain.Finding{ID: 7, Status: "false_positive", CVSSScore: &cvss, RiskScore: 90}}
	in := []Finding{{ExternalID: "trivy_CVE-1_pkg", Severity: "high", Category: "dependency", RuleID: "CVE-1", FilePath: "requirements.txt", StartLine: 1}}

	persisted, err := PersistFindings(context.Background(), in, 2, 3, "trivy", st)
	if err != nil || len(persisted) != 1 {
		t.Fatalf("persist: %v (%d)", err, len(persisted))
	}
	if st.created != nil || st.updated == nil || st.updated.ID != 7 {
		t.Fatal("rescan should update the existing finding, not create a new one")
	}
	if st.updated.CVSSScore == nil || *st.updated.CVSSScore != cvss {
		t.Fatalf("CVSS score lost on rescan: %v", st.updated.CVSSScore)
	}
	if st.updated.Status != "false_positive" {
		t.Fatalf("triage status overwritten on rescan: %s", st.updated.Status)
	}
	if st.updated.RiskScore == 0 {
		t.Fatal("risk score should be recomputed with preserved CVSS")
	}
}

func TestPersistFindingsReopensRemediated(t *testing.T) {
	st := &memStore{existing: &domain.Finding{ID: 1, Status: "remediated"}}
	_, err := PersistFindings(context.Background(), []Finding{{ExternalID: "x", Severity: "low"}}, 1, 1, "semgrep", st)
	if err != nil || st.updated.Status != "open" {
		t.Fatalf("remediated finding seen again must reopen, got %q (%v)", st.updated.Status, err)
	}
}
