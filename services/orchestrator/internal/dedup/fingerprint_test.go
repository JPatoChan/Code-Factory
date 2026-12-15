package dedup

import "testing"

func line(n int) *int { return &n }

func TestFingerprintStability(t *testing.T) {
	a := Fingerprint(3, "secret", "stripe-access-token", "Stripe token", "src/vulnerable.py", "gitleaks", "gl_1", line(11))
	b := Fingerprint(3, "secret", "stripe-access-token", "Stripe token", "src/vulnerable.py", "gitleaks", "gl_1", line(11))
	if a != b || len(a) != 64 {
		t.Fatalf("fingerprint not stable: %s vs %s", a, b)
	}
}

func TestRecurringAcrossScansAndWorkspaces(t *testing.T) {
	// Same finding reported in different scan workspaces must match.
	a := Fingerprint(3, "vulnerability", "rule.sql", "SQL", "/tmp/scan_3_1/repo/src/App.java", "semgrep", "s_1", line(24))
	b := Fingerprint(3, "vulnerability", "rule.sql", "SQL", "/tmp/scan_3_9/repo/src/App.java", "semgrep", "s_1", line(24))
	if a != b {
		t.Fatal("workspace path prefix broke recurrence detection")
	}
	// Cross-scanner: same CVE+package+path groups regardless of scanner.
	c := Fingerprint(3, "dependency", "CVE-2024-1", "t1", "requirements.txt", "trivy", "trivy_CVE-2024-1_django", line(1))
	d := Fingerprint(3, "dependency", "CVE-2024-1", "t2", "requirements.txt", "grype", "grype_CVE-2024-1_django", line(1))
	if c != d {
		t.Fatal("cross-scanner dependency finding did not group")
	}
}

func TestNoFalseMerges(t *testing.T) {
	base := Fingerprint(3, "secret", "generic-api-key", "Key", "src/a.py", "gitleaks", "g1", line(5))
	// Distinct line in the same file is a distinct vulnerability.
	if base == Fingerprint(3, "secret", "generic-api-key", "Key", "src/a.py", "gitleaks", "g2", line(9)) {
		t.Fatal("merged distinct secrets in the same file")
	}
	// Distinct rule in the same file/line is distinct.
	if base == Fingerprint(3, "secret", "aws-access-key", "Key", "src/a.py", "gitleaks", "g3", line(5)) {
		t.Fatal("merged distinct rules")
	}
	// Same CVE affecting different packages in one manifest stays distinct.
	p1 := Fingerprint(3, "dependency", "CVE-1", "t", "requirements.txt", "trivy", "trivy_CVE-1_django", line(1))
	p2 := Fingerprint(3, "dependency", "CVE-1", "t", "requirements.txt", "trivy", "trivy_CVE-1_pillow", line(1))
	if p1 == p2 {
		t.Fatal("merged same CVE across different packages")
	}
}

func TestRepositoryIsolation(t *testing.T) {
	a := Fingerprint(3, "secret", "stripe-access-token", "S", "src/v.py", "gitleaks", "g", line(11))
	b := Fingerprint(4, "secret", "stripe-access-token", "S", "src/v.py", "gitleaks", "g", line(11))
	if a == b {
		t.Fatal("fingerprints leaked across repositories")
	}
}
