package risk

import "testing"

func f(v float64) *float64 { return &v }

func TestScoreBoundaries(t *testing.T) {
	// High-impact credential on a critical secret must clamp at 100.
	if got := Score("critical", "secret", "stripe-access-token", nil); got != 100 {
		t.Fatalf("stripe secret: want 100, got %d", got)
	}
	// Lowest inputs must not go below 0.
	if got := Score("info", "code-quality", "", f(0)); got < 0 {
		t.Fatalf("score below 0: %d", got)
	}
	// Out-of-range CVSS values are clamped into [0,10].
	if a, b := Score("critical", "dependency", "x", f(99)), Score("critical", "dependency", "x", f(10)); a != b {
		t.Fatalf("cvss clamp: %d != %d", a, b)
	}
}

func TestScoreConsistencyAndOrdering(t *testing.T) {
	// Deterministic: identical inputs give identical outputs.
	if Score("high", "dependency", "CVE-1", f(8.1)) != Score("high", "dependency", "CVE-1", f(8.1)) {
		t.Fatal("score not deterministic")
	}
	// Severity ordering is preserved with no CVSS.
	crit := Score("critical", "dependency", "", nil)
	high := Score("high", "dependency", "", nil)
	med := Score("medium", "dependency", "", nil)
	low := Score("low", "dependency", "", nil)
	if !(crit > high && high > med && med > low) {
		t.Fatalf("severity ordering broken: %d %d %d %d", crit, high, med, low)
	}
	// Higher CVSS raises risk within the same severity.
	if Score("high", "dependency", "", f(9.8)) <= Score("high", "dependency", "", f(4.0)) {
		t.Fatal("CVSS does not influence score")
	}
}

func TestScoreMissingMetadata(t *testing.T) {
	// Unknown severity and category use conservative defaults, not failures.
	got := Score("", "", "", nil)
	if got <= 0 || got > 50 {
		t.Fatalf("missing metadata should yield conservative mid-low score, got %d", got)
	}
	// Missing CVSS is neutral: equals severity base for weightless categories.
	if Score("medium", "dependency", "", nil) != 45 {
		t.Fatalf("missing CVSS should be neutral, got %d", Score("medium", "dependency", "", nil))
	}
}

func TestRepositoryScore(t *testing.T) {
	if RepositoryScore(nil) != 0 {
		t.Fatal("empty repo should score 0")
	}
	single := RepositoryScore([]int{80})
	if single != 80 {
		t.Fatalf("single finding: want 80, got %d", single)
	}
	// Density of severe findings raises the score beyond a lone max.
	dense := RepositoryScore([]int{80, 80, 80, 80, 80})
	sparse := RepositoryScore([]int{80, 10, 10, 10, 10})
	if dense <= sparse {
		t.Fatalf("density not reflected: dense=%d sparse=%d", dense, sparse)
	}
	if dense > 100 {
		t.Fatalf("repo score above 100: %d", dense)
	}
}
