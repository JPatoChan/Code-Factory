// Package risk implements deterministic, heuristic risk scoring for findings.
//
// Finding risk score (0-100) is a heuristic, distinct from standardized CVSS:
//
//	risk = clamp(round(0.7*S + 3.0*C) + Wcat + Wcred, 0, 100)
//
//	S     severity base: critical=90, high=70, medium=45, low=20, info=5,
//	      unknown/missing=30 (conservative middle ground).
//	C     CVSS base score (0-10) when the scanner reports one; when missing,
//	      C defaults to S/10 so the CVSS term is neutral (risk ≈ S + weights).
//	Wcat  category weight: secret=+8, vulnerability=+4, dependency=0,
//	      misconfiguration=0, code-quality=-8, unknown=0.
//	Wcred credential classification weight for secrets, derived from the rule
//	      ID: high-impact credential classes (payment, cloud, VCS tokens,
//	      private keys) +7, any other secret +3, non-secrets 0.
//
// Repository risk score (0-100) avoids raw finding counts:
//
//	repo = round(0.8*max + 0.2*avgTop10)
//
// where max is the highest finding risk and avgTop10 the mean of the ten
// highest finding risks, so a single critical dominates but density of
// severe findings still raises the score.
package risk

import (
	"math"
	"sort"
	"strings"
)

var severityBase = map[string]float64{
	"critical": 90,
	"high":     70,
	"medium":   45,
	"low":      20,
	"info":     5,
}

const unknownSeverityBase = 30

var categoryWeight = map[string]int{
	"secret":           8,
	"vulnerability":    4,
	"dependency":       0,
	"misconfiguration": 0,
	"code-quality":     -8,
}

// highImpactCredentialKeywords identify credential classes whose exposure has
// outsized blast radius (payments, cloud, source control, private keys).
var highImpactCredentialKeywords = []string{
	"stripe", "aws", "gcp", "azure", "github", "gitlab",
	"private-key", "private_key", "pkcs", "rsa", "ssh",
	"slack", "twilio", "sendgrid", "npm", "pypi", "docker",
}

// Score computes the deterministic heuristic risk score for a finding.
// cvss may be nil when the scanner does not report a CVSS base score.
func Score(severity, category, ruleID string, cvss *float64) int {
	s, ok := severityBase[strings.ToLower(severity)]
	if !ok {
		s = unknownSeverityBase
	}

	c := s / 10 // neutral default when CVSS is unavailable
	if cvss != nil {
		c = math.Max(0, math.Min(10, *cvss))
	}

	score := int(math.Round(0.7*s + 3.0*c))
	score += categoryWeight[strings.ToLower(category)]
	score += credentialWeight(category, ruleID)

	if score < 0 {
		return 0
	}
	if score > 100 {
		return 100
	}
	return score
}

func credentialWeight(category, ruleID string) int {
	if strings.ToLower(category) != "secret" {
		return 0
	}
	id := strings.ToLower(ruleID)
	for _, kw := range highImpactCredentialKeywords {
		if strings.Contains(id, kw) {
			return 7
		}
	}
	return 3
}

// RepositoryScore aggregates finding risk scores into a repository-level
// score that reflects both the worst finding and the density of severe ones.
func RepositoryScore(scores []int) int {
	if len(scores) == 0 {
		return 0
	}
	sorted := append([]int(nil), scores...)
	sort.Sort(sort.Reverse(sort.IntSlice(sorted)))

	max := sorted[0]
	n := len(sorted)
	if n > 10 {
		n = 10
	}
	sum := 0
	for _, v := range sorted[:n] {
		sum += v
	}
	avgTop := float64(sum) / float64(n)

	return int(math.Round(0.8*float64(max) + 0.2*avgTop))
}
