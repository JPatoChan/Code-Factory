// Package dedup computes stable, deterministic vulnerability fingerprints
// used to group equivalent findings across scans and scanners.
//
// Fingerprint input: repository ID, category, a vulnerability identifier
// (rule ID, falling back to rule name), the normalized file path, and a
// locator that keeps distinct vulnerabilities in the same file apart:
//
//   - dependency findings: the scanner-neutral external ID remainder
//     (CVE + affected package), since line numbers are meaningless there and
//     one CVE may affect several packages in the same manifest;
//   - all other categories: the start line.
//
// Cross-scanner grouping therefore only happens when scanners agree on the
// identifier, category, path, and locator — sufficient evidence they report
// the same vulnerability. Scanner name and scan execution ID are deliberately
// excluded so recurring findings across scans map to the same group.
package dedup

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

// workspacePath matches the ephemeral clone prefix used during scan
// execution (e.g. /tmp/scan_3_7/repo/), which varies per scan run.
var workspacePath = regexp.MustCompile(`^/tmp/scan_\d+_\d+/repo/`)

// NormalizePath converts scanner-reported paths to a stable
// repository-relative form.
func NormalizePath(p string) string {
	p = workspacePath.ReplaceAllString(p, "")
	p = strings.TrimPrefix(p, "./")
	p = strings.TrimPrefix(p, "/")
	return p
}

// Fingerprint returns the deterministic group fingerprint for a finding.
// startLine may be nil; externalID is the scanner-prefixed unique ID.
func Fingerprint(repositoryID int64, category, ruleID, ruleName, filePath, scanner, externalID string, startLine *int) string {
	identifier := strings.ToLower(strings.TrimSpace(ruleID))
	if identifier == "" {
		identifier = strings.ToLower(strings.TrimSpace(ruleName))
	}

	var locator string
	if strings.ToLower(category) == "dependency" {
		// Scanner-neutral remainder: strip the "<scanner>_" prefix so the
		// same CVE+package reported by another tool fingerprints identically.
		locator = strings.ToLower(strings.TrimPrefix(externalID, scanner+"_"))
	} else {
		line := 0
		if startLine != nil {
			line = *startLine
		}
		locator = fmt.Sprintf("L%d", line)
	}

	input := fmt.Sprintf("v1|%d|%s|%s|%s|%s",
		repositoryID, strings.ToLower(category), identifier, NormalizePath(filePath), locator)
	sum := sha256.Sum256([]byte(input))
	return hex.EncodeToString(sum[:])
}
