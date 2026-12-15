package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
)

// GitLeaksMatch represents a secret match from Gitleaks.
type GitLeaksMatch struct {
	Description string `json:"Description"`
	StartLine   int    `json:"StartLine"`
	EndLine     int    `json:"EndLine"`
	StartColumn int    `json:"StartColumn"`
	EndColumn   int    `json:"EndColumn"`
	Secret      string `json:"Secret"`
	File        string `json:"File"`
	Match       string `json:"Match"`
	Tags        []string `json:"Tags"`
	RuleID      string `json:"RuleID"`
}

// GitLeaksResult represents Gitleaks JSON output.
type GitLeaksResult struct {
	Results []GitLeaksMatch `json:"results"`
}

// GitLeaks implements the Scanner interface for Gitleaks.
type GitLeaks struct{}

// NewGitLeaks creates a new GitLeaks scanner instance.
func NewGitLeaks() *GitLeaks {
	return &GitLeaks{}
}

// Name returns the scanner name.
func (g *GitLeaks) Name() string {
	return "gitleaks"
}

// Scan runs Gitleaks on a repository and returns normalized findings.
func (g *GitLeaks) Scan(ctx context.Context, repoPath string) ([]Finding, error) {
	cmd := exec.CommandContext(ctx, "gitleaks", "detect", "--source", repoPath, "--no-banner", "--report-format", "json", "--report-path", "/dev/stdout")

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	// Gitleaks exits 0 when clean, 1 when leaks are found; anything else is a failure.
	err := cmd.Run()

	if ctx.Err() != nil {
		return nil, fmt.Errorf("gitleaks scan cancelled or timeout: %w", ctx.Err())
	}

	if err != nil {
		var exitErr *exec.ExitError
		if !(errors.As(err, &exitErr) && exitErr.ExitCode() == 1) {
			return nil, fmt.Errorf("gitleaks execution failed: %w: %s", err, stderr.String())
		}
	}

	// Gitleaks reports a top-level JSON array of matches.
	var matches []GitLeaksMatch
	out := bytes.TrimSpace(stdout.Bytes())
	if len(out) > 0 {
		if err := json.Unmarshal(out, &matches); err != nil {
			return nil, fmt.Errorf("failed to parse gitleaks output: %w", err)
		}
	}

	var findings []Finding

	for _, match := range matches {
		// Never include the actual secret in finding data
		path := RelPath(repoPath, match.File)
		finding := Finding{
			ExternalID:        fmt.Sprintf("gitleaks_%s_%s_%d", match.RuleID, path, match.StartLine),
			Severity:          "critical",
			Category:          "secret",
			RuleID:            match.RuleID,
			RuleName:          match.Description,
			FilePath:          path,
			StartLine:         match.StartLine,
			EndLine:           &match.EndLine,
			Description:       "Potential secret exposure detected",
			RemediationAdvice: "Remove the secret from the repository and rotate credentials. Refer to your security policy for handling exposed secrets.",
		}
		findings = append(findings, finding)
	}
	
	return findings, nil
}
