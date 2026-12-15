package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
)

// SemgrepFinding represents a single issue from Semgrep.
type SemgrepFinding struct {
	CheckID string `json:"check_id"`
	Path    string `json:"path"`
	Start   struct {
		Line   int `json:"line"`
		Col    int `json:"col"`
		Offset int `json:"offset"`
	} `json:"start"`
	End struct {
		Line   int `json:"line"`
		Col    int `json:"col"`
		Offset int `json:"offset"`
	} `json:"end"`
	Message string `json:"message"`
	Extra   struct {
		Message            string `json:"message"`
		Severity           string `json:"severity"`
		IsIgnored          bool   `json:"is_ignored"`
		ValidatedMessage   string `json:"validated_message"`
		Lines              string `json:"lines"`
		MetavarMatches     []any  `json:"metavar_matches"`
		DataflowTrace      []any  `json:"dataflow_trace"`
		MissingAnnotations []any  `json:"missing_annotations"`
		FixesApplied       int    `json:"fixes_applied"`
		IsFixableByLanguage bool   `json:"is_fixable_by_language"`
		Engine             string `json:"engine"`
		EngineKind         string `json:"engine_kind"`
		Language           string `json:"language"`
		Pattern            string `json:"pattern"`
		PatternRangev2     struct {
			Start struct {
				Line   int `json:"line"`
				Offset int `json:"offset"`
			} `json:"start"`
			End struct {
				Line   int `json:"line"`
				Offset int `json:"offset"`
			} `json:"end"`
		} `json:"pattern_range_v2"`
	} `json:"extra"`
}

// SemgrepOutput represents Semgrep JSON output.
type SemgrepOutput struct {
	Results []SemgrepFinding `json:"results"`
	Errors  []any            `json:"errors"`
}

// Semgrep implements the Scanner interface for Semgrep.
type Semgrep struct {
	configPath string
}

// NewSemgrep creates a new Semgrep scanner instance.
func NewSemgrep(configPath string) *Semgrep {
	if configPath == "" {
		configPath = "p/security-audit" // Default Semgrep ruleset
	}
	return &Semgrep{configPath: configPath}
}

// Name returns the scanner name.
func (s *Semgrep) Name() string {
	return "semgrep"
}

// Scan runs Semgrep on a repository and returns normalized findings.
func (s *Semgrep) Scan(ctx context.Context, repoPath string) ([]Finding, error) {
	cmd := exec.CommandContext(ctx, "semgrep", "--json", "--config", s.configPath, repoPath)
	
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	
	err := cmd.Run()
	// Semgrep exits with 1 if findings are found (and sometimes on error)
	// We only care if it failed catastrophically
	if err != nil && ctx.Err() != nil {
		return nil, fmt.Errorf("semgrep scan cancelled or timeout: %w", ctx.Err())
	}
	
	var output SemgrepOutput
	if err := json.Unmarshal(stdout.Bytes(), &output); err != nil {
		return nil, fmt.Errorf("failed to parse semgrep output: %w", err)
	}
	
	// Convert to normalized findings
	var findings []Finding
	for _, result := range output.Results {
		if result.Extra.IsIgnored {
			continue
		}
		
		severity := normalizeSeverity(result.Extra.Severity)
		endLine := result.End.Line
		if endLine == 0 {
			endLine = result.Start.Line
		}
		
		path := RelPath(repoPath, result.Path)
		finding := Finding{
			ExternalID:        fmt.Sprintf("semgrep_%s_%s_%d", result.CheckID, path, result.Start.Line),
			Severity:          severity,
			Category:          "code-quality",
			RuleID:            result.CheckID,
			RuleName:          result.CheckID,
			FilePath:          path,
			StartLine:         result.Start.Line,
			EndLine:           &endLine,
			Description:       result.Extra.Message,
			RemediationAdvice: "Review the detected issue and apply appropriate fixes.",
		}
		findings = append(findings, finding)
	}
	
	return findings, nil
}

// normalizeSeverity converts scanner severity to standard format.
func normalizeSeverity(sev string) string {
	switch strings.ToLower(sev) {
	case "error", "critical":
		return "critical"
	case "warning", "high":
		return "high"
	case "info", "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "info"
	}
}
