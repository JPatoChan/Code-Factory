package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
)

// TrivyArtifact represents the scan target.
type TrivyArtifact struct {
	Type            string         `json:"Type"`
	Name            string         `json:"Name"`
	Vulnerabilities []TrivyVuln    `json:"Vulnerabilities"`
	Misconfigs      []TrivyMisconf `json:"Misconfigurations"`
}

// TrivyVuln represents a vulnerability from Trivy.
type TrivyVuln struct {
	VulnerabilityID  string   `json:"VulnerabilityID"`
	PkgID            string   `json:"PkgID"`
	PkgName          string   `json:"PkgName"`
	PkgVersion       string   `json:"PkgVersion"`
	Severity         string   `json:"Severity"`
	Title            string   `json:"Title"`
	Description      string   `json:"Description"`
	FixedVersion     string   `json:"FixedVersion"`
	References       []string `json:"References"`
	CVSS             map[string]struct {
		V3Score float64 `json:"V3Score"`
		V2Score float64 `json:"V2Score"`
	} `json:"CVSS"`
}

// cvssScore returns the highest reported CVSS base score, preferring v3.
func (v TrivyVuln) cvssScore() *float64 {
	var best float64
	for _, c := range v.CVSS {
		s := c.V3Score
		if s == 0 {
			s = c.V2Score
		}
		if s > best {
			best = s
		}
	}
	if best == 0 {
		return nil
	}
	return &best
}

// TrivyMisconf represents a misconfiguration issue from Trivy.
type TrivyMisconf struct {
	Type        string `json:"Type"`
	ID          string `json:"ID"`
	Title       string `json:"Title"`
	Description string `json:"Description"`
	Message     string `json:"Message"`
	Severity    string `json:"Severity"`
	Misconfig   struct {
		Code struct {
			Lines []struct {
				Number      int    `json:"Number"`
				Content     string `json:"Content"`
				IsCause     bool   `json:"IsCause"`
				Annotation  string `json:"Annotation"`
				Truncated   bool   `json:"Truncated"`
				Highlighted string `json:"Highlighted"`
				FirstCause  bool   `json:"FirstCause"`
				LastCause   bool   `json:"LastCause"`
			} `json:"Lines"`
		} `json:"Code"`
		Provider string `json:"Provider"`
	} `json:"Misconfig"`
}

// TrivyResult represents Trivy JSON output.
type TrivyResult struct {
	Results []TrivyArtifact `json:"Results"`
}

// Trivy implements the Scanner interface for Trivy.
type Trivy struct{}

// NewTrivy creates a new Trivy scanner instance.
func NewTrivy() *Trivy {
	return &Trivy{}
}

// Name returns the scanner name.
func (t *Trivy) Name() string {
	return "trivy"
}

// Scan runs Trivy on a repository and returns normalized findings.
func (t *Trivy) Scan(ctx context.Context, repoPath string) ([]Finding, error) {
	cmd := exec.CommandContext(ctx, "trivy", "fs", "--format", "json", "--severity", "CRITICAL,HIGH,MEDIUM,LOW", repoPath)
	
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	
	// Trivy exits 0 if no vulns, 1 if vulns found
	_ = cmd.Run()
	
	if ctx.Err() != nil {
		return nil, fmt.Errorf("trivy scan cancelled or timeout: %w", ctx.Err())
	}
	
	var result TrivyResult
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		return nil, fmt.Errorf("failed to parse trivy output: %w", err)
	}
	
	var findings []Finding
	
	// Process vulnerabilities
	for _, artifact := range result.Results {
		path := RelPath(repoPath, artifact.Name)
		for _, vuln := range artifact.Vulnerabilities {
			severity := normalizeSeverity(vuln.Severity)
			finding := Finding{
				ExternalID:        fmt.Sprintf("trivy_%s_%s", vuln.VulnerabilityID, vuln.PkgName),
				Severity:          severity,
				Category:          "dependency",
				RuleID:            vuln.VulnerabilityID,
				RuleName:          vuln.Title,
				FilePath:          path,
				StartLine:         1,
				Description:       vuln.Description,
				RemediationAdvice: fmt.Sprintf("Update %s to version %s or later", vuln.PkgName, vuln.FixedVersion),
				CVSS:              vuln.cvssScore(),
			}
			findings = append(findings, finding)
		}
		
		// Process misconfigurations
		for _, misconf := range artifact.Misconfigs {
			severity := normalizeSeverity(misconf.Severity)
			startLine := 1
			if len(misconf.Misconfig.Code.Lines) > 0 {
				startLine = misconf.Misconfig.Code.Lines[0].Number
			}
			
			endLine := startLine
			if len(misconf.Misconfig.Code.Lines) > 1 {
				endLine = misconf.Misconfig.Code.Lines[len(misconf.Misconfig.Code.Lines)-1].Number
			}
			
			finding := Finding{
				ExternalID:        fmt.Sprintf("trivy_%s_%s_%d", misconf.ID, path, startLine),
				Severity:          severity,
				Category:          "misconfiguration",
				RuleID:            misconf.ID,
				RuleName:          misconf.Title,
				FilePath:          path,
				StartLine:         startLine,
				EndLine:           &endLine,
				Description:       misconf.Message,
				RemediationAdvice: "Review and fix the misconfiguration as described in the issue.",
			}
			findings = append(findings, finding)
		}
	}
	
	return findings, nil
}
