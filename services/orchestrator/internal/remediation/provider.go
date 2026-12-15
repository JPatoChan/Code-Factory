// Package remediation generates reviewable patch proposals for findings via a
// pluggable provider (deterministic mock or an OpenAI-compatible LLM) and
// enforces path safety and secret redaction around provider output.
package remediation

import (
	"context"
	"errors"
)

// ErrUnsupported signals the provider cannot propose a fix for this finding.
var ErrUnsupported = errors.New("finding type not supported by remediation provider")

// MaxFileBytes bounds file content accepted from and sent to providers.
const MaxFileBytes = 512 * 1024

// FindingContext is the scanner-neutral description of a finding sent to a
// provider. It never contains credentials or raw secret values.
type FindingContext struct {
	ID          int64
	Scanner     string
	Severity    string
	Category    string
	RuleID      string
	RuleName    string
	FilePath    string
	StartLine   int
	EndLine     int
	Description string
	Advice      string
}

// File is a repository-relative path with its full content.
type File struct {
	Path    string
	Content string
}

// Request is the provider input.
type Request struct {
	Finding FindingContext
	Files   []File
}

// Response is the provider output: full replacement contents for files.
type Response struct {
	Title       string
	Explanation string
	Files       []File
}

// Provider proposes fixes.
type Provider interface {
	Name() string
	Model() string
	Propose(ctx context.Context, req Request) (*Response, error)
}
