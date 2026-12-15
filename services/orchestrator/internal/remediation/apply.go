package remediation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Redaction describes the secret range that was masked when a proposal's
// diff was generated; the same masking is replayed before applying it.
type Redaction struct {
	Path       string
	Start, End int
}

// ApplyPatch applies a unified diff inside root using git apply. Paths in the
// diff must already have been validated. For redacted proposals the masked
// lines are reproduced first so the diff context matches, and the result is
// rejected if any placeholder survives (the patch must replace the secret).
func ApplyPatch(ctx context.Context, root, diff string, red *Redaction) error {
	if strings.TrimSpace(diff) == "" {
		return fmt.Errorf("empty patch")
	}
	if red != nil {
		rel, err := ValidatePath(root, red.Path)
		if err != nil {
			return err
		}
		full := filepath.Join(root, filepath.FromSlash(rel))
		raw, err := os.ReadFile(full)
		if err != nil {
			return fmt.Errorf("read %s: %w", rel, err)
		}
		masked, _ := RedactLines(string(raw), red.Start, red.End)
		if err := os.WriteFile(full, []byte(masked), 0o644); err != nil {
			return err
		}
	}

	for _, args := range [][]string{{"apply", "--check", "--whitespace=nowarn"}, {"apply", "--whitespace=nowarn"}} {
		cmd := exec.CommandContext(ctx, "git", append(args, "-")...)
		cmd.Dir = root
		cmd.Stdin = strings.NewReader(diff)
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("patch does not apply cleanly: %s", strings.TrimSpace(stderr.String()))
		}
	}

	if red != nil {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(red.Path)))
		if err != nil {
			return err
		}
		if strings.Contains(string(raw), "<REDACTED_SECRET") {
			return fmt.Errorf("patch left redacted secret placeholders in %s", red.Path)
		}
	}
	return nil
}

// Revision identifies the checkout state a proposal was generated against:
// the git HEAD when available, otherwise a content hash of the given files.
func Revision(ctx context.Context, root string, files []string) string {
	cmd := exec.CommandContext(ctx, "git", "rev-parse", "HEAD")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if out, err := cmd.Output(); err == nil {
		if sha := strings.TrimSpace(string(out)); len(sha) >= 7 {
			return sha
		}
	}
	h := sha256.New()
	for _, f := range files {
		h.Write([]byte(f))
		h.Write([]byte{0})
		if b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f))); err == nil {
			h.Write(b)
		}
		h.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}
