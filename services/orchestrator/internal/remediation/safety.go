package remediation

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ErrUnsafePath is returned for paths that could escape or damage the
// authorized repository checkout.
var ErrUnsafePath = errors.New("unsafe file path")

// ValidatePath confirms p is a clean, repository-relative path inside root
// and returns its normalized form. Symlinks are resolved so a link cannot
// redirect writes outside the checkout.
func ValidatePath(root, p string) (string, error) {
	if p == "" || strings.ContainsAny(p, "\x00\\") || filepath.IsAbs(p) || strings.HasPrefix(p, "~") {
		return "", fmt.Errorf("%w: %q", ErrUnsafePath, p)
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("%w: %q", ErrUnsafePath, p)
	}
	for _, seg := range strings.Split(clean, "/") {
		if seg == ".." || seg == ".git" {
			return "", fmt.Errorf("%w: %q", ErrUnsafePath, p)
		}
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = resolved
	}
	full := filepath.Join(absRoot, filepath.FromSlash(clean))
	if !strings.HasPrefix(full, absRoot+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: %q", ErrUnsafePath, p)
	}
	// Resolve the deepest existing ancestor so symlinked directories or
	// files pointing outside the repository are rejected.
	probe := full
	for {
		if _, err := os.Lstat(probe); err == nil {
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			break
		}
		probe = parent
	}
	resolved, err := filepath.EvalSymlinks(probe)
	if err != nil {
		return "", fmt.Errorf("%w: %q", ErrUnsafePath, p)
	}
	if resolved != absRoot && !strings.HasPrefix(resolved, absRoot+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: %q escapes repository via symlink", ErrUnsafePath, p)
	}
	return clean, nil
}

// assignment captures "<indent><name> <op> <value>" lines so secret values
// can be masked while keeping the identifier for the provider.
var assignment = regexp.MustCompile(`^(\s*(?:(?:export|const|let|var|final|static|private|public|readonly|String|string)\s+)*[A-Za-z_][A-Za-z0-9_.\-]*\s*[:=]\s*)(.*)$`)

// RedactLines masks the value portion of the given 1-based inclusive line
// range. Lines that are not assignments are replaced entirely. The returned
// bool reports whether anything was changed.
func RedactLines(content string, start, end int) (string, bool) {
	lines := strings.Split(content, "\n")
	if start < 1 {
		start = 1
	}
	if end < start {
		end = start
	}
	changed := false
	for i := start - 1; i < end && i < len(lines); i++ {
		if m := assignment.FindStringSubmatch(lines[i]); m != nil {
			lines[i] = m[1] + `"<REDACTED_SECRET>"`
		} else {
			lines[i] = "<REDACTED_SECRET_LINE>"
		}
		changed = true
	}
	return strings.Join(lines, "\n"), changed
}
