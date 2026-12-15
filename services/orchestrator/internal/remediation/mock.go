package remediation

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"strings"
)

// Mock is a deterministic, offline provider for development and tests. It
// handles secret removals and simple dependency version bumps; everything
// else is reported as unsupported.
type Mock struct{}

func (Mock) Name() string  { return "mock" }
func (Mock) Model() string { return "deterministic-v1" }

var (
	adviceVersion = regexp.MustCompile(`(?i)update\s+(\S+)\s+to\s+version\s+(\S+?)\s+or later`)
	identifier    = regexp.MustCompile(`^(\s*(?:(?:export|const|let|var|final|static|private|public|readonly|String|string)\s+)*)([A-Za-z_][A-Za-z0-9_]*)(\s*[:=]\s*)`)
)

func (m Mock) Propose(_ context.Context, req Request) (*Response, error) {
	if len(req.Files) == 0 {
		return nil, ErrUnsupported
	}
	target := req.Files[0]
	switch strings.ToLower(req.Finding.Category) {
	case "secret":
		return m.removeSecret(req.Finding, target)
	case "dependency":
		return m.bumpDependency(req.Finding, target)
	default:
		return nil, ErrUnsupported
	}
}

func (Mock) removeSecret(f FindingContext, file File) (*Response, error) {
	lines := strings.Split(file.Content, "\n")
	start, end := f.StartLine, f.EndLine
	if start < 1 || start > len(lines) {
		return nil, ErrUnsupported
	}
	if end < start {
		end = start
	}
	ext := strings.ToLower(path.Ext(file.Path))
	var names []string
	for i := start - 1; i < end && i < len(lines); i++ {
		m := identifier.FindStringSubmatch(lines[i])
		if m == nil {
			return nil, ErrUnsupported
		}
		name := m[2]
		env := strings.ToUpper(name)
		names = append(names, env)
		var repl string
		switch ext {
		case ".py":
			repl = fmt.Sprintf(`%s%s%sos.environ["%s"]`, m[1], name, m[3], env)
		case ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs":
			repl = fmt.Sprintf(`%s%s%sprocess.env.%s`, m[1], name, m[3], env)
		case ".go":
			repl = fmt.Sprintf(`%s%s%sos.Getenv("%s")`, m[1], name, m[3], env)
		default:
			repl = fmt.Sprintf(`%s%s%s${%s}`, m[1], name, m[3], env)
		}
		lines[i] = repl
	}
	content := strings.Join(lines, "\n")
	if ext == ".py" && !strings.Contains(content, "import os") {
		content = "import os\n" + content
	}
	return &Response{
		Title:       fmt.Sprintf("Remove hardcoded secret from %s", file.Path),
		Explanation: fmt.Sprintf("Replaced the hardcoded credential(s) %s with environment variable lookups. The exposed value must also be rotated; this patch does not revoke it.", strings.Join(names, ", ")),
		Files:       []File{{Path: file.Path, Content: content}},
	}, nil
}

func (Mock) bumpDependency(f FindingContext, file File) (*Response, error) {
	m := adviceVersion.FindStringSubmatch(f.Advice)
	if m == nil || m[2] == "" {
		return nil, ErrUnsupported
	}
	pkg, version := m[1], m[2]
	base := strings.ToLower(path.Base(file.Path))
	lines := strings.Split(file.Content, "\n")
	changed := false
	for i, line := range lines {
		switch {
		case base == "requirements.txt" || strings.HasSuffix(base, ".txt"):
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), strings.ToLower(pkg)) {
				re := regexp.MustCompile(`(?i)^(\s*` + regexp.QuoteMeta(pkg) + `)\s*([=<>!~]=?[^\s;#]*)`)
				if re.MatchString(line) {
					lines[i] = re.ReplaceAllString(line, "${1}=="+version)
					changed = true
				}
			}
		case base == "package.json":
			re := regexp.MustCompile(`("` + regexp.QuoteMeta(pkg) + `"\s*:\s*")[^"]*(")`)
			if re.MatchString(line) {
				lines[i] = re.ReplaceAllString(line, "${1}^"+version+"${2}")
				changed = true
			}
		case base == "go.mod":
			re := regexp.MustCompile(`^(\s*` + regexp.QuoteMeta(pkg) + `\s+)v?\S+`)
			if re.MatchString(line) {
				lines[i] = re.ReplaceAllString(line, "${1}v"+strings.TrimPrefix(version, "v"))
				changed = true
			}
		}
	}
	if !changed {
		return nil, ErrUnsupported
	}
	return &Response{
		Title:       fmt.Sprintf("Upgrade %s to %s", pkg, version),
		Explanation: fmt.Sprintf("Pinned %s to %s, the first version without %s. Run the project's dependency install and tests to confirm compatibility.", pkg, version, f.RuleID),
		Files:       []File{{Path: file.Path, Content: strings.Join(lines, "\n")}},
	}, nil
}
