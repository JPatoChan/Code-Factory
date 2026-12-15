package remediation

import (
	"fmt"
	"strings"
)

const (
	contextLines = 3
	lcsLimit     = 4_000_000 // max n*m cells for the exact LCS
)

type op struct {
	kind byte // ' ', '-', '+'
	text string
}

// UnifiedDiff renders a unified diff between old and new content for path.
// It returns "" when the contents are identical.
func UnifiedDiff(path, oldContent, newContent string) string {
	if oldContent == newContent {
		return ""
	}
	a := splitLines(oldContent)
	b := splitLines(newContent)
	ops := diffOps(a, b)

	var sb strings.Builder
	fmt.Fprintf(&sb, "--- a/%s\n+++ b/%s\n", path, path)

	// Group changes into hunks separated by more than 2*context lines.
	var hunk []op
	oldLine, newLine := 1, 1
	hunkOld, hunkNew := 1, 1
	lastChange := -1
	flush := func() {
		if len(hunk) == 0 {
			return
		}
		// Trim trailing context beyond contextLines.
		trail := 0
		for i := len(hunk) - 1; i >= 0 && hunk[i].kind == ' '; i-- {
			trail++
		}
		if trail > contextLines {
			hunk = hunk[:len(hunk)-(trail-contextLines)]
		}
		oc, nc := 0, 0
		for _, o := range hunk {
			if o.kind != '+' {
				oc++
			}
			if o.kind != '-' {
				nc++
			}
		}
		fmt.Fprintf(&sb, "@@ -%d,%d +%d,%d @@\n", hunkOld, oc, hunkNew, nc)
		for _, o := range hunk {
			sb.WriteByte(o.kind)
			sb.WriteString(o.text)
			sb.WriteByte('\n')
		}
		hunk = nil
	}

	for i, o := range ops {
		if o.kind == ' ' {
			if len(hunk) > 0 {
				hunk = append(hunk, o)
				if i-lastChange > 2*contextLines {
					flush()
				}
			}
		} else {
			if len(hunk) == 0 {
				// Open a hunk with leading context.
				startIdx := i - contextLines
				if startIdx < 0 {
					startIdx = 0
				}
				hunkOld, hunkNew = oldLine, newLine
				for j := startIdx; j < i; j++ {
					hunk = append(hunk, ops[j])
					hunkOld--
					hunkNew--
				}
			}
			hunk = append(hunk, o)
			lastChange = i
		}
		if o.kind != '+' {
			oldLine++
		}
		if o.kind != '-' {
			newLine++
		}
	}
	flush()
	return sb.String()
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

// diffOps computes an edit script using common prefix/suffix trimming and an
// exact LCS on the remaining middle when it is small enough.
func diffOps(a, b []string) []op {
	pre := 0
	for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
		pre++
	}
	suf := 0
	for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
		suf++
	}
	ma, mb := a[pre:len(a)-suf], b[pre:len(b)-suf]

	var ops []op
	for _, l := range a[:pre] {
		ops = append(ops, op{' ', l})
	}
	if len(ma)*len(mb) <= lcsLimit {
		ops = append(ops, lcsOps(ma, mb)...)
	} else {
		for _, l := range ma {
			ops = append(ops, op{'-', l})
		}
		for _, l := range mb {
			ops = append(ops, op{'+', l})
		}
	}
	for _, l := range a[len(a)-suf:] {
		ops = append(ops, op{' ', l})
	}
	return ops
}

func lcsOps(a, b []string) []op {
	n, m := len(a), len(b)
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	var ops []op
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case a[i] == b[j]:
			ops = append(ops, op{' ', a[i]})
			i++
			j++
		case dp[i+1][j] >= dp[i][j+1]:
			ops = append(ops, op{'-', a[i]})
			i++
		default:
			ops = append(ops, op{'+', b[j]})
			j++
		}
	}
	for ; i < n; i++ {
		ops = append(ops, op{'-', a[i]})
	}
	for ; j < m; j++ {
		ops = append(ops, op{'+', b[j]})
	}
	return ops
}
