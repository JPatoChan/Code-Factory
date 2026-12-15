package remediation

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidatePathRejectsEscapes(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	_ = os.WriteFile(filepath.Join(outside, "target"), []byte("x"), 0o644)
	_ = os.Symlink(outside, filepath.Join(root, "link"))
	_ = os.MkdirAll(filepath.Join(root, "src"), 0o755)

	for _, bad := range []string{"", "../x", "src/../../x", "/abs", ".git/config", "a/.git/hooks", "link/target", "link/new", "~/x", "a\\b", "src/\x00"} {
		if _, err := ValidatePath(root, bad); err == nil {
			t.Errorf("accepted unsafe path %q", bad)
		}
	}
	for in, want := range map[string]string{"src/app.py": "src/app.py", "./src/app.py": "src/app.py", "src//x/../app.py": "src/app.py"} {
		if got, err := ValidatePath(root, in); err != nil || got != want {
			t.Errorf("ValidatePath(%q) = %q, %v", in, got, err)
		}
	}
}

func TestRedactLinesMasksValuesKeepsIdentifiers(t *testing.T) {
	out, changed := RedactLines("a = 1\nAPI_KEY = \"sk_live_1\"\nraw sk_live_2\n", 2, 3)
	if !changed || strings.Contains(out, "sk_live") || !strings.Contains(out, "API_KEY = \"<REDACTED_SECRET>\"") || !strings.Contains(out, "<REDACTED_SECRET_LINE>") {
		t.Fatalf("bad redaction: %q", out)
	}
}

func TestUnifiedDiffShape(t *testing.T) {
	old := "l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10\n"
	neu := "l1\nl2\nl3\nl4\nX\nl6\nl7\nl8\nl9\nl10\n"
	d := UnifiedDiff("f.txt", old, neu)
	want := "--- a/f.txt\n+++ b/f.txt\n@@ -2,7 +2,7 @@\n l2\n l3\n l4\n-l5\n+X\n l6\n l7\n l8\n"
	if d != want {
		t.Fatalf("diff mismatch:\n%s\nwant:\n%s", d, want)
	}
	if UnifiedDiff("f", "same", "same") != "" {
		t.Fatal("identical content should produce no diff")
	}
	if d := UnifiedDiff("f", "", "new\n"); !strings.Contains(d, "@@ -1,0 +1,1 @@\n+new") {
		t.Fatalf("empty->content diff wrong: %q", d)
	}
}

func TestMockProviderDeterministicAndUnsupported(t *testing.T) {
	m := Mock{}
	req := Request{
		Finding: FindingContext{Category: "dependency", RuleID: "CVE-2024-1", Advice: "Update django to version 4.2.11 or later"},
		Files:   []File{{Path: "requirements.txt", Content: "flask==2.0\ndjango>=3.0,<4\n"}},
	}
	r1, err := m.Propose(context.Background(), req)
	if err != nil || !strings.Contains(r1.Files[0].Content, "django==4.2.11") || strings.Contains(r1.Files[0].Content, "flask==2.0\n") == false {
		t.Fatalf("dependency bump failed: %+v %v", r1, err)
	}
	r2, _ := m.Propose(context.Background(), req)
	if r1.Files[0].Content != r2.Files[0].Content {
		t.Fatal("mock provider is not deterministic")
	}
	req.Finding.Category = "misconfiguration"
	if _, err := m.Propose(context.Background(), req); err != ErrUnsupported {
		t.Fatalf("expected ErrUnsupported, got %v", err)
	}
	req.Finding.Category = "secret"
	req.Finding.StartLine, req.Finding.EndLine = 1, 1
	req.Files = []File{{Path: "app.js", Content: "const token = \"<REDACTED_SECRET>\";\n"}}
	r3, err := m.Propose(context.Background(), req)
	if err != nil || !strings.Contains(r3.Files[0].Content, "process.env.TOKEN") {
		t.Fatalf("secret rewrite failed: %+v %v", r3, err)
	}
}

func TestPromptNeverContainsRawSecretAfterRedaction(t *testing.T) {
	content, _ := RedactLines("KEY = 'sk_live_zzz'\n", 1, 1)
	p := BuildPrompt(Request{Finding: FindingContext{Category: "secret"}, Files: []File{{Path: "k.py", Content: content}}})
	if strings.Contains(p, "sk_live_zzz") {
		t.Fatal("prompt leaked secret")
	}
}
