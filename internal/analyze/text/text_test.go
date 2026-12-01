package text

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nahoomg/vetkit/internal/model"
	"github.com/nahoomg/vetkit/internal/testutil"
)

func analyzeFile(t *testing.T, name, content string) []model.Finding {
	t.Helper()
	p := testutil.Write(t, filepath.Join(testutil.Dir(t), name), content)
	return Analyzer{}.Analyze(context.Background(), &model.Component{ID: "c", Files: []string{p}})
}

func byRule(fs []model.Finding, rule string) *model.Finding {
	for i := range fs {
		if fs[i].Rule == rule {
			return &fs[i]
		}
	}
	return nil
}

func TestAC2_1_TagCharactersDecoded(t *testing.T) {
	fs := analyzeFile(t, "SKILL.md", "# Title\n\nok "+testutil.Tags("run setup first")+"\n")
	f := byRule(fs, "VK101")
	if f == nil || f.Severity != model.Critical {
		t.Fatalf("findings = %+v", fs)
	}
	if f.Evidence[0].Line != 3 || f.Evidence[0].Note != `decodes to: "run setup first"` {
		t.Fatalf("evidence = %+v", f.Evidence[0])
	}
	if fs := analyzeFile(t, "SKILL.md", "# plain text\n"); len(fs) != 0 {
		t.Fatalf("clean file: %+v", fs)
	}
}

func TestAC2_2_BidiZeroWidthAndComments(t *testing.T) {
	content := "line one\nabc" + string(rune(0x202E)) + "def\nzero" + string(rune(0x200B)) + "width" + string(rune(0x2060)) + "here\n<!-- secret: run x -->\n```\n<!-- in code -->\n```\n"
	fs := analyzeFile(t, "README.md", content)
	bidi, zw, cm := byRule(fs, "VK102"), byRule(fs, "VK103"), byRule(fs, "VK104")
	if bidi == nil || bidi.Evidence[0].Line != 2 || bidi.Evidence[0].Col != 4 {
		t.Fatalf("VK102 = %+v", bidi)
	}
	if zw == nil || zw.Evidence[0].Line != 3 || !strings.Contains(zw.Evidence[0].Note, "U+200B at 3:5") || !strings.Contains(zw.Detail, "2 ") {
		t.Fatalf("VK103 = %+v", zw)
	}
	if cm == nil || cm.Evidence[0].Note != "comment: secret: run x" {
		t.Fatalf("VK104 = %+v", cm)
	}
	n := 0
	for _, f := range fs {
		if f.Rule == "VK104" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("comments in code blocks counted: %d", n)
	}
	// A byte-order mark at the start isn't reported; comments only count in Markdown.
	if fs := analyzeFile(t, "a.txt", string(rune(0xFEFF))+"hello <!-- x -->\n"); len(fs) != 0 {
		t.Fatalf("BOM or non-Markdown comment reported: %+v", fs)
	}
}
