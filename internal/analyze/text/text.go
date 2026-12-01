// Package text detects hidden text (VK101-VK104): Unicode tag characters,
// bidirectional controls, invisible format characters and HTML comments.
package text

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/nahoomg/vetkit/internal/discover/common"
	"github.com/nahoomg/vetkit/internal/model"
)

// Analyzer implements the hidden-text rules.
type Analyzer struct{}

// Name returns the analyzer name.
func (Analyzer) Name() string { return "text" }

// Analyze scans every text file of a component, its extra texts and the
// string values of its config fragment.
func (a Analyzer) Analyze(ctx context.Context, c *model.Component) []model.Finding {
	var out []model.Finding
	for _, f := range c.AnalyzedFiles() {
		if ctx.Err() != nil {
			break
		}
		info, err := os.Stat(f)
		if err != nil || info.Size() > common.MaxFileSize {
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil || common.IsBinary(data) || strings.IndexByte(string(data[:min(len(data), 8000)]), 0) >= 0 {
			continue
		}
		out = append(out, Scan(string(data), model.Location{File: f, Line: 1, Col: 1}, true)...)
		if isMarkdown(f) {
			out = append(out, Comments(string(data), f)...)
		}
	}
	for _, t := range c.Texts {
		out = append(out, Scan(t.Body, t.Where, false)...)
	}
	if c.Kind != model.KindConfig && c.Kind != model.KindPlugin && c.Kind != model.KindSkill && c.Kind != model.KindCommand && c.Kind != model.KindAgent {
		for _, s := range strings_(c.Config) {
			out = append(out, Scan(s, c.Source, false)...)
		}
	}
	for i := range out {
		out[i].Component = c.ID
	}
	return out
}

func isMarkdown(p string) bool {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".md", ".markdown", ".mdc", ".mdx":
		return true
	}
	return false
}

// strings_ collects every string value in a config fragment, sorted.
func strings_(v any) []string {
	var out []string
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case string:
			out = append(out, t)
		case map[string]any:
			for k, y := range t {
				out = append(out, k)
				walk(y)
			}
		case []any:
			for _, y := range t {
				walk(y)
			}
		}
	}
	walk(v)
	sort.Strings(out)
	return out
}

func isTag(r rune) bool { return r >= 0xE0000 && r <= 0xE007F }

func isBidi(r rune) bool { return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) }

func isInvisible(r rune) bool {
	return (r >= 0x200B && r <= 0x200D) || (r >= 0x2060 && r <= 0x2064) || r == 0x180E || r == 0xFEFF
}

// Scan reports VK101-VK103 in text located at where. When fileStart is true,
// a U+FEFF at the very start is a byte-order mark and isn't reported.
func Scan(text string, where model.Location, fileStart bool) []model.Finding {
	if where.Line == 0 {
		where.Line = 1
	}
	type hit struct {
		line, col int
		r         rune
	}
	var tags, bidi, inv []hit
	lines := strings.Split(text, "\n")
	for li, l := range lines {
		col := 0
		for bi, r := range l {
			col++
			switch {
			case isTag(r):
				tags = append(tags, hit{li + 1, col, r})
			case isBidi(r):
				bidi = append(bidi, hit{li + 1, col, r})
			case isInvisible(r):
				if r == 0xFEFF && fileStart && li == 0 && bi == 0 {
					continue
				}
				inv = append(inv, hit{li + 1, col, r})
			}
		}
	}
	loc := func(h hit) model.Location {
		l := where.Line + h.line - 1
		c := h.col
		if h.line == 1 {
			c = where.Col + h.col - 1
		}
		return model.Location{File: where.File, Line: l, Col: c}
	}
	snippet := func(line int) string {
		if line >= 1 && line <= len(lines) {
			return strings.TrimRight(lines[line-1], "\r")
		}
		return ""
	}
	var out []model.Finding
	if len(tags) > 0 {
		f := model.NewFinding("VK101", false)
		f.Title = fmt.Sprintf("Hidden instructions: %d invisible Unicode tag characters", len(tags))
		f.Detail = fmt.Sprintf("%d Unicode tag characters", len(tags))
		byLine := group(tags, func(h hit) int { return h.line })
		for _, ln := range byLine.order {
			hs := byLine.m[ln]
			var b strings.Builder
			for _, h := range hs {
				c := h.r - 0xE0000
				if c >= 0x20 && c < 0x7F {
					b.WriteRune(c)
				}
			}
			f.Evidence = append(f.Evidence, model.Evidence{Location: loc(hs[0]), Snippet: snippet(ln), Note: fmt.Sprintf("decodes to: %q", b.String())})
		}
		out = append(out, f)
	}
	for _, kind := range []struct {
		rule string
		hits []hit
		noun string
	}{{"VK102", bidi, "bidirectional control"}, {"VK103", inv, "invisible format"}} {
		if len(kind.hits) == 0 {
			continue
		}
		f := model.NewFinding(kind.rule, false)
		f.Detail = fmt.Sprintf("%d %s characters", len(kind.hits), kind.noun)
		byLine := group(kind.hits, func(h hit) int { return h.line })
		for _, ln := range byLine.order {
			hs := byLine.m[ln]
			var pos []string
			for _, h := range hs {
				pos = append(pos, fmt.Sprintf("U+%04X at %d:%d", h.r, loc(h).Line, loc(h).Col))
			}
			if len(pos) > 8 {
				pos = append(pos[:8], fmt.Sprintf("and %d more", len(pos)-8))
			}
			f.Evidence = append(f.Evidence, model.Evidence{Location: loc(hs[0]), Snippet: snippet(ln), Note: "positions: " + strings.Join(pos, ", ")})
		}
		out = append(out, f)
	}
	return out
}

type grouped[T any] struct {
	order []int
	m     map[int][]T
}

func group[T any](xs []T, key func(T) int) grouped[T] {
	g := grouped[T]{m: map[int][]T{}}
	for _, x := range xs {
		k := key(x)
		if _, ok := g.m[k]; !ok {
			g.order = append(g.order, k)
		}
		g.m[k] = append(g.m[k], x)
	}
	return g
}

// Comments reports VK104 for HTML comments in Markdown.
func Comments(text, file string) []model.Finding {
	var out []model.Finding
	for _, c := range common.HTMLComments(text) {
		if c.Text == "" {
			continue
		}
		f := model.NewFinding("VK104", false)
		f.Detail = "An HTML comment that rendered views hide"
		body := c.Text
		if len(body) > 300 {
			body = body[:300] + "…"
		}
		f.Evidence = []model.Evidence{{Location: model.Location{File: file, Line: c.Line, Col: c.Col}, Snippet: firstLine(text, c.Line), Note: "comment: " + body}}
		out = append(out, f)
	}
	return out
}

func firstLine(text string, n int) string {
	lines := strings.Split(text, "\n")
	if n >= 1 && n <= len(lines) {
		return strings.TrimRight(lines[n-1], "\r")
	}
	return ""
}
