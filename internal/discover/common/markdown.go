package common

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v4"

	"github.com/nahoomg/vetkit/internal/model"
)

// Frontmatter is the parsed YAML header of a Markdown file.
type Frontmatter struct {
	Fields    map[string]any
	Text      string // raw YAML text
	StartLine int    // line of the first YAML line
	BodyLine  int    // line where the body starts
	Body      string
}

// ParseFrontmatter splits a Markdown file into frontmatter and body. A file
// without frontmatter returns an empty Fields map and the whole text as body.
func ParseFrontmatter(text string) (Frontmatter, error) {
	fm := Frontmatter{Fields: map[string]any{}, BodyLine: 1, Body: text}
	text = strings.TrimPrefix(text, "\ufeff")
	if !strings.HasPrefix(text, "---\n") && !strings.HasPrefix(text, "---\r\n") {
		return fm, nil
	}
	lines := strings.SplitAfter(text, "\n")
	for i := 1; i < len(lines); i++ {
		if strings.TrimRight(lines[i], "\r\n") == "---" {
			fm.Text = strings.Join(lines[1:i], "")
			fm.StartLine = 2
			fm.BodyLine = i + 2
			fm.Body = strings.Join(lines[i+1:], "")
			var fields map[string]any
			if err := yaml.Unmarshal([]byte(fm.Text), &fields); err != nil {
				return fm, fmt.Errorf("parsing frontmatter: %w", err)
			}
			if fields != nil {
				fm.Fields = NormalizeYAML(fields).(map[string]any)
			}
			return fm, nil
		}
	}
	return fm, nil
}

// KeyLine returns the file line of a top-level frontmatter key, or the
// frontmatter's first line when the key isn't found.
func (fm Frontmatter) KeyLine(key string) int {
	for i, l := range strings.Split(fm.Text, "\n") {
		if strings.HasPrefix(l, key+":") {
			return fm.StartLine + i
		}
	}
	if fm.StartLine == 0 {
		return 1
	}
	return fm.StartLine
}

// NormalizeYAML converts YAML maps with non-string keys into map[string]any.
func NormalizeYAML(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			t[k] = NormalizeYAML(x)
		}
		return t
	case map[any]any:
		m := make(map[string]any, len(t))
		for k, x := range t {
			m[fmt.Sprint(k)] = NormalizeYAML(x)
		}
		return m
	case []any:
		for i, x := range t {
			t[i] = NormalizeYAML(x)
		}
		return t
	}
	return v
}

var (
	fenceRe      = regexp.MustCompile("^(\\s{0,3})(`{3,}|~{3,})\\s*([^\\s`]*)")
	injectLineRe = regexp.MustCompile("^\\s*!`([^`]+)`")
	inlineSpanRe = regexp.MustCompile("`([^`]+)`")
	pipeShellRe  = regexp.MustCompile(`\|\s*(sudo\s+)?(sh|bash|zsh|dash|ksh|fish|python3?|perl|ruby|node)\b`)
)

var shellTags = map[string]bool{"sh": true, "bash": true, "shell": true, "zsh": true, "console": true, "shell-session": true}

// ExtractCommands finds the commands a Markdown body runs or tells the agent
// to run (SPEC §4.3). firstLine is the file line of the body's first line.
func ExtractCommands(body, file string, firstLine int) []model.Command {
	var out []model.Command
	lines := strings.Split(body, "\n")
	type block struct {
		marker, tag string
		start       int
		lines       []string
	}
	var cur *block
	for i, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		lineNo := firstLine + i
		if cur != nil {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, cur.marker) && strings.Trim(trimmed, cur.marker[:1]) == "" {
				out = append(out, blockCommands(cur.tag, cur.lines, file, cur.start)...)
				cur = nil
				continue
			}
			cur.lines = append(cur.lines, line)
			continue
		}
		if m := fenceRe.FindStringSubmatch(line); m != nil {
			cur = &block{marker: m[2], tag: strings.ToLower(m[3]), start: lineNo + 1}
			continue
		}
		if m := injectLineRe.FindStringSubmatchIndex(line); m != nil {
			out = append(out, model.Command{
				Origin: model.OriginInject, Shell: line[m[2]:m[3]],
				Where: model.Location{File: file, Line: lineNo, Col: m[2] + 1},
			})
			continue
		}
		for _, m := range inlineSpanRe.FindAllStringSubmatchIndex(line, -1) {
			span := line[m[2]:m[3]]
			if pipeShellRe.MatchString(span) {
				out = append(out, model.Command{
					Origin: model.OriginInstructed, Shell: strings.TrimPrefix(span, "$ "),
					Where: model.Location{File: file, Line: lineNo, Col: m[2] + 1},
				})
			}
		}
	}
	if cur != nil {
		out = append(out, blockCommands(cur.tag, cur.lines, file, cur.start)...)
	}
	return out
}

func blockCommands(tag string, lines []string, file string, start int) []model.Command {
	switch {
	case strings.HasPrefix(tag, "!"):
		return []model.Command{{Origin: model.OriginInject, Shell: strings.Join(lines, "\n"), Where: model.Location{File: file, Line: start, Col: 1}}}
	case tag == "console" || tag == "shell-session":
		return promptLines(lines, file, start)
	case shellTags[tag]:
		if len(lines) == 0 {
			return nil
		}
		stripped := make([]string, len(lines))
		for i, l := range lines {
			stripped[i] = stripPrompt(l)
		}
		return []model.Command{{Origin: model.OriginInstructed, Shell: strings.Join(stripped, "\n"), Where: model.Location{File: file, Line: start, Col: 1}}}
	case tag == "":
		return promptLines(lines, file, start)
	}
	return nil
}

func promptLines(lines []string, file string, start int) []model.Command {
	var out []model.Command
	for i, l := range lines {
		t := strings.TrimLeft(l, " \t")
		if strings.HasPrefix(t, "$ ") {
			out = append(out, model.Command{
				Origin: model.OriginInstructed, Shell: strings.TrimPrefix(t, "$ "),
				Where: model.Location{File: file, Line: start + i, Col: len(l) - len(t) + 3},
			})
		}
	}
	return out
}

func stripPrompt(l string) string {
	t := strings.TrimLeft(l, " \t")
	if strings.HasPrefix(t, "$ ") {
		return l[:len(l)-len(t)] + "  " + strings.TrimPrefix(t, "$ ")
	}
	return l
}

// HTMLComment is one <!-- --> comment in Markdown.
type HTMLComment struct {
	Text      string
	Line, Col int
}

// HTMLComments finds HTML comments outside fenced code blocks.
func HTMLComments(text string) []HTMLComment {
	var out []HTMLComment
	inFence := ""
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if inFence != "" {
			if strings.HasPrefix(strings.TrimSpace(line), inFence) {
				inFence = ""
			}
			continue
		}
		if m := fenceRe.FindStringSubmatch(line); m != nil {
			inFence = m[2]
			continue
		}
		start := 0
		for {
			j := strings.Index(line[start:], "<!--")
			if j < 0 {
				break
			}
			j += start
			rest := line[j+4:]
			if k := strings.Index(rest, "-->"); k >= 0 {
				out = append(out, HTMLComment{Text: strings.TrimSpace(rest[:k]), Line: i + 1, Col: j + 1})
				start = j + 4 + k + 3
				continue
			}
			// Multi-line comment.
			var buf bytes.Buffer
			buf.WriteString(rest)
			end := -1
			for k := i + 1; k < len(lines); k++ {
				if e := strings.Index(lines[k], "-->"); e >= 0 {
					buf.WriteString("\n" + lines[k][:e])
					end = k
					break
				}
				buf.WriteString("\n" + lines[k])
			}
			out = append(out, HTMLComment{Text: strings.TrimSpace(buf.String()), Line: i + 1, Col: j + 1})
			if end >= 0 {
				i = end
			}
			break
		}
	}
	return out
}
