package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/nahoomg/vetkit/internal/analyze"
	"github.com/nahoomg/vetkit/internal/discover/common"
	"github.com/nahoomg/vetkit/internal/model"
)

// Audit is everything an audit report shows.
type Audit struct {
	Version  string
	Result   analyze.Result
	Checked  []common.Checked
	Skipped  []model.Warning
	Home     string
	Duration time.Duration
	FailOn   model.Severity
	ShowAll  bool
	Color    bool
}

// Failed reports whether the audit fails --fail-on.
func (a Audit) Failed() bool { return analyze.Failed(a.Result.Findings, a.FailOn) }

// Paths formats file paths relative to each component's scan root.
type Paths struct {
	home  string
	bases map[string]string
}

// NewPaths indexes component scan roots.
func NewPaths(home string, comps []model.Component) Paths {
	p := Paths{home: home, bases: map[string]string{}}
	for _, c := range comps {
		p.bases[c.ID] = c.Base
	}
	return p
}

// Rel formats a file found in component id.
func (p Paths) Rel(id, file string) string {
	return common.Display(file, p.bases[id], p.home)
}

const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiRed    = "\x1b[31m"
	ansiYellow = "\x1b[33m"
	ansiBlue   = "\x1b[34m"
	ansiGrey   = "\x1b[90m"
)

func sevLabel(s model.Severity, color bool) string {
	label := fmt.Sprintf("%-8s", strings.ToUpper(s.String()))
	if !color {
		return label
	}
	switch s {
	case model.Critical:
		return ansiBold + ansiRed + label + ansiReset
	case model.High:
		return ansiRed + label + ansiReset
	case model.Medium:
		return ansiYellow + label + ansiReset
	case model.Low:
		return ansiBlue + label + ansiReset
	}
	return ansiGrey + label + ansiReset
}

// ComponentLabel is the human heading for a component, such as
// "plugin prettier-plus → hook PostToolUse (Write|Edit)".
func ComponentLabel(c model.Component, home string) string {
	scope := c.Scope
	if strings.HasPrefix(scope, "plugin/") {
		name := strings.TrimPrefix(scope, "plugin/")
		if i := strings.LastIndexByte(name, '@'); i > 0 {
			name = name[:i]
		}
		scope = "plugin " + name
		if c.Kind == model.KindPlugin {
			return Sanitize(scope)
		}
	}
	return Sanitize(scope + " → " + kindLabel(c))
}

func kindLabel(c model.Component) string {
	switch c.Kind {
	case model.KindHook:
		parts := strings.Split(c.Name, "/")
		if len(parts) >= 3 {
			matcher := strings.Join(parts[1:len(parts)-1], "/")
			return "hook " + parts[0] + " (" + matcher + ")"
		}
	case model.KindMCP:
		return "MCP server " + c.Name
	case model.KindLSP:
		return "LSP server " + c.Name
	case model.KindBin:
		return "bin/" + c.Name
	}
	return c.Kind + " " + c.Name
}

var runnableKinds = map[string]bool{
	model.KindHook: true, model.KindSetting: true, model.KindMonitor: true, model.KindMCP: true, model.KindLSP: true,
	model.KindBin: true, model.KindSkill: true, model.KindCommand: true, model.KindNotify: true, model.KindScript: true,
}

// ShellQuote quotes s for a POSIX shell.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// WriteText renders the audit text report (SPEC §4.5).
func WriteText(w io.Writer, a Audit) {
	res := a.Result
	paths := NewPaths(a.Home, res.Components)
	agents := map[string]int{}
	for _, c := range res.Components {
		agents[c.Agent]++
	}
	var parts []string
	names := make([]string, 0, len(agents))
	for k := range agents {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		parts = append(parts, fmt.Sprintf("%s %d", k, agents[k]))
	}
	header := fmt.Sprintf("vetkit · %d components", len(res.Components))
	if len(parts) > 0 {
		header += " (" + strings.Join(parts, " · ") + ")"
	}
	header += fmt.Sprintf(" · %.1fs", a.Duration.Seconds())
	_, _ = fmt.Fprintln(w, header)
	_, _ = fmt.Fprintln(w)

	if len(res.Components) == 0 {
		_, _ = fmt.Fprintln(w, "No agent extensions found.")
		for _, c := range a.Checked {
			state := "not found"
			if c.Exists {
				state = "exists"
			}
			_, _ = fmt.Fprintf(w, "  %-40s %s\n", Sanitize(common.Display(c.Path, "", a.Home)), state)
		}
		_, _ = fmt.Fprintln(w, "Try: vetkit audit PATH, or vetkit demo.")
		writeSkipped(w, a)
		return
	}

	byComp := map[string][]model.Finding{}
	for _, f := range res.Findings {
		byComp[f.Component] = append(byComp[f.Component], f)
	}
	shown := func(f model.Finding) bool {
		return !f.Suppressed && (a.ShowAll || f.Severity >= model.Medium)
	}
	hidden := 0
	for _, c := range res.Components {
		var fs []model.Finding
		for _, f := range byComp[c.ID] {
			if shown(f) {
				fs = append(fs, f)
			} else if !f.Suppressed {
				hidden++
			}
		}
		if len(fs) == 0 {
			continue
		}
		sum := res.Summary[c.ID]
		_, _ = fmt.Fprintf(w, "%s  %s\n", sevLabel(sum.MaxSeverity, a.Color), ComponentLabel(c, a.Home))
		for _, f := range fs {
			writeFinding(w, f, paths, a.Color)
		}
		if sum.MaxSeverity >= model.High && runnableKinds[c.Kind] {
			_, _ = fmt.Fprintf(w, "         try: vetkit run %s\n", Sanitize(ShellQuote(c.ID)))
		}
		_, _ = fmt.Fprintln(w)
	}

	counts, suppressed := analyze.Counts(res.Findings)
	total := 0
	for _, n := range counts {
		total += n
	}
	if total == 0 || (counts[model.Critical]+counts[model.High]+counts[model.Medium] == 0) {
		_, _ = fmt.Fprintf(w, "%d components, no findings at medium or above.", len(res.Components))
		if hidden > 0 && !a.ShowAll {
			_, _ = fmt.Fprintf(w, " %d low and info findings hidden; run with --all to see them.", hidden)
		}
		_, _ = fmt.Fprintln(w)
		if a.ShowAll && total > 0 {
			writeSummary(w, a, counts, suppressed, total)
		}
		writeSkipped(w, a)
		return
	}
	if hidden > 0 && !a.ShowAll {
		_, _ = fmt.Fprintf(w, "%d low and info findings hidden; run with --all to see them.\n", hidden)
	}
	writeSummary(w, a, counts, suppressed, total)
	writeSkipped(w, a)
}

func writeSummary(w io.Writer, a Audit, counts map[model.Severity]int, suppressed, total int) {
	word := "findings"
	if total == 1 {
		word = "finding"
	}
	line := fmt.Sprintf("%d %s: %d critical · %d high · %d medium · %d low", total, word, counts[model.Critical], counts[model.High], counts[model.Medium], counts[model.Low])
	if counts[model.Info] > 0 {
		line += fmt.Sprintf(" · %d info", counts[model.Info])
	}
	if suppressed > 0 {
		line += fmt.Sprintf(" · %d suppressed", suppressed)
	}
	exit := 0
	if a.Failed() {
		exit = 1
	}
	_, _ = fmt.Fprintf(w, "%s   fail-on %s → exit %d\n", line, a.FailOn, exit)
}

func writeFinding(w io.Writer, f model.Finding, paths Paths, color bool) {
	title := Sanitize(f.Title)
	if color {
		title = ansiBold + title + ansiReset
	}
	_, _ = fmt.Fprintf(w, "  %-5s  %s\n", f.Rule, title)
	if f.Detail != "" && f.Rule != "VK101" && !strings.Contains(strings.ToLower(f.Title), strings.ToLower(f.Detail)) {
		_, _ = fmt.Fprintf(w, "         %s\n", Sanitize(f.Detail))
	}
	ev := f.Evidence
	if len(ev) > 5 {
		ev = ev[:5]
	}
	prev := model.Evidence{}
	for i, e := range ev {
		same := i > 0 && e.Location == prev.Location && e.Snippet == prev.Snippet
		prev = e
		if same {
			if e.Note != "" {
				_, _ = fmt.Fprintf(w, "         %s\n", truncate(Sanitize(e.Note), 240))
			}
			continue
		}
		if e.File != "" {
			loc := paths.Rel(f.Component, e.File)
			if e.Line > 0 {
				loc += fmt.Sprintf(":%d", e.Line)
			}
			_, _ = fmt.Fprintf(w, "         %s\n", Sanitize(loc))
		}
		if e.Snippet != "" && f.Rule != "VK101" {
			lines := strings.Split(e.Snippet, "\n")
			if len(lines) > 3 {
				lines = lines[:3]
			}
			for i, l := range lines {
				_, _ = fmt.Fprintf(w, "         %3d │ %s\n", e.Line+i, truncate(Sanitize(l), 160))
			}
		}
		if e.Note != "" {
			_, _ = fmt.Fprintf(w, "         %s\n", truncate(Sanitize(e.Note), 240))
		}
	}
	if len(f.Capabilities) > 1 {
		_, _ = fmt.Fprintf(w, "         capabilities: %s\n", strings.Join(model.CapabilityStrings(f.Capabilities), ", "))
	}
}

func truncate(s string, n int) string {
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "…"
}

func writeSkipped(w io.Writer, a Audit) {
	if len(a.Skipped) == 0 {
		return
	}
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Skipped")
	for _, s := range a.Skipped {
		_, _ = fmt.Fprintf(w, "  %s: %s\n", Sanitize(common.Display(s.Path, "", a.Home)), Sanitize(s.Reason))
	}
}
