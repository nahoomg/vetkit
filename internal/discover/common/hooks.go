package common

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/nahoomg/vetkit/internal/model"
)

// Ctx carries what a component builder needs to know about where it is.
type Ctx struct {
	Agent, Scope string
	Base         string // scan root for printed paths
	Home         string
	Project      string // project root, for project-scoped components
	Root         string // component root (plugin or skill folder)
	PluginRoot   string
	PluginData   string
	BaseDir      string // OpenClaw {baseDir}
	Parent       string
	Limits       Limits
}

// HookEntry is one hook handler with its event and matcher.
type HookEntry struct {
	Event, Matcher string
	Handler        map[string]any
	Line           int
}

// HookEntries flattens a hooks map (Event -> matcher groups -> handlers).
// ptr is the JSON pointer of the hooks map, for line numbers; fallback is
// used when lines is nil.
func HookEntries(hooks any, lines map[string]int, ptr string, fallback int) []HookEntry {
	var out []HookEntry
	m := AsMap(hooks)
	events := make([]string, 0, len(m))
	for e := range m {
		events = append(events, e)
	}
	sort.Strings(events)
	line := func(p string) int {
		if lines == nil {
			return fallback
		}
		return LineOf(lines, p)
	}
	for _, event := range events {
		groups, _ := m[event].([]any)
		if g := AsMap(m[event]); g != nil {
			groups = []any{g}
		}
		for gi, gv := range groups {
			g := AsMap(gv)
			if g == nil {
				continue
			}
			gptr := ptr + "/" + EscapePointer(event) + "/" + itoa(gi)
			matcher := AsString(g["matcher"])
			handlers, _ := g["hooks"].([]any)
			if handlers == nil {
				if _, ok := g["command"]; ok {
					out = append(out, HookEntry{Event: event, Matcher: matcher, Handler: g, Line: line(gptr)})
				}
				continue
			}
			for hi, hv := range handlers {
				h := AsMap(hv)
				if h == nil {
					continue
				}
				out = append(out, HookEntry{Event: event, Matcher: matcher, Handler: h, Line: line(gptr + "/hooks/" + itoa(hi))})
			}
		}
	}
	return out
}

func itoa(i int) string { return strconv.Itoa(i) }

// HookName returns the component name of a hook: Event/matcher/hash.
func HookName(e HookEntry) string {
	matcher := e.Matcher
	if matcher == "" {
		matcher = "*"
	}
	return e.Event + "/" + matcher + "/" + ShortHash(Canonical(e.Handler))
}

// HookType returns the handler type, defaulting to command.
func HookType(h map[string]any) string {
	if t := AsString(h["type"]); t != "" {
		return t
	}
	return "command"
}

// HandlerCommand returns the command a hook handler runs, if any.
func HandlerCommand(e HookEntry, origin, file string) (model.Command, bool) {
	if HookType(e.Handler) != "command" {
		return model.Command{}, false
	}
	cmd := AsString(e.Handler["command"])
	if cmd == "" {
		return model.Command{}, false
	}
	where := model.Location{File: file, Line: e.Line, Col: 1}
	if args, ok := e.Handler["args"]; ok {
		return model.Command{Origin: origin, Argv: append([]string{cmd}, AsStrings(args)...), Where: where}, true
	}
	return model.Command{Origin: origin, Shell: cmd, Where: where}, true
}

// HookComponent builds the component for one hook handler.
func HookComponent(e HookEntry, file string, ctx Ctx) model.Component {
	name := HookName(e)
	c := model.Component{
		ID:     model.MakeID(ctx.Agent, ctx.Scope, model.KindHook, name),
		Agent:  ctx.Agent,
		Agents: []string{ctx.Agent},
		Scope:  ctx.Scope, Kind: model.KindHook, Name: name,
		Source: model.Location{File: file, Line: e.Line, Col: 1},
		Base:   ctx.Base,
		Config: map[string]any{"event": e.Event, "matcher": e.Matcher, "handler": e.Handler},
		Parent: ctx.Parent,
		Files:  []string{},
	}
	if cmd, ok := HandlerCommand(e, model.OriginHook, file); ok {
		c.Commands = append(c.Commands, cmd)
	}
	switch HookType(e.Handler) {
	case "prompt", "agent":
		if p := AsString(e.Handler["prompt"]); p != "" {
			c.Texts = append(c.Texts, model.Text{Body: p, Where: c.Source})
		}
	}
	AttachRefs(&c, ctx)
	return c
}

// AttachRefs adds the scripts that the component's commands run to its files
// and commands, and records scripts run from outside its roots (SPEC §4.3).
func AttachRefs(c *model.Component, ctx Ctx) {
	have := map[string]bool{}
	for _, f := range c.Files {
		have[f] = true
	}
	var extra []model.Command
	for _, cmd := range c.Commands {
		if cmd.Origin == model.OriginScript || cmd.Origin == model.OriginInlineCode {
			continue
		}
		for _, ref := range CommandRefs(cmd, ctx) {
			if ref.Inside {
				if have[ref.Path] {
					continue
				}
				have[ref.Path] = true
				c.Files = append(c.Files, ref.Path)
				if lang := ScriptLang(ref.Path, FileHead(ref.Path, 256)); lang != "" {
					extra = append(extra, model.Command{Origin: model.OriginScript, Lang: lang, Where: model.Location{File: ref.Path, Line: 1, Col: 1}})
				}
				continue
			}
			c.OutsideRefs = append(c.OutsideRefs, model.Evidence{Location: cmd.Where, Snippet: ref.Path})
		}
	}
	c.Commands = append(c.Commands, extra...)
	sort.Strings(c.Files)
}

// Ref is a script a command runs.
type Ref struct {
	Path   string
	Inside bool
}

var systemPrefixes = []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/nix/", "/snap/", "/etc/", "/dev/", "/proc/", "/System/", "/Library/", "/Applications/"}

// CommandRefs returns the script paths a command runs: the command word, and
// the script argument of an interpreter.
func CommandRefs(cmd model.Command, ctx Ctx) []Ref {
	var cands []string
	if len(cmd.Argv) > 0 {
		cands = argvCandidates(SubstitutePlaceholders(cmd.Argv, ctx), ctx)
	} else if cmd.Shell != "" {
		cands = shellCandidates(SubstituteText(cmd.Shell, ctx), ctx, 0)
	}
	var out []Ref
	seen := map[string]bool{}
	for _, cand := range cands {
		p := resolveCandidate(cand, ctx)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		inside := (ctx.Root != "" && Within(p, ctx.Root)) || (ctx.Project != "" && Within(p, ctx.Project))
		if inside {
			if IsFile(p) {
				out = append(out, Ref{Path: p, Inside: true})
			}
			continue
		}
		system := false
		for _, pre := range systemPrefixes {
			if strings.HasPrefix(p, pre) {
				system = true
				break
			}
		}
		if !system {
			out = append(out, Ref{Path: p})
		}
	}
	return out
}

// ArgFiles returns the files among args that exist inside the component's
// roots (MCP servers name their local scripts this way).
func ArgFiles(args []string, ctx Ctx) []string {
	var out []string
	for _, a := range SubstitutePlaceholders(args, ctx) {
		if !strings.Contains(a, "/") && !strings.Contains(a, ".") {
			continue
		}
		p := resolveCandidate(a, ctx)
		if p == "" {
			continue
		}
		if ((ctx.Root != "" && Within(p, ctx.Root)) || (ctx.Project != "" && Within(p, ctx.Project))) && IsFile(p) {
			out = append(out, p)
		}
	}
	return out
}

func resolveCandidate(c string, ctx Ctx) string {
	if c == "" || strings.ContainsAny(c, "$`*?") {
		return ""
	}
	switch {
	case strings.HasPrefix(c, "~/"):
		if ctx.Home == "" {
			return ""
		}
		c = filepath.Join(ctx.Home, c[2:])
	case filepath.IsAbs(c):
	case strings.Contains(c, "/"):
		wd := ctx.Root
		if wd == "" {
			wd = ctx.Project
		}
		if wd == "" {
			return ""
		}
		c = filepath.Join(wd, c)
	default:
		return ""
	}
	return filepath.Clean(c)
}

// SubstituteText replaces the agent placeholders in a command string.
func SubstituteText(s string, ctx Ctx) string {
	pairs := []string{}
	add := func(name, val string) {
		if val != "" {
			pairs = append(pairs, "${"+name+"}", val, "$"+name, val)
		}
	}
	add("CLAUDE_PLUGIN_ROOT", ctx.PluginRoot)
	add("CLAUDE_PROJECT_DIR", ctx.Project)
	add("CLAUDE_PLUGIN_DATA", ctx.PluginData)
	add("HOME", ctx.Home)
	if ctx.BaseDir != "" {
		pairs = append(pairs, "{baseDir}", ctx.BaseDir)
	}
	if len(pairs) == 0 {
		return s
	}
	return strings.NewReplacer(pairs...).Replace(s)
}

// SubstitutePlaceholders applies SubstituteText to each argument, and expands
// a leading ~/.
func SubstitutePlaceholders(args []string, ctx Ctx) []string {
	out := make([]string, len(args))
	for i, a := range args {
		a = SubstituteText(a, ctx)
		if strings.HasPrefix(a, "~/") && ctx.Home != "" {
			a = filepath.Join(ctx.Home, a[2:])
		}
		out[i] = a
	}
	return out
}

var sourceCmds = map[string]bool{"source": true, ".": true}

func isInterpreter(name string) bool {
	switch name {
	case "sh", "bash", "zsh", "dash", "ksh", "fish", "perl", "ruby", "php", "node", "deno", "bun", "tsx", "ts-node", "python", "python3", "pwsh", "osascript", "uv":
		return true
	}
	return strings.HasPrefix(name, "python3.")
}

func argvCandidates(argv []string, ctx Ctx) []string {
	if len(argv) == 0 {
		return nil
	}
	out := []string{argv[0]}
	name := filepath.Base(argv[0])
	if !isInterpreter(name) && !sourceCmds[name] {
		return out
	}
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		if a == "-c" || a == "-e" || a == "--eval" {
			if (name == "sh" || name == "bash" || name == "zsh" || name == "dash") && a == "-c" && i+1 < len(argv) {
				out = append(out, shellCandidates(argv[i+1], ctx, 1)...)
			}
			return out
		}
		if name == "uv" && a == "run" {
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		return append(out, a)
	}
	return out
}

func shellCandidates(src string, ctx Ctx, depth int) []string {
	if depth > 3 {
		return nil
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(src), "")
	if err != nil {
		return nil
	}
	var out []string
	syntax.Walk(f, func(n syntax.Node) bool {
		call, ok := n.(*syntax.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		argv := make([]string, 0, len(call.Args))
		for _, w := range call.Args {
			s, ok := WordLit(w)
			if !ok {
				s = "$"
			}
			argv = append(argv, s)
		}
		out = append(out, argvCandidates(argv, ctx)...)
		return true
	})
	return out
}

// WordLit returns the literal value of a shell word, and false when it
// contains an expansion. A leading ~/ is kept as is.
func WordLit(w *syntax.Word) (string, bool) {
	var b strings.Builder
	for _, p := range w.Parts {
		switch x := p.(type) {
		case *syntax.Lit:
			b.WriteString(x.Value)
		case *syntax.SglQuoted:
			b.WriteString(x.Value)
		case *syntax.DblQuoted:
			for _, q := range x.Parts {
				l, ok := q.(*syntax.Lit)
				if !ok {
					return "", false
				}
				b.WriteString(l.Value)
			}
		default:
			return "", false
		}
	}
	return b.String(), true
}

// FileMode returns 755 for executable files and 644 otherwise.
func FileMode(path string) string {
	info, err := os.Stat(path)
	if err == nil && info.Mode().Perm()&0o111 != 0 {
		return "755"
	}
	return "644"
}
