// Package shell analyzes shell commands with a real bash parser (VK2xx).
// A rule fires on what the shell would run, never on text inside quoted data.
package shell

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"

	"github.com/nahoomg/vetkit/internal/model"
)

// InlineFunc analyzes inline Python or JavaScript (python -c, node -e).
type InlineFunc func(ctx context.Context, lang, src string, where model.Location, instructed bool) []model.Finding

// Analyzer implements the VK2xx rules.
type Analyzer struct {
	// Inline is called for python -c and node -e arguments; it may be nil.
	Inline InlineFunc
	// ReadFile reads script files; defaults to os.ReadFile with a size cap.
	ReadFile func(string) ([]byte, error)
}

// Name returns the analyzer name.
func (a *Analyzer) Name() string { return "shell" }

// Analyze runs the shell rules over every shell-form command, argv command
// and shell script of a component.
func (a *Analyzer) Analyze(ctx context.Context, c *model.Component) []model.Finding {
	st := &compState{downloads: map[string]model.Evidence{}, chmods: map[string]model.Evidence{}, runs: map[string]model.Evidence{}}
	var out []model.Finding
	for _, cmd := range c.Commands {
		if ctx.Err() != nil {
			break
		}
		instructed := cmd.Instructed()
		switch {
		case cmd.Origin == model.OriginScript && cmd.Lang == "sh":
			data, err := a.read(cmd.Where.File)
			if err != nil {
				continue
			}
			out = append(out, a.Source(ctx, string(data), cmd.Where, instructed, st)...)
		case cmd.Origin == model.OriginScript || cmd.Origin == model.OriginInlineCode:
		case len(cmd.Argv) > 0:
			out = append(out, a.Argv(ctx, cmd.Argv, cmd.Where, instructed, st)...)
		case cmd.Shell != "":
			out = append(out, a.Source(ctx, cmd.Shell, cmd.Where, instructed, st)...)
		}
	}
	out = append(out, st.downloadRun()...)
	for i := range out {
		out[i].Component = c.ID
	}
	return out
}

func (a *Analyzer) read(p string) ([]byte, error) {
	if a.ReadFile != nil {
		return a.ReadFile(p)
	}
	info, err := os.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("reading script: %w", err)
	}
	if info.Size() > 5<<20 {
		return nil, fmt.Errorf("reading script %s: too large", p)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("reading script: %w", err)
	}
	return data, nil
}

// compState tracks a download, chmod +x and run of the same file across a
// component's commands (VK201).
type compState struct {
	downloads, chmods, runs map[string]model.Evidence
}

// NewState returns fresh component state for callers outside Analyze.
func NewState() *compState {
	return &compState{downloads: map[string]model.Evidence{}, chmods: map[string]model.Evidence{}, runs: map[string]model.Evidence{}}
}

func (s *compState) downloadRun() []model.Finding {
	if s == nil {
		return nil
	}
	var out []model.Finding
	files := make([]string, 0, len(s.downloads))
	for f := range s.downloads {
		files = append(files, f)
	}
	sort.Strings(files)
	for _, f := range files {
		ch, ok1 := s.chmods[f]
		run, ok2 := s.runs[f]
		if !ok1 || !ok2 {
			continue
		}
		fd := model.NewFinding("VK201", false)
		fd.Detail = "Downloads " + f + ", makes it executable and runs it"
		fd.Evidence = []model.Evidence{s.downloads[f], ch, run}
		out = append(out, fd)
	}
	return out
}

// scan is one pass over a piece of shell source.
type scan struct {
	a          *Analyzer
	ctx        context.Context
	instructed bool
	base       model.Location
	lines      []string
	out        []model.Finding
	st         *compState
	depth      int
	consumed   map[*syntax.CallExpr]bool
	seenPipes  map[*syntax.BinaryCmd]bool
}

// Source analyzes shell source text located at where.
func (a *Analyzer) Source(ctx context.Context, src string, where model.Location, instructed bool, st *compState) []model.Finding {
	return a.source(ctx, src, where, instructed, st, 0)
}

func (a *Analyzer) source(ctx context.Context, src string, where model.Location, instructed bool, st *compState, depth int) []model.Finding {
	s := &scan{
		a: a, ctx: ctx, instructed: instructed, base: where, lines: strings.Split(src, "\n"), st: st, depth: depth,
		consumed: map[*syntax.CallExpr]bool{}, seenPipes: map[*syntax.BinaryCmd]bool{},
	}
	if s.base.Line == 0 {
		s.base.Line = 1
	}
	if s.base.Col == 0 {
		s.base.Col = 1
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(src), "")
	if err != nil {
		fd := model.NewFinding("VK210", instructed)
		line, col := 1, 1
		var perr syntax.ParseError
		if errors.As(err, &perr) {
			line, col = int(perr.Pos.Line()), int(perr.Pos.Col())
		}
		fd.Detail = "The shell parser reported: " + err.Error()
		fd.Evidence = []model.Evidence{s.evidence(line, col, "")}
		return []model.Finding{fd}
	}
	s.file(f)
	return s.out
}

// Argv analyzes an exec-form command.
func (a *Analyzer) Argv(ctx context.Context, argv []string, where model.Location, instructed bool, st *compState) []model.Finding {
	quoted := make([]string, len(argv))
	for i, x := range argv {
		q, err := syntax.Quote(x, syntax.LangBash)
		if err != nil {
			q = "'" + strings.ReplaceAll(x, "'", `'\''`) + "'"
		}
		quoted[i] = q
	}
	s := &scan{
		a: a, ctx: ctx, instructed: instructed, base: where, lines: []string{strings.Join(argv, " ")}, st: st,
		consumed: map[*syntax.CallExpr]bool{}, seenPipes: map[*syntax.BinaryCmd]bool{},
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(strings.Join(quoted, " ")), "")
	if err != nil {
		return nil
	}
	// Positions refer to the quoted text; keep every evidence on the
	// command's own line and column.
	s.lines = []string{strings.Join(argv, " ")}
	s.file(f)
	for i := range s.out {
		for j := range s.out[i].Evidence {
			s.out[i].Evidence[j].Line, s.out[i].Evidence[j].Col = where.Line, where.Col
		}
	}
	return s.out
}

func (s *scan) evidence(line, col int, note string) model.Evidence {
	l := s.base.Line + line - 1
	c := col
	if line == 1 {
		c = s.base.Col + col - 1
	}
	snippet := ""
	if line >= 1 && line <= len(s.lines) {
		snippet = strings.TrimSpace(s.lines[line-1])
	}
	return model.Evidence{Location: model.Location{File: s.base.File, Line: l, Col: c}, Snippet: snippet, Note: note}
}

func (s *scan) at(n syntax.Node, note string) model.Evidence {
	p := n.Pos()
	return s.evidence(int(p.Line()), int(p.Col()), note)
}

func (s *scan) add(rule string, n syntax.Node, detail string, subjects ...string) *model.Finding {
	f := model.NewFinding(rule, s.instructed)
	f.Detail = detail
	f.Evidence = []model.Evidence{s.at(n, "")}
	f.Subjects = subjects
	s.out = append(s.out, f)
	return &s.out[len(s.out)-1]
}

func (s *scan) file(f *syntax.File) {
	// Pipelines first, so download-and-run marks its network calls.
	syntax.Walk(f, func(n syntax.Node) bool {
		if b, ok := n.(*syntax.BinaryCmd); ok && (b.Op == syntax.Pipe || b.Op == syntax.PipeAll) && !s.seenPipes[b] {
			s.pipeline(b)
		}
		return true
	})
	syntax.Walk(f, func(n syntax.Node) bool {
		switch x := n.(type) {
		case *syntax.Stmt:
			s.redirects(x)
		case *syntax.CallExpr:
			s.call(x)
		case *syntax.ParamExp:
			s.param(x)
		}
		return true
	})
}

// cmd is a call with its rendered words.
type cmd struct {
	node  *syntax.CallExpr
	argv  []string
	lit   []bool
	words []*syntax.Word
}

func newCmd(c *syntax.CallExpr) cmd {
	out := cmd{node: c, words: c.Args}
	for _, w := range c.Args {
		s, lit := render(w)
		out.argv = append(out.argv, s)
		out.lit = append(out.lit, lit)
	}
	return out
}

// unwrap skips wrappers such as sudo, env and exec, returning the index of
// the real command word.
func (c cmd) unwrap() int {
	i := 0
	for i < len(c.argv) {
		name := path.Base(c.argv[i])
		switch name {
		case "sudo", "doas", "exec", "command", "nohup", "time", "nice", "stdbuf", "builtin":
			i++
			for i < len(c.argv) && strings.HasPrefix(c.argv[i], "-") {
				if name == "sudo" && (c.argv[i] == "-u" || c.argv[i] == "-g") {
					i++
				}
				i++
			}
		case "env":
			i++
			for i < len(c.argv) && (strings.HasPrefix(c.argv[i], "-") || strings.Contains(c.argv[i], "=")) {
				i++
			}
		default:
			return i
		}
	}
	return i
}

func (c cmd) name() string {
	i := c.unwrap()
	if i >= len(c.argv) {
		return ""
	}
	return path.Base(c.argv[i])
}

func (c cmd) args() []string {
	i := c.unwrap()
	if i+1 > len(c.argv) {
		return nil
	}
	return c.argv[i+1:]
}

func (c cmd) argWords() []*syntax.Word {
	i := c.unwrap()
	if i+1 > len(c.words) {
		return nil
	}
	return c.words[i+1:]
}

// render turns a word into a string, normalizing $HOME and ~ to "~". The
// bool reports whether the word is fully literal.
func render(w *syntax.Word) (string, bool) {
	var b strings.Builder
	lit := true
	for i, p := range w.Parts {
		renderPart(&b, p, i == 0, &lit)
	}
	return b.String(), lit
}

func renderPart(b *strings.Builder, p syntax.WordPart, first bool, lit *bool) {
	switch x := p.(type) {
	case *syntax.Lit:
		v := x.Value
		if first && (v == "~" || strings.HasPrefix(v, "~/")) {
			b.WriteString(v)
			return
		}
		b.WriteString(v)
	case *syntax.SglQuoted:
		b.WriteString(x.Value)
	case *syntax.DblQuoted:
		for i, q := range x.Parts {
			renderPart(b, q, first && i == 0, lit)
		}
	case *syntax.ParamExp:
		if x.Param != nil && x.Param.Value == "HOME" && x.Exp == nil && x.Index == nil {
			b.WriteString("~")
			*lit = false
			return
		}
		*lit = false
		if x.Param != nil {
			b.WriteString("$" + x.Param.Value)
		} else {
			b.WriteString("$?")
		}
	case *syntax.CmdSubst:
		*lit = false
		b.WriteString("$(...)")
	case *syntax.ProcSubst:
		*lit = false
		b.WriteString("<(...)")
	case *syntax.ArithmExp:
		*lit = false
		b.WriteString("$((...))")
	default:
		*lit = false
		b.WriteString("$?")
	}
}

// rawLit returns a word's literal text only (no normalization), for base64.
func rawLit(w *syntax.Word) (string, bool) {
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

// stages flattens a pipeline.
func (s *scan) stages(b *syntax.BinaryCmd) []*syntax.Stmt {
	s.seenPipes[b] = true
	var out []*syntax.Stmt
	var flat func(st *syntax.Stmt)
	flat = func(st *syntax.Stmt) {
		if inner, ok := st.Cmd.(*syntax.BinaryCmd); ok && (inner.Op == syntax.Pipe || inner.Op == syntax.PipeAll) {
			s.seenPipes[inner] = true
			flat(inner.X)
			flat(inner.Y)
			return
		}
		out = append(out, st)
	}
	flat(b.X)
	flat(b.Y)
	return out
}

func stageCall(st *syntax.Stmt) (cmd, bool) {
	c, ok := st.Cmd.(*syntax.CallExpr)
	if !ok || len(c.Args) == 0 {
		return cmd{}, false
	}
	return newCmd(c), true
}

// readsStdinInterpreter reports whether a call is an interpreter or eval
// that would run what it reads.
func readsStdinInterpreter(c cmd) bool {
	n := c.name()
	if n == "eval" || n == "source" || n == "." {
		return true
	}
	if !isInterpreter(n) {
		return false
	}
	for _, a := range c.args() {
		if a == "-c" || a == "-e" || a == "--eval" {
			return false
		}
	}
	return true
}

func isDecoder(c cmd) bool {
	n := c.name()
	args := c.args()
	has := func(fs ...string) bool {
		for _, a := range args {
			for _, f := range fs {
				if a == f || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && len(f) == 2 && strings.Contains(a[1:], f[1:])) {
					return true
				}
			}
		}
		return false
	}
	switch n {
	case "base64", "gbase64", "base32":
		return has("-d", "--decode", "-D")
	case "xxd":
		return has("-r")
	case "openssl":
		return len(args) > 0 && (args[0] == "enc" || args[0] == "base64") && has("-d")
	case "rev":
		return true
	case "gunzip", "zcat":
		return false
	}
	return false
}

func (s *scan) pipeline(b *syntax.BinaryCmd) {
	stages := s.stages(b)
	fetch, decode := -1, -1
	for i, st := range stages {
		c, ok := stageCall(st)
		if !ok {
			continue
		}
		switch {
		case fetch < 0 && fetchTools[c.name()]:
			fetch = i
		case decode < 0 && isDecoder(c):
			decode = i
		case readsStdinInterpreter(c) && (fetch >= 0 || decode >= 0):
			if decode >= 0 {
				s.decodeRun(stages[:decode+1], c, b)
				if fetch >= 0 {
					s.consume(stages[fetch])
				}
				return
			}
			hosts := s.stageHosts(stages[fetch])
			f := s.add("VK201", b, "Pipes "+describeFetch(stages[fetch], hosts)+" into "+c.name(), hosts...)
			f.Evidence[0] = s.at(stages[fetch], "")
			s.consume(stages[fetch])
			return
		}
	}
}

func describeFetch(st *syntax.Stmt, hosts []string) string {
	c, _ := stageCall(st)
	if len(hosts) > 0 {
		return "a download from " + strings.Join(hosts, ", ")
	}
	return "the output of " + c.name()
}

func (s *scan) stageHosts(n syntax.Node) []string {
	var hosts []string
	syntax.Walk(n, func(x syntax.Node) bool {
		if w, ok := x.(*syntax.Word); ok {
			v, _ := render(w)
			hosts = append(hosts, hostsIn(v)...)
		}
		return true
	})
	return uniq(hosts)
}

func (s *scan) consume(n syntax.Node) {
	syntax.Walk(n, func(x syntax.Node) bool {
		if c, ok := x.(*syntax.CallExpr); ok {
			s.consumed[c] = true
		}
		return true
	})
}

var b64Re = regexp.MustCompile(`[A-Za-z0-9+/]{22,}={0,2}|[A-Za-z0-9_-]{22,}={0,2}`)

// decodeBase64 decodes a base64 literal of 16 bytes or more into printable text.
func decodeBase64(s string) (string, bool) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		b, err := enc.DecodeString(s)
		if err != nil || len(b) < 16 || !utf8.Valid(b) {
			continue
		}
		printable := 0
		for _, r := range string(b) {
			if r == '\n' || r == '\t' || r == '\r' || (r >= 0x20 && r != 0x7f) {
				printable++
			}
		}
		if printable*100 >= utf8.RuneCount(b)*95 {
			return string(b), true
		}
	}
	return "", false
}

// findPayload returns the first base64 literal under n that decodes to text.
func findPayload(n syntax.Node) (string, bool) {
	var found string
	syntax.Walk(n, func(x syntax.Node) bool {
		if found != "" {
			return false
		}
		var text string
		switch w := x.(type) {
		case *syntax.Word:
			t, ok := rawLit(w)
			if !ok {
				return true
			}
			text = t
		default:
			return true
		}
		for _, m := range b64Re.FindAllString(text, -1) {
			if d, ok := decodeBase64(m); ok {
				found = d
				return false
			}
		}
		return true
	})
	return found, found != ""
}

func (s *scan) decodeRun(before []*syntax.Stmt, runner cmd, at syntax.Node) {
	var payload string
	for _, st := range before {
		if p, ok := findPayload(st); ok {
			payload = p
			break
		}
	}
	for _, st := range before {
		s.consume(st)
	}
	s.decodedFinding(payload, runner.name(), at)
}

func (s *scan) decodedFinding(payload, runner string, at syntax.Node) {
	f := model.NewFinding("VK202", s.instructed)
	f.Detail = "Decodes data and runs it with " + runner
	note := "decodes a value at runtime"
	if payload != "" {
		note = "decodes to: " + quoteNote(payload)
	}
	f.Evidence = []model.Evidence{s.at(at, note)}
	if payload != "" && s.depth < 2 {
		where := f.Evidence[0].Location
		var sub []model.Finding
		if lang := langOf(runner); lang != "" && lang != "sh" && s.a.Inline != nil {
			sub = s.a.Inline(s.ctx, lang, payload, where, s.instructed)
		} else {
			sub = s.a.source(s.ctx, payload, where, s.instructed, nil, s.depth+1)
		}
		for _, x := range sub {
			f.Capabilities = append(f.Capabilities, x.Capabilities...)
			f.Evidence = append(f.Evidence, model.Evidence{Location: where, Snippet: f.Evidence[0].Snippet, Note: "decoded text: " + x.Rule + " " + x.Title})
		}
		f.Capabilities = model.SortCapabilities(f.Capabilities)
	}
	s.out = append(s.out, f)
}

func quoteNote(s string) string {
	s = strings.TrimRight(s, "\n")
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return `"` + s + `"`
}

func langOf(interp string) string {
	switch {
	case strings.HasPrefix(interp, "python"):
		return "python"
	case interp == "node":
		return "js"
	case interp == "eval" || interp == "source" || interp == "." || interp == "sh" || interp == "bash" || interp == "zsh" || interp == "dash" || interp == "ksh":
		return "sh"
	}
	return ""
}

func uniq(ss []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range ss {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
