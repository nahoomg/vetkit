package cli

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nahoomg/vetkit/internal/analyze"
	"github.com/nahoomg/vetkit/internal/config"
	"github.com/nahoomg/vetkit/internal/discover"
	"github.com/nahoomg/vetkit/internal/discover/common"
	"github.com/nahoomg/vetkit/internal/model"
	"github.com/nahoomg/vetkit/internal/report"
)

// scanOptions select what to scan.
type scanOptions struct {
	paths  []string
	agents []string
	noUser bool
}

type scanResult struct {
	env      env
	cfg      config.Config
	inv      discover.Inventory
	warnings []model.Warning
	res      analyze.Result
	duration time.Duration
}

// scan discovers and analyzes, with a progress line on a terminal.
func (a *app) scan(o scanOptions, analyzeToo bool) (scanResult, error) {
	start := time.Now()
	e, err := a.env()
	if err != nil {
		return scanResult{}, err
	}
	cfg, err := a.loadConfig(e)
	if err != nil {
		return scanResult{}, err
	}
	for _, ag := range o.agents {
		ok := false
		for _, known := range discover.AllAgents {
			ok = ok || ag == known
		}
		if !ok {
			return scanResult{}, fmt.Errorf("%w: unknown agent %q (want claude-code, codex or openclaw)", errUsage, ag)
		}
	}
	prog := a.progress()
	defer prog.stop()
	opt := discover.Options{
		Home: e.home, ProjectRoot: e.project, Cwd: e.cwd, Paths: o.paths, Agents: o.agents, NoUser: o.noUser,
		Getenv: os.Getenv, Exclude: cfg.Excluded, Progress: prog.update,
	}
	inv, warns, err := discover.Discover(a.ctx, opt)
	if err != nil {
		return scanResult{env: e, warnings: warns}, err
	}
	a.log.Debug("discovered", "components", len(inv.Components), "warnings", len(warns))
	r := scanResult{env: e, cfg: cfg, inv: inv, warnings: warns}
	if analyzeToo {
		prog.update("analyzing", len(inv.Components), len(inv.Components))
		r.res = analyze.RunWith(a.ctx, inv, cfg, analyze.Options{Home: e.home})
	}
	r.duration = time.Since(start)
	return r, nil
}

// progress shows a one-line indicator on stderr when it's a terminal and
// the scan takes longer than 300 ms.
type progress struct {
	mu      sync.Mutex
	msg     string
	shown   bool
	done    chan struct{}
	stopped bool
	app     *app
}

func (a *app) progress() *progress {
	p := &progress{done: make(chan struct{}), app: a}
	if !isTTY(a.io.Err) {
		return p
	}
	go func() {
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		begin := time.Now()
		for {
			select {
			case <-p.done:
				return
			case <-t.C:
				if time.Since(begin) < 300*time.Millisecond {
					continue
				}
				p.mu.Lock()
				if !p.stopped && p.msg != "" {
					_, _ = fmt.Fprintf(a.io.Err, "\r\x1b[K%s", p.msg)
					p.shown = true
				}
				p.mu.Unlock()
			}
		}
	}()
	return p
}

func (p *progress) update(loc string, done, total int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.msg = fmt.Sprintf("Scanning %s (%d/%d)", report.Sanitize(loc), done, total)
}

func (p *progress) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
		return
	}
	p.stopped = true
	close(p.done)
	if p.shown {
		_, _ = fmt.Fprint(p.app.io.Err, "\r\x1b[K")
	}
}

func (a *app) audit(args []string) (int, error) {
	fs := newFlags("audit", a.io.Err)
	format := fs.String("format", "text", "text, json or sarif")
	failOn := fs.String("fail-on", "high", "critical, high, medium, low or none")
	all := fs.Bool("all", false, "show low and info findings")
	agents := fs.String("agents", "", "comma-separated subset of claude-code,codex,openclaw")
	noUser := fs.Bool("no-user", false, "skip user-level and managed sources")
	paths, _, err := parse(fs, args)
	if err != nil {
		return 0, err
	}
	sev, err := model.ParseSeverity(*failOn)
	if err != nil {
		return 0, fmt.Errorf("%w: --fail-on: %w", errUsage, err)
	}
	if *format != "text" && *format != "json" && *format != "sarif" {
		return 0, fmt.Errorf("%w: --format must be text, json or sarif", errUsage)
	}
	r, err := a.scan(scanOptions{paths: paths, agents: splitList(*agents), noUser: *noUser}, true)
	if err != nil {
		return 0, err
	}
	au := report.Audit{
		Version: a.build.Version, Result: r.res, Checked: r.inv.Checked, Skipped: r.warnings, Home: r.env.home,
		Duration: r.duration, FailOn: sev, ShowAll: *all, Color: a.color() && *format == "text",
	}
	switch *format {
	case "json":
		if err := report.WriteJSON(a.io.Out, au); err != nil {
			return 0, err
		}
	case "sarif":
		if err := report.WriteSARIF(a.io.Out, a.build.Version, r.res.Components, r.res.Findings, r.env.home); err != nil {
			return 0, err
		}
	default:
		report.WriteText(a.io.Out, au)
	}
	if au.Failed() {
		return ExitFindings, nil
	}
	return ExitOK, nil
}

type lsCommand struct {
	Origin string   `json:"origin"`
	Shell  string   `json:"shell,omitempty"`
	Argv   []string `json:"argv,omitempty"`
	Lang   string   `json:"lang,omitempty"`
	File   string   `json:"file"`
	Line   int      `json:"line"`
}

type lsComponent struct {
	ID       string      `json:"id"`
	Agent    string      `json:"agent"`
	Agents   []string    `json:"agents"`
	Scope    string      `json:"scope"`
	Kind     string      `json:"kind"`
	Name     string      `json:"name"`
	Source   string      `json:"source"`
	Line     int         `json:"line"`
	Parent   string      `json:"parent,omitempty"`
	Enabled  *bool       `json:"enabled,omitempty"`
	Commands []lsCommand `json:"commands"`
	Files    []string    `json:"files"`
}

func (a *app) ls(args []string) error {
	fs := newFlags("ls", a.io.Err)
	asJSON := fs.Bool("json", false, "print JSON")
	agents := fs.String("agents", "", "comma-separated subset of claude-code,codex,openclaw")
	noUser := fs.Bool("no-user", false, "skip user-level and managed sources")
	paths, _, err := parse(fs, args)
	if err != nil {
		return err
	}
	r, err := a.scan(scanOptions{paths: paths, agents: splitList(*agents), noUser: *noUser}, false)
	if err != nil {
		return err
	}
	home := r.env.home
	var comps []lsComponent
	for _, c := range r.inv.Components {
		lc := lsComponent{
			ID: c.ID, Agent: c.Agent, Agents: c.Agents, Scope: c.Scope, Kind: c.Kind, Name: c.Name,
			Source: common.Display(c.Source.File, c.Base, home), Line: c.Source.Line, Parent: c.Parent, Enabled: c.Enabled,
			Commands: []lsCommand{}, Files: []string{},
		}
		for _, cmd := range c.Commands {
			lc.Commands = append(lc.Commands, lsCommand{
				Origin: cmd.Origin, Shell: cmd.Shell, Argv: cmd.Argv, Lang: cmd.Lang,
				File: common.Display(cmd.Where.File, c.Base, home), Line: cmd.Where.Line,
			})
		}
		for _, f := range c.Files {
			lc.Files = append(lc.Files, common.Display(f, c.Base, home))
		}
		comps = append(comps, lc)
	}
	if *asJSON {
		skipped := []model.Warning{}
		for _, w := range r.warnings {
			skipped = append(skipped, model.Warning{Path: common.Display(w.Path, "", home), Reason: w.Reason})
		}
		if comps == nil {
			comps = []lsComponent{}
		}
		return report.Encode(a.io.Out, map[string]any{"components": comps, "skipped": skipped})
	}
	if len(comps) == 0 {
		_, _ = fmt.Fprintln(a.io.Out, "No agent extensions found.")
		return nil
	}
	kw, iw := len("KIND"), len("ID")
	for _, c := range comps {
		kw = max(kw, len(c.Kind))
		iw = max(iw, len([]rune(report.Sanitize(c.ID))))
	}
	_, _ = fmt.Fprintf(a.io.Out, "%-*s  %-*s  %s\n", kw, "KIND", iw, "ID", "SOURCE")
	for _, c := range comps {
		src := fmt.Sprintf("%s:%d", c.Source, c.Line)
		extra := ""
		if n := len(c.Commands); n > 0 {
			extra = fmt.Sprintf("  (%d %s)", n, pluralize(n, "command"))
		}
		_, _ = fmt.Fprintf(a.io.Out, "%-*s  %-*s  %s%s\n", kw, c.Kind, iw, report.Sanitize(c.ID), report.Sanitize(src), extra)
	}
	if len(r.warnings) > 0 {
		_, _ = fmt.Fprintln(a.io.Out, "\nSkipped")
		for _, w := range r.warnings {
			_, _ = fmt.Fprintf(a.io.Out, "  %s: %s\n", report.Sanitize(common.Display(w.Path, "", home)), report.Sanitize(w.Reason))
		}
	}
	return nil
}

func pluralize(n int, w string) string {
	if n == 1 {
		return w
	}
	return w + "s"
}

func (a *app) rules(args []string) error {
	fs := newFlags("rules", a.io.Err)
	asJSON := fs.Bool("json", false, "print JSON")
	if _, _, err := parse(fs, args); err != nil {
		return err
	}
	rs := model.Rules()
	if *asJSON {
		type jr struct {
			ID           string   `json:"id"`
			Name         string   `json:"name"`
			Severity     string   `json:"severity"`
			Capabilities []string `json:"capabilities"`
			Title        string   `json:"title"`
			Description  string   `json:"description"`
		}
		out := []jr{}
		for _, r := range rs {
			caps := model.CapabilityStrings(r.Capabilities)
			if caps == nil {
				caps = []string{}
			}
			out = append(out, jr{r.ID, r.Name, r.Severity.String(), caps, r.Title, r.Description})
		}
		return report.Encode(a.io.Out, out)
	}
	for _, r := range rs {
		caps := strings.Join(model.CapabilityStrings(r.Capabilities), ", ")
		if caps == "" {
			caps = "none"
		}
		_, _ = fmt.Fprintf(a.io.Out, "%s  %-8s  %s [%s]\n       %s\n", r.ID, r.Severity, r.Title, caps, r.Description)
	}
	return nil
}

// sortedIDs is used by tests and run matching.
func sortedIDs(cs []model.Component) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.ID
	}
	sort.Strings(out)
	return out
}
