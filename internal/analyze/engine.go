// Package analyze judges components: it runs the analyzers in a bounded
// worker pool, then combines, dedupes, suppresses and orders findings
// (SPEC §5.8). It reads only the files a component lists and never runs
// anything.
package analyze

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/nahoomg/vetkit/internal/analyze/config"
	"github.com/nahoomg/vetkit/internal/analyze/script"
	"github.com/nahoomg/vetkit/internal/analyze/shell"
	"github.com/nahoomg/vetkit/internal/analyze/text"
	vkconfig "github.com/nahoomg/vetkit/internal/config"
	"github.com/nahoomg/vetkit/internal/discover"
	"github.com/nahoomg/vetkit/internal/model"
)

// Analyzer judges one component.
type Analyzer interface {
	Name() string
	Analyze(ctx context.Context, c *model.Component) []model.Finding
}

// Summary is a component's verdict.
type Summary struct {
	MaxSeverity  model.Severity
	HasFindings  bool // any unsuppressed finding
	Capabilities []model.Capability
}

// Result is the outcome of analysis.
type Result struct {
	Components []model.Component // ordered worst first, then by ID
	Findings   []model.Finding   // ordered by component, severity, rule, file, line
	Summary    map[string]Summary
}

// Options tunes the analyzers.
type Options struct {
	LookPath func(string) (string, error)
	Home     string
}

// Run analyzes the inventory with the default analyzers.
func Run(ctx context.Context, inv discover.Inventory, cfg vkconfig.Config) Result {
	return RunWith(ctx, inv, cfg, Options{Home: inv.Home})
}

// Analyzers returns the default analyzer set, wired together.
func Analyzers(opt Options) []Analyzer {
	sh := &shell.Analyzer{}
	sc := &script.Analyzer{}
	sh.Inline = func(ctx context.Context, lang, src string, where model.Location, instructed bool) []model.Finding {
		return sc.Source(ctx, lang, src, where, instructed)
	}
	sc.Shell = func(ctx context.Context, src string, argv []string, where model.Location, instructed bool) []model.Finding {
		if argv != nil {
			return sh.Argv(ctx, argv, where, instructed, nil)
		}
		return sh.Source(ctx, src, where, instructed, nil)
	}
	look := opt.LookPath
	if look == nil {
		look = exec.LookPath
	}
	return []Analyzer{text.Analyzer{}, sh, sc, &config.Analyzer{LookPath: look, Home: opt.Home}}
}

// RunWith analyzes the inventory with explicit options.
func RunWith(ctx context.Context, inv discover.Inventory, cfg vkconfig.Config, opt Options) Result {
	return RunAnalyzers(ctx, inv.Components, cfg, Analyzers(opt))
}

// RunAnalyzers runs the given analyzers over components.
func RunAnalyzers(ctx context.Context, comps []model.Component, cfg vkconfig.Config, analyzers []Analyzer) Result {
	per := make([][]model.Finding, len(comps))
	jobs := make(chan int)
	var wg sync.WaitGroup
	workers := runtime.GOMAXPROCS(0)
	if workers > len(comps) {
		workers = len(comps)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				per[i] = analyzeOne(ctx, &comps[i], cfg, analyzers)
			}
		}()
	}
	for i := range comps {
		if ctx.Err() != nil {
			break
		}
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	res := Result{Summary: map[string]Summary{}}
	for i, c := range comps {
		fs := per[i]
		s := Summary{MaxSeverity: -1}
		var caps []model.Capability
		for _, f := range fs {
			if f.Suppressed {
				continue
			}
			s.HasFindings = true
			if f.Severity > s.MaxSeverity {
				s.MaxSeverity = f.Severity
			}
			caps = append(caps, f.Capabilities...)
		}
		s.Capabilities = model.SortCapabilities(caps)
		res.Summary[c.ID] = s
		res.Findings = append(res.Findings, fs...)
		res.Components = append(res.Components, c)
	}
	sort.SliceStable(res.Components, func(i, j int) bool {
		a, b := res.Summary[res.Components[i].ID], res.Summary[res.Components[j].ID]
		if a.MaxSeverity != b.MaxSeverity {
			return a.MaxSeverity > b.MaxSeverity
		}
		return res.Components[i].ID < res.Components[j].ID
	})
	rank := map[string]int{}
	for i, c := range res.Components {
		rank[c.ID] = i
	}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if rank[a.Component] != rank[b.Component] {
			return rank[a.Component] < rank[b.Component]
		}
		return less(a, b)
	})
	return res
}

func less(a, b model.Finding) bool {
	if a.Severity != b.Severity {
		return a.Severity > b.Severity
	}
	if a.Rule != b.Rule {
		return a.Rule < b.Rule
	}
	la, lb := first(a), first(b)
	if la.File != lb.File {
		return la.File < lb.File
	}
	return la.Line < lb.Line
}

func first(f model.Finding) model.Location {
	if len(f.Evidence) == 0 {
		return model.Location{}
	}
	return f.Evidence[0].Location
}

func analyzeOne(ctx context.Context, c *model.Component, cfg vkconfig.Config, analyzers []Analyzer) (out []model.Finding) {
	defer func() {
		// Never let one hostile file take the whole audit down.
		if r := recover(); r != nil {
			f := model.NewFinding("VK210", false)
			f.Component = c.ID
			f.Title = "vetkit could not analyze this component"
			f.Detail = fmt.Sprintf("internal error: %v", r)
			out = []model.Finding{f}
		}
	}()
	var fs []model.Finding
	for _, a := range analyzers {
		fs = append(fs, a.Analyze(ctx, c)...)
	}
	for i := range fs {
		fs[i].Component = c.ID
		fs[i].Capabilities = model.SortCapabilities(fs[i].Capabilities)
		if reason, ok := cfg.Suppression(fs[i].Rule, c.ID); ok {
			fs[i].Suppressed, fs[i].SuppressReason = true, reason
		}
	}
	fs = dedupe(fs)
	fs = combine(fs, c.ID, cfg)
	sort.SliceStable(fs, func(i, j int) bool { return less(fs[i], fs[j]) })
	return fs
}

// dedupe keeps at most one finding per (rule, file, line).
func dedupe(fs []model.Finding) []model.Finding {
	type key struct {
		rule, file string
		line       int
	}
	seen := map[key]int{}
	var out []model.Finding
	for _, f := range fs {
		l := first(f)
		k := key{f.Rule, l.File, l.Line}
		if i, ok := seen[k]; ok {
			out[i].Subjects = appendUniq(out[i].Subjects, f.Subjects...)
			continue
		}
		seen[k] = len(out)
		out = append(out, f)
	}
	return out
}

func appendUniq(ss []string, more ...string) []string {
	for _, m := range more {
		found := false
		for _, s := range ss {
			if s == m {
				found = true
				break
			}
		}
		if !found {
			ss = append(ss, m)
		}
	}
	return ss
}

var (
	readRules = map[string]bool{"VK203": true, "VK303": true}
	netRules  = map[string]bool{"VK204": true, "VK304": true}
)

// combine replaces credential reads plus network use in one component with
// a single VK205 finding.
func combine(fs []model.Finding, compID string, cfg vkconfig.Config) []model.Finding {
	var reads, nets []model.Finding
	for _, f := range fs {
		if f.Suppressed {
			continue
		}
		if readRules[f.Rule] {
			reads = append(reads, f)
		}
		if netRules[f.Rule] {
			nets = append(nets, f)
		}
	}
	if len(reads) == 0 || len(nets) == 0 {
		return fs
	}
	vk := model.NewFinding("VK205", false)
	vk.Component = compID
	var subjects, hosts []string
	var ev []model.Evidence
	for _, f := range reads {
		subjects = appendUniq(subjects, f.Subjects...)
		ev = append(ev, f.Evidence...)
	}
	for _, f := range nets {
		hosts = appendUniq(hosts, f.Subjects...)
		ev = append(ev, f.Evidence...)
	}
	sort.SliceStable(ev, func(i, j int) bool {
		if ev[i].File != ev[j].File {
			return ev[i].File < ev[j].File
		}
		return ev[i].Line < ev[j].Line
	})
	ev = dedupeEvidence(ev)
	if len(ev) > 5 {
		ev = ev[:5]
	}
	vk.Evidence = ev
	readPart := "Reads credentials"
	if len(subjects) > 0 {
		readPart = "Reads " + shell.JoinAnd(subjects)
	}
	netPart := "uses the network"
	if len(hosts) > 0 {
		netPart = "sends data to " + shell.JoinAnd(hosts)
	}
	vk.Detail = readPart + ", and " + netPart
	vk.Subjects = append(append([]string{}, subjects...), hosts...)
	if reason, ok := cfg.Suppression("VK205", compID); ok {
		vk.Suppressed, vk.SuppressReason = true, reason
	}
	out := []model.Finding{vk}
	for _, f := range fs {
		if !f.Suppressed && (readRules[f.Rule] || netRules[f.Rule]) {
			continue
		}
		out = append(out, f)
	}
	return out
}

func dedupeEvidence(ev []model.Evidence) []model.Evidence {
	var out []model.Evidence
	seen := map[string]bool{}
	for _, e := range ev {
		k := fmt.Sprintf("%s:%d:%s", e.File, e.Line, strings.TrimSpace(e.Snippet))
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, e)
	}
	return out
}

// Counts tallies unsuppressed findings by severity, and suppressed ones.
func Counts(fs []model.Finding) (map[model.Severity]int, int) {
	m := map[model.Severity]int{}
	sup := 0
	for _, f := range fs {
		if f.Suppressed {
			sup++
			continue
		}
		m[f.Severity]++
	}
	return m, sup
}

// Failed reports whether any unsuppressed finding is at or above failOn.
func Failed(fs []model.Finding, failOn model.Severity) bool {
	if failOn < 0 {
		return false
	}
	for _, f := range fs {
		if !f.Suppressed && f.Severity >= failOn {
			return true
		}
	}
	return false
}
