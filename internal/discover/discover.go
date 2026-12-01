// Package discover finds every agent extension component. It reads files and
// builds the inventory; it never analyzes and never runs anything.
package discover

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/nahoomg/vetkit/internal/discover/claudecode"
	"github.com/nahoomg/vetkit/internal/discover/codex"
	"github.com/nahoomg/vetkit/internal/discover/common"
	"github.com/nahoomg/vetkit/internal/discover/openclaw"
	"github.com/nahoomg/vetkit/internal/discover/pathscan"
	"github.com/nahoomg/vetkit/internal/model"
)

// ErrNothingReadable means none of the requested paths could be read.
var ErrNothingReadable = errors.New("nothing readable")

// AllAgents lists the agents vetkit knows, for --agents.
var AllAgents = []string{model.AgentClaudeCode, model.AgentCodex, model.AgentOpenClaw}

// Options configures discovery.
type Options struct {
	Home, ProjectRoot string
	Cwd               string
	Paths             []string
	Agents            []string
	NoUser            bool
	Getenv            func(string) string
	Exclude           func(abs string) bool
	ManagedDir        string // Claude Code managed dir; defaults to /etc/claude-code
	CodexManagedDir   string // defaults to /etc/codex
	Progress          func(location string, done, total int)
}

// Checked is a location discovery looked at.
type Checked = common.Checked

// Inventory is everything discovery found.
type Inventory struct {
	Components []model.Component
	Checked    []Checked
	Home       string
	Project    string
}

// Warning is a skipped or unreadable file.
type Warning = model.Warning

// Discover finds components (SPEC §4.2).
func Discover(ctx context.Context, opt Options) (Inventory, []Warning, error) {
	inv := Inventory{Home: opt.Home, Project: opt.ProjectRoot}
	lim := common.DefaultLimits()
	lim.Exclude = opt.Exclude
	var all common.Result
	progress := func(loc string, done, total int) {
		if opt.Progress != nil {
			opt.Progress(loc, done, total)
		}
	}
	if len(opt.Paths) > 0 {
		readable := 0
		for i, p := range opt.Paths {
			if err := ctx.Err(); err != nil {
				return inv, nil, fmt.Errorf("discovering: %w", err)
			}
			progress(p, i, len(opt.Paths))
			r, kind := pathscan.Scan(p, pathscan.Env{Home: opt.Home, Getenv: opt.Getenv, Limits: lim})
			if kind != pathscan.KindMissing {
				readable++
			}
			all.Add(r)
		}
		if readable == 0 {
			return inv, all.Warnings, fmt.Errorf("scanning %v: %w", opt.Paths, ErrNothingReadable)
		}
	} else {
		want := agentSet(opt.Agents)
		cenv := claudecode.Env{Home: opt.Home, Project: opt.ProjectRoot, Cwd: opt.Cwd, Getenv: opt.Getenv, ManagedDir: opt.ManagedDir, Limits: lim}
		xenv := codex.Env{Home: opt.Home, Project: opt.ProjectRoot, Cwd: opt.Cwd, Getenv: opt.Getenv, ManagedDir: opt.CodexManagedDir, Limits: lim}
		steps := []struct {
			agent, loc string
			user       bool
			run        func() common.Result
		}{
			{model.AgentClaudeCode, cenv.ConfigDir(), true, func() common.Result { return claudecode.User(cenv) }},
			{model.AgentCodex, xenv.CodexHome(), true, func() common.Result { return codex.User(xenv) }},
			{model.AgentOpenClaw, filepath.Join(opt.Home, ".openclaw"), true, func() common.Result {
				return openclaw.User(openclaw.Env{Home: opt.Home, Limits: lim})
			}},
			{model.AgentClaudeCode, opt.ProjectRoot, false, func() common.Result { return claudecode.Project(cenv) }},
			{model.AgentCodex, opt.ProjectRoot, false, func() common.Result { return codex.Project(xenv) }},
		}
		for i, s := range steps {
			if err := ctx.Err(); err != nil {
				return inv, nil, fmt.Errorf("discovering: %w", err)
			}
			if !want[s.agent] || (s.user && opt.NoUser) {
				continue
			}
			if !s.user && (opt.ProjectRoot == "" || (opt.ProjectRoot == opt.Home && !opt.NoUser)) {
				continue
			}
			progress(common.Display(s.loc, "", opt.Home), i, len(steps))
			all.Add(s.run())
		}
		if !opt.NoUser && want[model.AgentClaudeCode] {
			if f := filepath.Join(opt.Home, ".claude.json"); cenv.ClaudeJSON() != f {
				all.Checked = append(all.Checked, Checked{Path: cenv.ClaudeJSON(), Exists: common.Exists(cenv.ClaudeJSON())})
			}
		}
		if opt.ProjectRoot != "" {
			all.Checked = append(all.Checked, Checked{Path: opt.ProjectRoot, Exists: true})
		}
	}
	comps := mergeShared(all.Components)
	comps = filterAgents(comps, opt.Agents)
	inv.Components = dedupe(comps)
	inv.Checked = dedupeChecked(all.Checked)
	return inv, dedupeWarnings(all.Warnings), nil
}

func agentSet(agents []string) map[string]bool {
	m := map[string]bool{}
	if len(agents) == 0 {
		agents = AllAgents
	}
	for _, a := range agents {
		m[a] = true
	}
	return m
}

func filterAgents(cs []model.Component, agents []string) []model.Component {
	if len(agents) == 0 {
		return cs
	}
	want := agentSet(agents)
	var out []model.Component
	for _, c := range cs {
		keep := c.Agent == model.AgentGeneric
		for _, a := range append([]string{c.Agent}, c.Agents...) {
			keep = keep || want[a]
		}
		if keep {
			out = append(out, c)
		}
	}
	return out
}

// mergeShared turns a skill folder found by several adapters into one
// component listing every agent (SPEC §4.2.4).
func mergeShared(cs []model.Component) []model.Component {
	byRoot := map[string]int{}
	var out []model.Component
	for _, c := range cs {
		if c.Kind != model.KindSkill || c.Root == "" || c.Parent != "" {
			out = append(out, c)
			continue
		}
		key := c.Scope + "\x00" + c.Root
		i, ok := byRoot[key]
		if !ok {
			byRoot[key] = len(out)
			out = append(out, c)
			continue
		}
		prev := &out[i]
		agents := append(append([]string{}, prev.Agents...), c.Agents...)
		sort.Strings(agents)
		agents = uniq(agents)
		prev.Agents = agents
		prev.Agent = agents[0]
		prev.ID = model.MakeID(prev.Agent, prev.Scope, prev.Kind, prev.Name)
	}
	return out
}

func uniq(ss []string) []string {
	var out []string
	for i, s := range ss {
		if i == 0 || s != ss[i-1] {
			out = append(out, s)
		}
	}
	return out
}

func dedupe(cs []model.Component) []model.Component {
	seen := map[string]bool{}
	var out []model.Component
	for _, c := range cs {
		if seen[c.ID] {
			continue
		}
		seen[c.ID] = true
		out = append(out, c)
	}
	common.SortComponents(out)
	return out
}

func dedupeChecked(cs []Checked) []Checked {
	seen := map[string]bool{}
	var out []Checked
	for _, c := range cs {
		if c.Path == "" || seen[c.Path] {
			continue
		}
		seen[c.Path] = true
		out = append(out, c)
	}
	return out
}

func dedupeWarnings(ws []Warning) []Warning {
	seen := map[Warning]bool{}
	var out []Warning
	for _, w := range ws {
		if seen[w] {
			continue
		}
		seen[w] = true
		out = append(out, w)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// ProjectRoot returns the git root of dir, or dir itself outside git.
func ProjectRoot(dir string) string {
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, ".git")); err == nil {
			return d
		}
		if filepath.Dir(d) == d {
			return dir
		}
	}
}
