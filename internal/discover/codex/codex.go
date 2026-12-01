// Package codex discovers Codex components (SPEC §4.2.3).
package codex

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/nahoomg/vetkit/internal/discover/claudecode"
	"github.com/nahoomg/vetkit/internal/discover/common"
	"github.com/nahoomg/vetkit/internal/model"
)

const agent = model.AgentCodex

// Env describes where to look.
type Env struct {
	Home       string
	Project    string
	Cwd        string
	Getenv     func(string) string
	ManagedDir string // defaults to /etc/codex
	Limits     common.Limits
}

// CodexHome is ~/.codex, or $CODEX_HOME.
func (e Env) CodexHome() string {
	if e.Getenv != nil {
		if d := e.Getenv("CODEX_HOME"); d != "" {
			return d
		}
	}
	return filepath.Join(e.Home, ".codex")
}

func (e Env) managedDir() string {
	if e.ManagedDir != "" {
		return e.ManagedDir
	}
	return "/etc/codex"
}

func (e Env) ctx(scope, base string) common.Ctx {
	return common.Ctx{Agent: agent, Scope: scope, Base: base, Home: e.Home, Project: e.Project, Limits: e.Limits}
}

// User discovers user-level and managed Codex sources.
func User(e Env) common.Result {
	var r common.Result
	home := e.CodexHome()
	r.Check(home)
	ctx := e.ctx("user", e.Home)
	if f := filepath.Join(home, "config.toml"); common.IsFile(f) {
		r.Add(ConfigTOML(f, ctx))
	}
	profiles, _ := filepath.Glob(filepath.Join(home, "*.config.toml"))
	sort.Strings(profiles)
	for _, f := range profiles {
		r.Add(ConfigTOML(f, ctx))
	}
	if f := filepath.Join(home, "hooks.json"); common.IsFile(f) {
		cs, ws := claudecode.HooksFile(f, ctx)
		r.Components = append(r.Components, cs...)
		r.Warnings = append(r.Warnings, ws...)
	}
	agentsSkills := filepath.Join(e.Home, ".agents", "skills")
	r.Check(agentsSkills)
	r.Add(SkillsDir(agentsSkills, ctx))
	r.Add(SkillsDir(filepath.Join(home, "skills"), ctx))
	r.Add(SkillsDir(filepath.Join(e.managedDir(), "skills"), e.ctx("managed", "")))
	if f := filepath.Join(home, "AGENTS.md"); common.IsFile(f) {
		r.Components = append(r.Components, common.Instructions(f, ctx))
	}
	return r
}

// Project discovers project-level Codex sources.
func Project(e Env) common.Result {
	var r common.Result
	p := e.Project
	if p == "" {
		return r
	}
	ctx := e.ctx("project", p)
	// config.toml in every .codex directory from the project root down to
	// the working directory.
	dirs := []string{p}
	if e.Cwd != "" && e.Cwd != p && common.Within(e.Cwd, p) {
		var chain []string
		for d := e.Cwd; d != p && common.Within(d, p); d = filepath.Dir(d) {
			chain = append(chain, d)
		}
		for i := len(chain) - 1; i >= 0; i-- {
			dirs = append(dirs, chain[i])
		}
	}
	for _, d := range dirs {
		if f := filepath.Join(d, ".codex", "config.toml"); common.IsFile(f) {
			r.Add(ConfigTOML(f, ctx))
		}
	}
	if f := filepath.Join(p, ".codex", "hooks.json"); common.IsFile(f) {
		cs, ws := claudecode.HooksFile(f, ctx)
		r.Components = append(r.Components, cs...)
		r.Warnings = append(r.Warnings, ws...)
	}
	r.Add(SkillsDir(filepath.Join(p, ".agents", "skills"), ctx))
	if f := filepath.Join(p, "AGENTS.md"); common.IsFile(f) {
		r.Components = append(r.Components, common.Instructions(f, ctx))
	}
	return r
}

// SkillsDir discovers every skill folder in dir.
func SkillsDir(dir string, ctx common.Ctx) common.Result {
	var r common.Result
	for _, d := range common.SkillDirs(dir) {
		c, w := common.Skill(d, ctx)
		r.Components = append(r.Components, c)
		r.Warnings = append(r.Warnings, w...)
	}
	return r
}

// ConfigTOML parses a Codex config.toml: MCP servers, notify and inline hooks.
func ConfigTOML(path string, ctx common.Ctx) common.Result {
	var r common.Result
	data, err := common.ReadFile(path)
	if err != nil {
		r.Warnings = append(r.Warnings, model.Warning{Path: path, Reason: common.Reason(err)})
		return r
	}
	var m map[string]any
	if _, err := toml.Decode(string(data), &m); err != nil {
		r.Warnings = append(r.Warnings, model.Warning{Path: path, Reason: "invalid TOML: " + err.Error()})
		return r
	}
	text := string(data)
	servers := common.AsMap(m["mcp_servers"])
	names := make([]string, 0, len(servers))
	for k := range servers {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		cfg := normalize(common.AsMap(servers[name]))
		if cfg == nil {
			continue
		}
		if h := common.AsMap(cfg["http_headers"]); h != nil && cfg["headers"] == nil {
			cfg["headers"] = h
		}
		line := tomlLine(text, "[mcp_servers."+name+"]", "[mcp_servers.\""+name+"\"]", "mcp_servers."+name)
		r.Components = append(r.Components, common.MCPServer(name, cfg, path, line, "", nil, ctx))
	}
	if argv := common.AsStrings(m["notify"]); len(argv) > 0 {
		line := tomlLine(text, "notify")
		c := model.Component{
			ID: model.MakeID(ctx.Agent, ctx.Scope, model.KindNotify, "notify"), Agent: ctx.Agent, Agents: []string{ctx.Agent},
			Scope: ctx.Scope, Kind: model.KindNotify, Name: "notify", Base: ctx.Base, Files: []string{},
			Source: model.Location{File: path, Line: line, Col: 1}, Config: map[string]any{"notify": toAny(argv)},
			Commands: []model.Command{{Origin: model.OriginNotify, Argv: argv, Where: model.Location{File: path, Line: line, Col: 1}}},
		}
		common.AttachRefs(&c, ctx)
		r.Components = append(r.Components, c)
	}
	if hooks := common.AsMap(m["hooks"]); hooks != nil {
		hooks = normalize(hooks)
		for _, e := range common.HookEntries(hooks, nil, "", 1) {
			e.Line = tomlLine(text, "[[hooks."+e.Event+"]]", "hooks."+e.Event)
			r.Components = append(r.Components, common.HookComponent(e, path, ctx))
		}
	}
	return r
}

// normalize converts TOML table slices into []any so the shared parsers see
// the same shapes as JSON.
func normalize(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = normalizeValue(v)
	}
	return out
}

func normalizeValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return normalize(t)
	case []map[string]any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = normalize(x)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = normalizeValue(x)
		}
		return out
	case int64:
		return float64(t)
	}
	return v
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// tomlLine finds the first line that starts with one of the needles.
func tomlLine(text string, needles ...string) int {
	for i, l := range strings.Split(text, "\n") {
		t := strings.TrimSpace(l)
		for _, n := range needles {
			if strings.HasPrefix(t, n) {
				return i + 1
			}
		}
	}
	return 1
}

// HasProjectMarkers reports whether dir holds Codex project config.
func HasProjectMarkers(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, ".codex"))
	return err == nil
}
