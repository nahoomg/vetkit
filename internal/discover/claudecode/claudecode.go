// Package claudecode discovers Claude Code components (SPEC §4.2.1, §4.2.2).
package claudecode

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/nahoomg/vetkit/internal/discover/common"
	"github.com/nahoomg/vetkit/internal/model"
)

const agent = model.AgentClaudeCode

// Env describes where to look.
type Env struct {
	Home       string
	Project    string // project root; empty for none
	Cwd        string
	Getenv     func(string) string
	ManagedDir string // defaults to /etc/claude-code
	Limits     common.Limits
}

func (e Env) getenv(k string) string {
	if e.Getenv == nil {
		return ""
	}
	return e.Getenv(k)
}

// ConfigDir is ~/.claude, or $CLAUDE_CONFIG_DIR.
func (e Env) ConfigDir() string {
	if d := e.getenv("CLAUDE_CONFIG_DIR"); d != "" {
		return d
	}
	return filepath.Join(e.Home, ".claude")
}

// ClaudeJSON is ~/.claude.json, or $CLAUDE_CONFIG_DIR/.claude.json.
func (e Env) ClaudeJSON() string {
	if d := e.getenv("CLAUDE_CONFIG_DIR"); d != "" {
		return filepath.Join(d, ".claude.json")
	}
	return filepath.Join(e.Home, ".claude.json")
}

// PluginsRoot is ~/.claude/plugins, or $CLAUDE_CODE_PLUGIN_CACHE_DIR.
func (e Env) PluginsRoot() string {
	if d := e.getenv("CLAUDE_CODE_PLUGIN_CACHE_DIR"); d != "" {
		return d
	}
	return filepath.Join(e.ConfigDir(), "plugins")
}

func (e Env) managedDir() string {
	if e.ManagedDir != "" {
		return e.ManagedDir
	}
	return "/etc/claude-code"
}

// Result is what an adapter found.
type Result = common.Result

// Checked is a location discovery looked at.
type Checked = common.Checked

func (e Env) ctx(scope, base string) common.Ctx {
	return common.Ctx{Agent: agent, Scope: scope, Base: base, Home: e.Home, Project: e.Project, Limits: e.Limits}
}

// User discovers user-level and managed sources.
func User(e Env) Result {
	var r Result
	cfg := e.ConfigDir()
	r.Check(cfg)
	enabled := map[string]bool{}

	userSettings := filepath.Join(cfg, "settings.json")
	if common.IsFile(userSettings) {
		sr, en := Settings(userSettings, e.ctx("user", e.Home))
		r.Add(sr)
		for k, v := range en {
			enabled[k] = v
		}
	}
	managed := filepath.Join(e.managedDir(), "managed-settings.json")
	if common.IsFile(managed) {
		sr, _ := Settings(managed, e.ctx("managed", ""))
		r.Add(sr)
	}
	if e.Project != "" {
		for _, f := range []string{filepath.Join(e.Project, ".claude", "settings.json"), filepath.Join(e.Project, ".claude", "settings.local.json")} {
			if f != userSettings && common.IsFile(f) {
				for k, v := range enabledPlugins(f) {
					enabled[k] = v
				}
			}
		}
	}

	if cj := e.ClaudeJSON(); r.Check(cj) {
		r.Add(e.claudeJSON(cj))
	}
	r.Add(skillsDir(filepath.Join(cfg, "skills"), e.ctx("user", e.Home), e))
	r.Add(skillsDir(filepath.Join(e.managedDir(), ".claude", "skills"), e.ctx("managed", ""), e))
	r.Add(markdownDir(filepath.Join(cfg, "commands"), model.KindCommand, e.ctx("user", e.Home)))
	r.Add(markdownDir(filepath.Join(cfg, "agents"), model.KindAgent, e.ctx("user", e.Home)))
	if f := filepath.Join(cfg, "CLAUDE.md"); common.IsFile(f) {
		r.Components = append(r.Components, common.Instructions(f, e.ctx("user", e.Home)))
	}
	r.Add(e.installedPlugins(enabled))
	return r
}

// Project discovers project-level sources under e.Project.
func Project(e Env) Result {
	var r Result
	p := e.Project
	if p == "" {
		return r
	}
	r.Check(filepath.Join(p, ".claude"))
	for _, s := range []struct{ file, scope string }{
		{filepath.Join(p, ".claude", "settings.json"), "project"},
		{filepath.Join(p, ".claude", "settings.local.json"), "local"},
	} {
		if common.IsFile(s.file) {
			sr, _ := Settings(s.file, e.ctx(s.scope, p))
			r.Add(sr)
		}
	}
	if f := filepath.Join(p, ".mcp.json"); r.Check(f) {
		r.Add(MCPFile(f, e.ctx("project", p)))
	}
	// Skills in .claude/skills of every directory from the working
	// directory up to the project root.
	dirs := []string{p}
	if e.Cwd != "" && common.Within(e.Cwd, p) {
		for d := e.Cwd; d != p && common.Within(d, p); d = filepath.Dir(d) {
			dirs = append(dirs, d)
		}
	}
	for _, d := range dirs {
		r.Add(skillsDir(filepath.Join(d, ".claude", "skills"), e.ctx("project", p), e))
	}
	r.Add(markdownDir(filepath.Join(p, ".claude", "commands"), model.KindCommand, e.ctx("project", p)))
	r.Add(markdownDir(filepath.Join(p, ".claude", "agents"), model.KindAgent, e.ctx("project", p)))
	for _, f := range []string{filepath.Join(p, "CLAUDE.md"), filepath.Join(p, ".claude", "CLAUDE.md")} {
		if common.IsFile(f) {
			r.Components = append(r.Components, common.Instructions(f, e.ctx("project", p)))
		}
	}
	return r
}

func (e Env) claudeJSON(path string) Result {
	var r Result
	data, err := common.ReadFile(path)
	if err != nil {
		r.Warnings = append(r.Warnings, model.Warning{Path: path, Reason: common.Reason(err)})
		return r
	}
	v, lines, err := common.DecodeJSON(data)
	if err != nil {
		r.Warnings = append(r.Warnings, model.Warning{Path: path, Reason: err.Error()})
		return r
	}
	m := common.AsMap(v)
	r.Components = append(r.Components, mcpServers(m["mcpServers"], path, "/mcpServers", lines, e.ctx("user", e.Home))...)
	if e.Project != "" {
		projects := common.AsMap(m["projects"])
		if pm := common.AsMap(projects[e.Project]); pm != nil {
			ptr := "/projects/" + common.EscapePointer(e.Project) + "/mcpServers"
			r.Components = append(r.Components, mcpServers(pm["mcpServers"], path, ptr, lines, e.ctx("local", e.Project))...)
		}
	}
	return r
}

// Settings parses one settings file: the config component, hooks and
// settings commands. It also returns the file's enabledPlugins.
func Settings(path string, ctx common.Ctx) (Result, map[string]bool) {
	var r Result
	data, err := common.ReadFile(path)
	if err != nil {
		r.Warnings = append(r.Warnings, model.Warning{Path: path, Reason: common.Reason(err)})
		return r, nil
	}
	v, lines, err := common.DecodeJSON(data)
	if err != nil {
		r.Warnings = append(r.Warnings, model.Warning{Path: path, Reason: err.Error()})
		return r, nil
	}
	m := common.AsMap(v)
	if m == nil {
		r.Warnings = append(r.Warnings, model.Warning{Path: path, Reason: "not a JSON object"})
		return r, nil
	}
	name := common.Display(path, ctx.Base, ctx.Home)
	r.Components = append(r.Components, model.Component{
		ID:    model.MakeID(ctx.Agent, ctx.Scope, model.KindConfig, name),
		Agent: ctx.Agent, Agents: []string{ctx.Agent}, Scope: ctx.Scope, Kind: model.KindConfig, Name: name,
		Source: model.Location{File: path, Line: 1, Col: 1}, Base: ctx.Base,
		Files: []string{path}, Config: m, KeyLines: lines, Parent: ctx.Parent,
	})
	r.Components = append(r.Components, Hooks(m["hooks"], path, "/hooks", lines, ctx)...)
	r.Components = append(r.Components, SettingCommands(m, path, lines, ctx)...)
	en := map[string]bool{}
	for k, x := range common.AsMap(m["enabledPlugins"]) {
		en[k] = common.AsBool(x)
	}
	return r, en
}

func enabledPlugins(path string) map[string]bool {
	data, err := common.ReadFile(path)
	if err != nil {
		return nil
	}
	v, _, err := common.DecodeJSON(data)
	if err != nil {
		return nil
	}
	en := map[string]bool{}
	for k, x := range common.AsMap(common.AsMap(v)["enabledPlugins"]) {
		en[k] = common.AsBool(x)
	}
	return en
}

// Hooks builds one component per hook handler.
func Hooks(hooks any, file, ptr string, lines map[string]int, ctx common.Ctx) []model.Component {
	var out []model.Component
	for _, e := range common.HookEntries(hooks, lines, ptr, 1) {
		out = append(out, common.HookComponent(e, file, ctx))
	}
	return out
}

// settingCommandKeys are the settings that hold shell commands (SPEC §4.2.1).
var settingCommandKeys = []string{"apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper", "statusLine", "subagentStatusLine", "fileSuggestion"}

// SettingCommands builds one component per settings command.
func SettingCommands(m map[string]any, file string, lines map[string]int, ctx common.Ctx) []model.Component {
	var out []model.Component
	for _, key := range settingCommandKeys {
		v, ok := m[key]
		if !ok {
			continue
		}
		cmd := common.AsString(v)
		if obj := common.AsMap(v); obj != nil {
			cmd = common.AsString(obj["command"])
		}
		if cmd == "" {
			continue
		}
		line := common.LineOf(lines, "/"+key)
		c := model.Component{
			ID:    model.MakeID(ctx.Agent, ctx.Scope, model.KindSetting, key),
			Agent: ctx.Agent, Agents: []string{ctx.Agent}, Scope: ctx.Scope, Kind: model.KindSetting, Name: key,
			Source: model.Location{File: file, Line: line, Col: 1}, Base: ctx.Base,
			Config: map[string]any{key: v}, Parent: ctx.Parent, Files: []string{},
			Commands: []model.Command{{Origin: model.OriginSetting, Shell: cmd, Where: model.Location{File: file, Line: line, Col: 1}}},
		}
		common.AttachRefs(&c, ctx)
		out = append(out, c)
	}
	return out
}

// MCPFile parses an .mcp.json file.
func MCPFile(path string, ctx common.Ctx) Result {
	var r Result
	data, err := common.ReadFile(path)
	if err != nil {
		r.Warnings = append(r.Warnings, model.Warning{Path: path, Reason: common.Reason(err)})
		return r
	}
	v, lines, err := common.DecodeJSON(data)
	if err != nil {
		r.Warnings = append(r.Warnings, model.Warning{Path: path, Reason: err.Error()})
		return r
	}
	m := common.AsMap(v)
	if servers, ok := m["mcpServers"]; ok {
		r.Components = mcpServers(servers, path, "/mcpServers", lines, ctx)
	} else {
		r.Components = mcpServers(m, path, "", lines, ctx)
	}
	return r
}

func mcpServers(v any, file, ptr string, lines map[string]int, ctx common.Ctx) []model.Component {
	m := common.AsMap(v)
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []model.Component
	for _, name := range names {
		cfg := common.AsMap(m[name])
		if cfg == nil {
			continue
		}
		p := ptr + "/" + common.EscapePointer(name)
		out = append(out, common.MCPServer(name, cfg, file, common.LineOf(lines, p), p, lines, ctx))
	}
	return out
}

func skillsDir(dir string, ctx common.Ctx, e Env) Result {
	var r Result
	if !common.IsDir(dir) {
		return r
	}
	r.Checked = append(r.Checked, Checked{Path: dir, Exists: true})
	entries, err := os.ReadDir(dir)
	if err != nil {
		r.Warnings = append(r.Warnings, model.Warning{Path: dir, Reason: common.Reason(err)})
		return r
	}
	for _, en := range entries {
		sub := filepath.Join(dir, en.Name())
		if !common.IsDir(sub) || common.SkippedDirs[en.Name()] {
			continue
		}
		if common.IsFile(filepath.Join(sub, ".claude-plugin", "plugin.json")) {
			name := pluginName(sub)
			r.Add(Plugin(sub, "plugin/"+name+"@skills-dir", nil, e))
			continue
		}
		if !common.IsFile(filepath.Join(sub, "SKILL.md")) {
			continue
		}
		c, w := common.Skill(sub, ctx)
		r.Components = append(r.Components, c)
		r.Warnings = append(r.Warnings, w...)
	}
	return r
}

func markdownDir(dir, kind string, ctx common.Ctx) Result {
	var r Result
	if !common.IsDir(dir) {
		return r
	}
	r.Checked = append(r.Checked, Checked{Path: dir, Exists: true})
	files, warns := common.MarkdownFiles(dir, ctx.Limits)
	r.Warnings = append(r.Warnings, warns...)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		c, w := common.MarkdownComponent(files[n], kind, n, ctx)
		r.Components = append(r.Components, c)
		r.Warnings = append(r.Warnings, w...)
	}
	return r
}

func (e Env) installedPlugins(enabled map[string]bool) Result {
	var r Result
	root := e.PluginsRoot()
	ipj := filepath.Join(root, "installed_plugins.json")
	if r.Check(ipj) {
		data, err := common.ReadFile(ipj)
		if err != nil {
			r.Warnings = append(r.Warnings, model.Warning{Path: ipj, Reason: common.Reason(err)})
		} else if v, _, err := common.DecodeJSON(data); err != nil {
			r.Warnings = append(r.Warnings, model.Warning{Path: ipj, Reason: err.Error()})
		} else {
			plugins := common.AsMap(common.AsMap(v)["plugins"])
			keys := make([]string, 0, len(plugins))
			for k := range plugins {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, key := range keys {
				records, _ := plugins[key].([]any)
				if rec := common.AsMap(plugins[key]); rec != nil {
					records = []any{rec}
				}
				for _, rv := range records {
					path := common.AsString(common.AsMap(rv)["installPath"])
					if path == "" {
						continue
					}
					if !common.IsDir(path) {
						r.Warnings = append(r.Warnings, model.Warning{Path: path, Reason: "installPath is missing"})
						continue
					}
					if common.Exists(filepath.Join(path, ".orphaned_at")) {
						continue
					}
					var en *bool
					if v, ok := enabled[key]; ok {
						en = &v
					}
					r.Add(Plugin(path, "plugin/"+key, en, e))
				}
			}
		}
	}
	synced := filepath.Join(root, "synced")
	if entries, err := os.ReadDir(synced); err == nil {
		for _, en := range entries {
			p := filepath.Join(synced, en.Name())
			if !common.IsDir(p) || common.Exists(filepath.Join(p, ".orphaned_at")) {
				continue
			}
			r.Add(Plugin(p, "plugin/"+pluginName(p)+"@synced", nil, e))
		}
	}
	for _, d := range strings.Split(e.getenv("CLAUDE_CODE_PLUGIN_DIRS"), ":") {
		if d == "" || !common.IsDir(d) {
			continue
		}
		r.Add(Plugin(d, "plugin/"+pluginName(d)+"@inline", nil, e))
	}
	return r
}
