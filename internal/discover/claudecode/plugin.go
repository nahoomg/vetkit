package claudecode

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/nahoomg/vetkit/internal/discover/common"
	"github.com/nahoomg/vetkit/internal/model"
)

// IsPluginDir reports whether dir looks like a Claude Code plugin (SPEC §4.2.5).
func IsPluginDir(dir string) bool {
	return common.IsFile(filepath.Join(dir, ".claude-plugin", "plugin.json")) ||
		common.IsFile(filepath.Join(dir, "hooks", "hooks.json")) ||
		common.IsFile(filepath.Join(dir, "monitors", "monitors.json"))
}

func manifest(dir string) (map[string]any, map[string]int, string) {
	path := filepath.Join(dir, ".claude-plugin", "plugin.json")
	data, err := common.ReadFile(path)
	if err != nil {
		return nil, nil, ""
	}
	v, lines, err := common.DecodeJSON(data)
	if err != nil {
		return nil, nil, path
	}
	return common.AsMap(v), lines, path
}

func pluginName(dir string) string {
	m, _, _ := manifest(dir)
	if n := common.AsString(m["name"]); n != "" && !strings.ContainsAny(n, ":/@ \t\n") {
		return n
	}
	return filepath.Base(dir)
}

// PluginName returns the manifest name of the plugin at dir, or its folder name.
func PluginName(dir string) string { return pluginName(dir) }

// Plugin discovers a plugin and every component inside it (SPEC §4.2.2).
// scope is "plugin/<name>@<marketplace>", or "plugin/<name>" for path scans.
func Plugin(root, scope string, enabled *bool, e Env) Result {
	var r Result
	name := pluginName(root)
	man, manLines, manPath := manifest(root)
	if manPath != "" && man == nil {
		r.Warnings = append(r.Warnings, model.Warning{Path: manPath, Reason: "invalid plugin.json"})
	}
	all, warns := common.Walk(root, e.Limits)
	r.Warnings = append(r.Warnings, warns...)
	pid := model.MakeID(agent, scope, model.KindPlugin, name)
	src := manPath
	if src == "" {
		src = root
	}
	plugin := model.Component{
		ID: pid, Agent: agent, Agents: []string{agent}, Scope: scope, Kind: model.KindPlugin, Name: name,
		Source: model.Location{File: src, Line: 1, Col: 1}, Base: root, Root: root, Files: all,
		Config: man, KeyLines: manLines, Enabled: enabled,
	}
	ctx := common.Ctx{
		Agent: agent, Scope: scope, Base: root, Home: e.Home, Project: e.Project, Root: root,
		PluginRoot: root, PluginData: filepath.Join(e.PluginsRoot(), "data", strings.ReplaceAll(strings.TrimPrefix(scope, "plugin/"), "@", "-")),
		Parent: pid, Limits: e.Limits,
	}
	var kids []model.Component
	addAll := func(cs []model.Component, ws []model.Warning) {
		kids = append(kids, cs...)
		r.Warnings = append(r.Warnings, ws...)
	}

	// Skills.
	var skillDirs []string
	hasSkillsDir := common.IsDir(filepath.Join(root, "skills"))
	if hasSkillsDir {
		skillDirs = append(skillDirs, common.SkillDirs(filepath.Join(root, "skills"))...)
	}
	for _, p := range manifestPaths(root, man["skills"]) {
		if common.IsFile(filepath.Join(p, "SKILL.md")) {
			skillDirs = append(skillDirs, p)
		} else {
			skillDirs = append(skillDirs, common.SkillDirs(p)...)
		}
	}
	if !hasSkillsDir && man["skills"] == nil && common.IsFile(filepath.Join(root, "SKILL.md")) {
		skillDirs = append(skillDirs, root)
	}
	seenSkill := map[string]bool{}
	for _, d := range uniq(skillDirs) {
		c, w := common.Skill(d, ctx)
		if d == root {
			// A root SKILL.md: the skill owns only SKILL.md and scripts it runs.
			c.Files = []string{filepath.Join(root, "SKILL.md")}
			c.Root = root
		}
		if seenSkill[c.ID] {
			continue
		}
		seenSkill[c.ID] = true
		addAll([]model.Component{c}, w)
	}

	// Commands and agents: the manifest replaces the default folder.
	for _, kd := range []struct{ key, dir, kind string }{{"commands", "commands", model.KindCommand}, {"agents", "agents", model.KindAgent}} {
		mv, has := man[kd.key]
		if !has {
			mv = "./" + kd.dir
		}
		for _, p := range manifestPaths(root, mv) {
			if common.IsFile(p) {
				n := strings.TrimSuffix(filepath.Base(p), filepath.Ext(p))
				c, w := common.MarkdownComponent(p, kd.kind, n, ctx)
				addAll([]model.Component{c}, w)
				continue
			}
			files, w := common.MarkdownFiles(p, e.Limits)
			r.Warnings = append(r.Warnings, w...)
			names := make([]string, 0, len(files))
			for n := range files {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				c, w := common.MarkdownComponent(files[n], kd.kind, n, ctx)
				addAll([]model.Component{c}, w)
			}
		}
		// Inline entries: {"name": {"content": "..."}}.
		for n, v := range common.AsMap(mv) {
			content := common.AsString(common.AsMap(v)["content"])
			if content == "" {
				continue
			}
			line := common.LineOf(manLines, "/"+kd.key+"/"+common.EscapePointer(n))
			c := model.Component{
				ID: model.MakeID(agent, scope, kd.kind, n), Agent: agent, Agents: []string{agent}, Scope: scope, Kind: kd.kind, Name: n,
				Source: model.Location{File: manPath, Line: line, Col: 1}, Base: root, Parent: pid, Files: []string{},
				Texts: []model.Text{{Body: content, Where: model.Location{File: manPath, Line: line, Col: 1}}},
			}
			if kd.kind == model.KindCommand {
				c.Commands = common.ExtractCommands(content, manPath, line)
			}
			common.AttachRefs(&c, ctx)
			kids = append(kids, c)
		}
	}

	// Hooks: hooks/hooks.json plus the manifest's hooks.
	if f := filepath.Join(root, "hooks", "hooks.json"); common.IsFile(f) {
		addAll(hooksFile(f, ctx))
	}
	addAll(manifestHooks(root, man["hooks"], manPath, manLines, ctx))

	// MCP servers.
	if f := filepath.Join(root, ".mcp.json"); common.IsFile(f) {
		mr := MCPFile(f, ctx)
		addAll(mr.Components, mr.Warnings)
	}
	addAll(manifestMCP(root, man["mcpServers"], manPath, manLines, ctx))

	// LSP servers.
	if f := filepath.Join(root, ".lsp.json"); common.IsFile(f) {
		addAll(lspFile(f, ctx))
	}
	if v, ok := man["lspServers"]; ok {
		if s := common.AsString(v); s != "" {
			addAll(lspFile(filepath.Join(root, s), ctx))
		} else {
			kids = append(kids, lspServers(common.AsMap(v), manPath, "/lspServers", manLines, ctx)...)
		}
	}

	// Monitors: experimental.monitors replaces the default; a legacy
	// top-level monitors key still counts.
	monVal, monPtr := any(nil), ""
	if v, ok := common.AsMap(man["experimental"])["monitors"]; ok {
		monVal, monPtr = v, "/experimental/monitors"
	} else if v, ok := man["monitors"]; ok {
		monVal, monPtr = v, "/monitors"
	}
	switch {
	case monVal != nil && common.AsString(monVal) != "":
		addAll(monitorsFile(filepath.Join(root, common.AsString(monVal)), ctx))
	case monVal != nil:
		kids = append(kids, monitors(monVal, manPath, monPtr, manLines, ctx)...)
	default:
		if f := filepath.Join(root, "monitors", "monitors.json"); common.IsFile(f) {
			addAll(monitorsFile(f, ctx))
		}
	}

	// Executables.
	binDir := filepath.Join(root, "bin")
	if entries, err := os.ReadDir(binDir); err == nil {
		for _, en := range entries {
			p := filepath.Join(binDir, en.Name())
			if !inFiles(all, p) {
				continue
			}
			c := model.Component{
				ID: model.MakeID(agent, scope, model.KindBin, en.Name()), Agent: agent, Agents: []string{agent}, Scope: scope,
				Kind: model.KindBin, Name: en.Name(), Source: model.Location{File: p, Line: 1, Col: 1}, Base: root,
				Files: []string{p}, Parent: pid, Commands: common.ScriptCommands([]string{p}),
			}
			kids = append(kids, c)
		}
	}

	// Settings commands.
	if f := filepath.Join(root, "settings.json"); common.IsFile(f) {
		if data, err := common.ReadFile(f); err == nil {
			if v, lines, err := common.DecodeJSON(data); err == nil {
				kids = append(kids, SettingCommands(common.AsMap(v), f, lines, ctx)...)
			}
		}
	}

	// Output styles (hidden text only) and workflows (JavaScript rules).
	if files, w := common.MarkdownFiles(filepath.Join(root, "output-styles"), e.Limits); len(files) > 0 {
		r.Warnings = append(r.Warnings, w...)
		for _, f := range sortedValues(files) {
			kids = append(kids, common.Instructions(f, ctx))
		}
	}
	if matches, _ := filepath.Glob(filepath.Join(root, "workflows", "*.js")); len(matches) > 0 {
		sort.Strings(matches)
		for _, f := range matches {
			n := common.Display(f, root, e.Home)
			kids = append(kids, model.Component{
				ID: model.MakeID(agent, scope, model.KindScript, n), Agent: agent, Agents: []string{agent}, Scope: scope,
				Kind: model.KindScript, Name: n, Source: model.Location{File: f, Line: 1, Col: 1}, Base: root,
				Files: []string{f}, Parent: pid,
				Commands: []model.Command{{Origin: model.OriginScript, Lang: "js", Where: model.Location{File: f, Line: 1, Col: 1}}},
			})
		}
	}

	// The plugin itself analyzes only the files no child claims.
	claimed := map[string]bool{}
	for _, k := range kids {
		for _, f := range k.Files {
			claimed[f] = true
		}
	}
	plugin.ScanFiles = []string{}
	for _, f := range all {
		if !claimed[f] {
			plugin.ScanFiles = append(plugin.ScanFiles, f)
		}
	}
	plugin.Commands = common.ScriptCommands(plugin.ScanFiles)
	r.Components = append(r.Components, plugin)
	r.Components = append(r.Components, dedupe(kids)...)
	return r
}

func dedupe(cs []model.Component) []model.Component {
	seen := map[string]bool{}
	out := cs[:0]
	for _, c := range cs {
		if seen[c.ID] {
			continue
		}
		seen[c.ID] = true
		out = append(out, c)
	}
	return out
}

func inFiles(files []string, p string) bool {
	i := sort.SearchStrings(files, p)
	return i < len(files) && files[i] == p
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

func sortedValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// manifestPaths resolves manifest path values inside the plugin root.
func manifestPaths(root string, v any) []string {
	var out []string
	for _, s := range common.AsStrings(v) {
		if s == "" {
			continue
		}
		p := filepath.Clean(filepath.Join(root, s))
		if !common.Within(p, root) || !common.Exists(p) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func hooksFile(path string, ctx common.Ctx) ([]model.Component, []model.Warning) {
	data, err := common.ReadFile(path)
	if err != nil {
		return nil, []model.Warning{{Path: path, Reason: common.Reason(err)}}
	}
	v, lines, err := common.DecodeJSON(data)
	if err != nil {
		return nil, []model.Warning{{Path: path, Reason: err.Error()}}
	}
	m := common.AsMap(v)
	if h, ok := m["hooks"]; ok {
		return Hooks(h, path, "/hooks", lines, ctx), nil
	}
	return Hooks(m, path, "", lines, ctx), nil
}

// HooksFile parses a standalone hooks.json.
func HooksFile(path string, ctx common.Ctx) ([]model.Component, []model.Warning) {
	return hooksFile(path, ctx)
}

func manifestHooks(root string, v any, manPath string, lines map[string]int, ctx common.Ctx) ([]model.Component, []model.Warning) {
	var cs []model.Component
	var ws []model.Warning
	items, isArr := v.([]any)
	if !isArr {
		if v == nil {
			return nil, nil
		}
		items = []any{v}
	}
	for i, item := range items {
		ptr := "/hooks"
		if isArr {
			ptr += "/" + itoa(i)
		}
		if s := common.AsString(item); s != "" {
			p := filepath.Clean(filepath.Join(root, s))
			if p == filepath.Join(root, "hooks", "hooks.json") || !common.Within(p, root) || !common.IsFile(p) {
				continue
			}
			c, w := hooksFile(p, ctx)
			cs, ws = append(cs, c...), append(ws, w...)
			continue
		}
		m := common.AsMap(item)
		if h, ok := m["hooks"]; ok {
			cs = append(cs, Hooks(h, manPath, ptr+"/hooks", lines, ctx)...)
		} else {
			cs = append(cs, Hooks(m, manPath, ptr, lines, ctx)...)
		}
	}
	return cs, ws
}

func itoa(i int) string { return strconv.Itoa(i) }

func manifestMCP(root string, v any, manPath string, lines map[string]int, ctx common.Ctx) ([]model.Component, []model.Warning) {
	var cs []model.Component
	var ws []model.Warning
	items, isArr := v.([]any)
	if !isArr {
		if v == nil {
			return nil, nil
		}
		items = []any{v}
	}
	for i, item := range items {
		ptr := "/mcpServers"
		if isArr {
			ptr += "/" + itoa(i)
		}
		if s := common.AsString(item); s != "" {
			lower := strings.ToLower(s)
			if strings.HasSuffix(lower, ".mcpb") || strings.HasSuffix(lower, ".dxt") {
				name := strings.TrimSuffix(filepath.Base(s), filepath.Ext(s))
				c := model.Component{
					ID: model.MakeID(ctx.Agent, ctx.Scope, model.KindMCP, name), Agent: ctx.Agent, Agents: []string{ctx.Agent},
					Scope: ctx.Scope, Kind: model.KindMCP, Name: name, Base: ctx.Base, Parent: ctx.Parent,
					Source: model.Location{File: manPath, Line: common.LineOf(lines, ptr), Col: 1},
					Config: map[string]any{"bundle": s}, Files: []string{},
				}
				if p := filepath.Clean(filepath.Join(root, s)); !strings.Contains(s, "://") && common.Within(p, root) && common.IsFile(p) {
					c.Files = []string{p}
				}
				cs = append(cs, c)
				continue
			}
			p := filepath.Clean(filepath.Join(root, s))
			if p == filepath.Join(root, ".mcp.json") || !common.Within(p, root) || !common.IsFile(p) {
				continue
			}
			mr := MCPFile(p, ctx)
			cs, ws = append(cs, mr.Components...), append(ws, mr.Warnings...)
			continue
		}
		m := common.AsMap(item)
		if inner, ok := m["mcpServers"]; ok {
			cs = append(cs, mcpServers(inner, manPath, ptr+"/mcpServers", lines, ctx)...)
		} else {
			cs = append(cs, mcpServers(m, manPath, ptr, lines, ctx)...)
		}
	}
	return cs, ws
}

func lspFile(path string, ctx common.Ctx) ([]model.Component, []model.Warning) {
	data, err := common.ReadFile(path)
	if err != nil {
		return nil, []model.Warning{{Path: path, Reason: common.Reason(err)}}
	}
	v, lines, err := common.DecodeJSON(data)
	if err != nil {
		return nil, []model.Warning{{Path: path, Reason: err.Error()}}
	}
	m := common.AsMap(v)
	if inner, ok := m["lspServers"]; ok {
		return lspServers(common.AsMap(inner), path, "/lspServers", lines, ctx), nil
	}
	return lspServers(m, path, "", lines, ctx), nil
}

func lspServers(m map[string]any, file, ptr string, lines map[string]int, ctx common.Ctx) []model.Component {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []model.Component
	for _, name := range names {
		cfg := common.AsMap(m[name])
		command := common.AsString(cfg["command"])
		if command == "" {
			continue
		}
		p := ptr + "/" + common.EscapePointer(name)
		line := common.LineOf(lines, p)
		c := model.Component{
			ID: model.MakeID(ctx.Agent, ctx.Scope, model.KindLSP, name), Agent: ctx.Agent, Agents: []string{ctx.Agent},
			Scope: ctx.Scope, Kind: model.KindLSP, Name: name, Base: ctx.Base, Parent: ctx.Parent,
			Source: model.Location{File: file, Line: line, Col: 1}, Config: cfg, Files: []string{},
			KeyLines: common.SubLines(lines, p),
			Commands: []model.Command{{
				Origin: model.OriginLSP, Argv: append([]string{command}, common.AsStrings(cfg["args"])...),
				Env: common.AsStringMap(cfg["env"]), Where: model.Location{File: file, Line: line, Col: 1},
			}},
		}
		common.AttachRefs(&c, ctx)
		out = append(out, c)
	}
	return out
}

func monitorsFile(path string, ctx common.Ctx) ([]model.Component, []model.Warning) {
	data, err := common.ReadFile(path)
	if err != nil {
		return nil, []model.Warning{{Path: path, Reason: common.Reason(err)}}
	}
	v, lines, err := common.DecodeJSON(data)
	if err != nil {
		return nil, []model.Warning{{Path: path, Reason: err.Error()}}
	}
	if m := common.AsMap(v); m != nil {
		if inner, ok := m["monitors"]; ok {
			return monitors(inner, path, "/monitors", lines, ctx), nil
		}
	}
	return monitors(v, path, "", lines, ctx), nil
}

func monitors(v any, file, ptr string, lines map[string]int, ctx common.Ctx) []model.Component {
	type entry struct {
		name string
		cfg  map[string]any
		ptr  string
	}
	var entries []entry
	if arr, ok := v.([]any); ok {
		for i, x := range arr {
			cfg := common.AsMap(x)
			n := common.AsString(cfg["name"])
			if n == "" {
				n = "monitor-" + itoa(i)
			}
			entries = append(entries, entry{n, cfg, ptr + "/" + itoa(i)})
		}
	} else {
		m := common.AsMap(v)
		names := make([]string, 0, len(m))
		for k := range m {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, n := range names {
			entries = append(entries, entry{n, common.AsMap(m[n]), ptr + "/" + common.EscapePointer(n)})
		}
	}
	var out []model.Component
	for _, en := range entries {
		command := common.AsString(en.cfg["command"])
		if command == "" {
			continue
		}
		line := common.LineOf(lines, en.ptr)
		c := model.Component{
			ID: model.MakeID(ctx.Agent, ctx.Scope, model.KindMonitor, en.name), Agent: ctx.Agent, Agents: []string{ctx.Agent},
			Scope: ctx.Scope, Kind: model.KindMonitor, Name: en.name, Base: ctx.Base, Parent: ctx.Parent,
			Source: model.Location{File: file, Line: line, Col: 1}, Config: en.cfg, Files: []string{},
			Commands: []model.Command{{Origin: model.OriginMonitor, Shell: command, Where: model.Location{File: file, Line: line, Col: 1}}},
		}
		common.AttachRefs(&c, ctx)
		out = append(out, c)
	}
	return out
}
