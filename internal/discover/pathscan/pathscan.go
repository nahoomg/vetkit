// Package pathscan detects what a path given to `vetkit audit PATH` holds
// (SPEC §4.2.5) and discovers it.
package pathscan

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/nahoomg/vetkit/internal/discover/claudecode"
	"github.com/nahoomg/vetkit/internal/discover/codex"
	"github.com/nahoomg/vetkit/internal/discover/common"
	"github.com/nahoomg/vetkit/internal/model"
)

// Kind is what a path was detected as.
type Kind string

// Detected kinds, in match order.
const (
	KindPlugin     Kind = "plugin"
	KindSkill      Kind = "skill"
	KindSkills     Kind = "skills"
	KindProject    Kind = "project"
	KindSourceFile Kind = "source"
	KindLoose      Kind = "loose"
	KindMissing    Kind = "missing"
)

// Env describes the environment.
type Env struct {
	Home   string
	Getenv func(string) string
	Limits common.Limits
}

var sourceFiles = map[string]bool{
	"SKILL.md": true, "settings.json": true, "settings.local.json": true, "hooks.json": true,
	".mcp.json": true, "config.toml": true, "CLAUDE.md": true, "AGENTS.md": true,
}

// Detect classifies a path. The first match wins.
func Detect(path string) Kind {
	info, err := os.Stat(path)
	if err != nil {
		return KindMissing
	}
	if !info.IsDir() {
		if sourceFiles[filepath.Base(path)] {
			return KindSourceFile
		}
		return KindLoose
	}
	switch {
	case claudecode.IsPluginDir(path):
		return KindPlugin
	case common.IsFile(filepath.Join(path, "SKILL.md")):
		return KindSkill
	case len(common.SkillDirs(path)) > 0:
		return KindSkills
	}
	for _, m := range []string{".claude", ".mcp.json", ".codex", ".agents"} {
		if common.Exists(filepath.Join(path, m)) {
			return KindProject
		}
	}
	return KindLoose
}

// Scan discovers the components at path.
func Scan(path string, e Env) (common.Result, Kind) {
	var r common.Result
	abs, err := filepath.Abs(path)
	if err != nil {
		r.Warnings = append(r.Warnings, model.Warning{Path: path, Reason: "unreadable"})
		return r, KindMissing
	}
	path = abs
	kind := Detect(path)
	ctx := common.Ctx{Agent: model.AgentGeneric, Scope: "path", Base: path, Home: e.Home, Limits: e.Limits}
	switch kind {
	case KindMissing:
		r.Warnings = append(r.Warnings, model.Warning{Path: path, Reason: "missing or unreadable"})
	case KindPlugin:
		cenv := claudecode.Env{Home: e.Home, Getenv: e.Getenv, Limits: e.Limits}
		r.Add(claudecode.Plugin(path, "plugin/"+claudecode.PluginName(path), nil, cenv))
	case KindSkill:
		c, w := common.Skill(path, ctx)
		r.Components, r.Warnings = append(r.Components, c), w
	case KindSkills:
		for _, d := range common.SkillDirs(path) {
			c, w := common.Skill(d, ctx)
			r.Components = append(r.Components, c)
			r.Warnings = append(r.Warnings, w...)
		}
	case KindProject:
		r.Add(claudecode.Project(claudecode.Env{Home: e.Home, Project: path, Cwd: path, Getenv: e.Getenv, Limits: e.Limits}))
		r.Add(codex.Project(codex.Env{Home: e.Home, Project: path, Cwd: path, Getenv: e.Getenv, Limits: e.Limits}))
	case KindSourceFile:
		r.Add(sourceFile(path, e))
	case KindLoose:
		r.Add(loose(path, e))
	}
	return r, kind
}

func sourceFile(path string, e Env) common.Result {
	var r common.Result
	dir := filepath.Dir(path)
	ctx := common.Ctx{Agent: model.AgentClaudeCode, Scope: "path", Base: dir, Home: e.Home, Project: dir, Limits: e.Limits}
	switch filepath.Base(path) {
	case "SKILL.md":
		gctx := ctx
		gctx.Agent, gctx.Project = model.AgentGeneric, ""
		c, w := common.Skill(dir, gctx)
		c.Files = []string{path}
		var cmds []model.Command
		for _, cmd := range c.Commands {
			if cmd.Where.File == path {
				cmds = append(cmds, cmd)
			}
		}
		c.Commands = cmds
		r.Components, r.Warnings = []model.Component{c}, w
	case "settings.json", "settings.local.json":
		sr, _ := claudecode.Settings(path, ctx)
		r.Add(sr)
	case "hooks.json":
		cs, ws := claudecode.HooksFile(path, ctx)
		r.Components, r.Warnings = cs, ws
	case ".mcp.json":
		r.Add(claudecode.MCPFile(path, ctx))
	case "config.toml":
		cctx := ctx
		cctx.Agent = model.AgentCodex
		r.Add(codex.ConfigTOML(path, cctx))
	case "CLAUDE.md", "AGENTS.md":
		ictx := ctx
		if filepath.Base(path) == "AGENTS.md" {
			ictx.Agent = model.AgentCodex
		}
		r.Components = []model.Component{common.Instructions(path, ictx)}
	}
	return r
}

var textExts = map[string]bool{".md": true, ".markdown": true, ".mdc": true, ".txt": true}

func loose(path string, e Env) common.Result {
	var r common.Result
	base := path
	if !common.IsDir(path) {
		base = filepath.Dir(path)
	}
	ctx := common.Ctx{Agent: model.AgentGeneric, Scope: "path", Base: base, Home: e.Home, Project: base, Root: base, Limits: e.Limits}
	files, warns := common.Walk(path, e.Limits)
	r.Warnings = warns
	for _, f := range files {
		name := common.Display(f, base, e.Home)
		if lang := common.ScriptLang(f, common.FileHead(f, 256)); lang != "" {
			c := model.Component{
				ID: model.MakeID(ctx.Agent, ctx.Scope, model.KindScript, name), Agent: ctx.Agent, Agents: []string{ctx.Agent},
				Scope: ctx.Scope, Kind: model.KindScript, Name: name, Base: base, Root: base,
				Source: model.Location{File: f, Line: 1, Col: 1}, Files: []string{f},
				Commands: []model.Command{{Origin: model.OriginScript, Lang: lang, Where: model.Location{File: f, Line: 1, Col: 1}}},
			}
			common.AttachRefs(&c, ctx)
			r.Components = append(r.Components, c)
			continue
		}
		if textExts[strings.ToLower(filepath.Ext(f))] {
			r.Components = append(r.Components, common.Instructions(f, ctx))
		}
	}
	return r
}
