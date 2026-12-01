package common

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/nahoomg/vetkit/internal/model"
)

// Skill builds the component for a skill folder: SKILL.md plus every file in
// the folder.
func Skill(dir string, ctx Ctx) (model.Component, []model.Warning) {
	skillMD := filepath.Join(dir, "SKILL.md")
	files, warns := Walk(dir, ctx.Limits)
	ctx.Root = dir
	if ctx.BaseDir == "" {
		ctx.BaseDir = dir
	}
	c := model.Component{
		Agent: ctx.Agent, Agents: []string{ctx.Agent}, Scope: ctx.Scope, Kind: model.KindSkill,
		Name:   filepath.Base(dir),
		Source: model.Location{File: skillMD, Line: 1, Col: 1},
		Base:   ctx.Base, Root: dir, Files: files, Parent: ctx.Parent,
	}
	data, err := ReadFile(skillMD)
	if err != nil {
		warns = append(warns, model.Warning{Path: skillMD, Reason: reason(err)})
	} else {
		fm, err := ParseFrontmatter(string(data))
		if err != nil {
			warns = append(warns, model.Warning{Path: skillMD, Reason: err.Error()})
		}
		if n := AsString(fm.Fields["name"]); n != "" && safeName(n) {
			c.Name = n
		}
		c.Config = fm.Fields
		c.KeyLines = map[string]int{}
		for k := range fm.Fields {
			c.KeyLines["/"+k] = fm.KeyLine(k)
		}
		c.Commands = append(c.Commands, frontmatterHookCommands(fm, skillMD)...)
		c.Commands = append(c.Commands, ExtractCommands(fm.Body, skillMD, fm.BodyLine)...)
	}
	c.Commands = append(c.Commands, ScriptCommands(files)...)
	c.ID = model.MakeID(ctx.Agent, ctx.Scope, model.KindSkill, c.Name)
	AttachRefs(&c, ctx)
	return c, warns
}

// MarkdownComponent builds a command or subagent component from one
// Markdown file. Commands get inject and instructed commands; both get
// frontmatter hooks.
func MarkdownComponent(file, kind, name string, ctx Ctx) (model.Component, []model.Warning) {
	c := model.Component{
		Agent: ctx.Agent, Agents: []string{ctx.Agent}, Scope: ctx.Scope, Kind: kind, Name: name,
		ID:     model.MakeID(ctx.Agent, ctx.Scope, kind, name),
		Source: model.Location{File: file, Line: 1, Col: 1},
		Base:   ctx.Base, Files: []string{file}, Parent: ctx.Parent,
	}
	data, err := ReadFile(file)
	if err != nil {
		return c, []model.Warning{{Path: file, Reason: reason(err)}}
	}
	var warns []model.Warning
	fm, err := ParseFrontmatter(string(data))
	if err != nil {
		warns = append(warns, model.Warning{Path: file, Reason: err.Error()})
	}
	c.Config = fm.Fields
	c.KeyLines = map[string]int{}
	for k := range fm.Fields {
		c.KeyLines["/"+k] = fm.KeyLine(k)
	}
	c.Commands = append(c.Commands, frontmatterHookCommands(fm, file)...)
	if kind == model.KindCommand {
		c.Commands = append(c.Commands, ExtractCommands(fm.Body, file, fm.BodyLine)...)
	}
	AttachRefs(&c, ctx)
	return c, warns
}

func frontmatterHookCommands(fm Frontmatter, file string) []model.Command {
	hooks, ok := fm.Fields["hooks"]
	if !ok {
		return nil
	}
	var out []model.Command
	for _, e := range HookEntries(hooks, nil, "", fm.KeyLine("hooks")) {
		if cmd, ok := HandlerCommand(e, model.OriginFrontmatterHook, file); ok {
			out = append(out, cmd)
		}
	}
	return out
}

// Instructions builds an instruction-file component (hidden-text rules only).
func Instructions(file string, ctx Ctx) model.Component {
	name := Display(file, ctx.Base, ctx.Home)
	return model.Component{
		ID:    model.MakeID(ctx.Agent, ctx.Scope, model.KindInstructions, name),
		Agent: ctx.Agent, Agents: []string{ctx.Agent}, Scope: ctx.Scope, Kind: model.KindInstructions, Name: name,
		Source: model.Location{File: file, Line: 1, Col: 1},
		Base:   ctx.Base, Files: []string{file}, Parent: ctx.Parent,
	}
}

// MarkdownFiles lists the .md files under dir, recursively, with their names
// relative to dir (without the extension, nested parts joined by ':').
func MarkdownFiles(dir string, lim Limits) (map[string]string, []model.Warning) {
	files, warns := Walk(dir, lim)
	out := map[string]string{}
	for _, f := range files {
		if !strings.EqualFold(filepath.Ext(f), ".md") {
			continue
		}
		rel, _ := filepath.Rel(dir, f)
		name := strings.TrimSuffix(filepath.ToSlash(rel), filepath.Ext(rel))
		out[strings.ReplaceAll(name, "/", ":")] = f
	}
	return out, warns
}

// SkillDirs lists the immediate subdirectories of dir that hold a SKILL.md.
func SkillDirs(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if SkippedDirs[e.Name()] || !IsDir(p) {
			continue
		}
		if real, err := filepath.EvalSymlinks(p); err != nil || !Within(real, mustReal(dir)) {
			continue
		}
		if IsFile(filepath.Join(p, "SKILL.md")) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func mustReal(p string) string {
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		return p
	}
	return r
}

// MCPServer builds an MCP server component from its config entry.
func MCPServer(name string, cfg map[string]any, file string, line int, ptr string, lines map[string]int, ctx Ctx) model.Component {
	c := model.Component{
		ID:    model.MakeID(ctx.Agent, ctx.Scope, model.KindMCP, name),
		Agent: ctx.Agent, Agents: []string{ctx.Agent}, Scope: ctx.Scope, Kind: model.KindMCP, Name: name,
		Source: model.Location{File: file, Line: line, Col: 1},
		Base:   ctx.Base, Config: cfg, Parent: ctx.Parent, Files: []string{},
		KeyLines: subLines(lines, ptr),
	}
	where := c.Source
	if command := AsString(cfg["command"]); command != "" {
		argv := append([]string{command}, AsStrings(cfg["args"])...)
		c.Commands = append(c.Commands, model.Command{Origin: model.OriginMCP, Argv: argv, Env: AsStringMap(cfg["env"]), Where: where})
		files := ArgFiles(argv[1:], ctx)
		for _, f := range files {
			c.Files = append(c.Files, f)
			if lang := ScriptLang(f, FileHead(f, 256)); lang != "" {
				c.Commands = append(c.Commands, model.Command{Origin: model.OriginScript, Lang: lang, Where: model.Location{File: f, Line: 1, Col: 1}})
			}
		}
	}
	if h := AsString(cfg["headersHelper"]); h != "" {
		c.Commands = append(c.Commands, model.Command{Origin: model.OriginMCPHeaders, Shell: h, Where: where})
	}
	AttachRefs(&c, ctx)
	return c
}

// subLines returns the line map below ptr, re-keyed relative to it.
func subLines(lines map[string]int, ptr string) map[string]int {
	if lines == nil {
		return nil
	}
	out := map[string]int{}
	for k, v := range lines {
		if k == ptr {
			out[""] = v
		} else if strings.HasPrefix(k, ptr+"/") {
			out[k[len(ptr):]] = v
		}
	}
	return out
}

// SubLines is the exported form of subLines.
func SubLines(lines map[string]int, ptr string) map[string]int { return subLines(lines, ptr) }

func safeName(n string) bool {
	return n != "" && !strings.ContainsAny(n, ":/\\\n\r\t") && len(n) <= 128
}

func reason(err error) string {
	if os.IsNotExist(err) {
		return "missing"
	}
	if os.IsPermission(err) {
		return "permission denied"
	}
	if strings.Contains(err.Error(), ErrTooLarge.Error()) {
		return "larger than 5 MiB; skipped"
	}
	return fmt.Sprintf("unreadable: %v", err)
}

// Reason formats a read error as a short warning reason.
func Reason(err error) string { return reason(err) }

// SortComponents sorts by ID.
func SortComponents(cs []model.Component) {
	sort.SliceStable(cs, func(i, j int) bool { return cs[i].ID < cs[j].ID })
}

// Result is what an adapter found.
type Result struct {
	Components []model.Component
	Warnings   []model.Warning
	Checked    []Checked
}

// Checked is a location discovery looked at.
type Checked struct {
	Path   string
	Exists bool
}

// Add appends another result.
func (r *Result) Add(o Result) {
	r.Components = append(r.Components, o.Components...)
	r.Warnings = append(r.Warnings, o.Warnings...)
	r.Checked = append(r.Checked, o.Checked...)
}

// Check records whether p exists, and returns it.
func (r *Result) Check(p string) bool {
	ok := Exists(p)
	r.Checked = append(r.Checked, Checked{Path: p, Exists: ok})
	return ok
}
