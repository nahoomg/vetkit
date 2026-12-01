package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/nahoomg/vetkit/internal/discover"
	"github.com/nahoomg/vetkit/internal/discover/common"
	"github.com/nahoomg/vetkit/internal/model"
	"github.com/nahoomg/vetkit/internal/report"
	"github.com/nahoomg/vetkit/internal/sandbox"
)

// envFlags collects repeated --env KEY=VALUE flags.
type envFlags map[string]string

func (e envFlags) String() string { return "" }

func (e envFlags) Set(v string) error {
	k, val, ok := strings.Cut(v, "=")
	if !ok || k == "" {
		return fmt.Errorf("want KEY=VALUE, got %q", v)
	}
	e[k] = val
	return nil
}

// errNoLocalCode is returned for components that don't run code locally.
var errNoLocalCode = errors.New("no local code")

func (a *app) run(args []string) error {
	fs := newFlags("run", a.io.Err)
	root := fs.String("root", "", "re-scan this path to find the component")
	event := fs.String("event", "", "hook event to simulate")
	timeout := fs.Duration("timeout", 0, "time limit (default 20s; 10s for MCP and LSP servers and monitors)")
	envs := envFlags{}
	fs.Var(envs, "env", "KEY=VALUE added to the environment (repeatable)")
	keep := fs.Bool("keep", false, "keep the run directory")
	asJSON := fs.Bool("json", false, "print JSON")
	pos, after, err := parse(fs, args)
	if err != nil {
		return err
	}
	e, err := a.env()
	if err != nil {
		return err
	}
	var spec sandbox.Spec
	var id, label string
	switch {
	case len(after) > 0:
		if len(pos) > 0 {
			return fmt.Errorf("%w: give a component or -- COMMAND, not both", errUsage)
		}
		spec = sandbox.Spec{Argv: after, Workdir: e.cwd}
		if !sandbox.CoversHome(e.project, e.home) {
			spec.ProjectRoot = e.project
		}
		label = strings.Join(after, " ")
	case len(pos) == 1:
		c, plugin, err := a.findComponent(pos[0], *root)
		if err != nil {
			return err
		}
		spec, err = specFor(c, plugin, e, *event)
		if errors.Is(err, errNoLocalCode) {
			_, _ = fmt.Fprintln(a.io.Err, "This hook doesn't run code locally; see vetkit audit for what it sends where.")
			return silentErr{ExitUsage}
		}
		if err != nil {
			return err
		}
		id = c.ID
		label = report.ComponentLabel(c, e.home)
		if plugin != nil {
			label = strings.TrimPrefix(label, report.ComponentLabel(*plugin, e.home)+" → ")
			label += " · " + report.ComponentLabel(*plugin, e.home)
		}
	default:
		return fmt.Errorf("%w: vetkit run needs one COMPONENT, or -- COMMAND", errUsage)
	}
	spec.Home = e.home
	spec.Keep = *keep
	if *timeout > 0 {
		spec.Timeout = *timeout
	}
	if spec.Timeout <= 0 {
		spec.Timeout = 20 * time.Second
	}
	if spec.Env == nil {
		spec.Env = map[string]string{}
	}
	for k, v := range envs {
		spec.Env[k] = v
	}
	rep, err := sandbox.Run(a.ctx, spec)
	if err != nil {
		return err
	}
	rep.Component, rep.Label = id, label
	if *asJSON {
		return report.WriteRunJSON(a.io.Out, rep)
	}
	report.WriteRun(a.io.Out, rep)
	return nil
}

// findComponent matches an ID, or a substring that matches exactly one.
func (a *app) findComponent(query, root string) (model.Component, *model.Component, error) {
	opt := scanOptions{}
	if root != "" {
		opt.paths = []string{root}
	}
	r, err := a.scan(opt, false)
	if err != nil {
		return model.Component{}, nil, err
	}
	byID := map[string]model.Component{}
	for _, c := range r.inv.Components {
		byID[c.ID] = c
	}
	pick := func(c model.Component) (model.Component, *model.Component, error) {
		if c.Parent != "" {
			if p, ok := byID[c.Parent]; ok {
				return c, &p, nil
			}
		}
		return c, nil, nil
	}
	if c, ok := byID[query]; ok {
		return pick(c)
	}
	var matches []model.Component
	for _, c := range r.inv.Components {
		if strings.Contains(c.ID, query) {
			matches = append(matches, c)
		}
	}
	switch len(matches) {
	case 1:
		return pick(matches[0])
	case 0:
		return model.Component{}, nil, fmt.Errorf("%w: no component matches %q; see vetkit ls", errUsage, query)
	}
	ids := sortedIDs(matches)
	_, _ = fmt.Fprintf(a.io.Err, "%q matches %d components:\n", query, len(ids))
	for _, id := range ids {
		_, _ = fmt.Fprintf(a.io.Err, "  %s\n", report.Sanitize(id))
	}
	return model.Component{}, nil, silentErr{ExitUsage}
}

var defaultTimeouts = map[string]time.Duration{model.KindMCP: 10 * time.Second, model.KindLSP: 10 * time.Second, model.KindMonitor: 10 * time.Second}

// specFor decides what a component runs in the sandbox (SPEC §6.10).
func specFor(c model.Component, plugin *model.Component, e env, eventFlag string) (sandbox.Spec, error) {
	spec := sandbox.Spec{Timeout: defaultTimeouts[c.Kind], Env: map[string]string{}}
	root := c.Root
	if plugin != nil {
		spec.PluginRoot = plugin.Root
		spec.PluginID = strings.TrimPrefix(plugin.Scope, "plugin/")
		if root == "" {
			root = plugin.Root
		}
	}
	if root == "" {
		root = c.Base
	}
	spec.Root = root
	projectScoped := c.Scope == "project" || c.Scope == "local"
	if projectScoped {
		spec.ProjectRoot = c.Base
		spec.Workdir = c.Base
	} else {
		spec.Workdir = root
	}
	if spec.Workdir == "" || sandbox.CoversHome(spec.Workdir, e.home) {
		spec.Workdir = e.home
	}
	if spec.ProjectRoot == "" && spec.PluginRoot != "" {
		// Hooks run in the user's project; use the component root as the cwd.
		spec.Workdir = root
	}
	sh := func(cmd string) []string { return []string{"sh", "-c", cmd} }
	switch c.Kind {
	case model.KindHook:
		h := common.AsMap(c.Config["handler"])
		if len(c.Commands) == 0 || c.Commands[0].Origin != model.OriginHook {
			return spec, errNoLocalCode
		}
		_ = h
		cmd := c.Commands[0]
		if len(cmd.Argv) > 0 {
			spec.Argv = cmd.Argv
		} else {
			spec.Argv = sh(cmd.Shell)
		}
		ev := eventFlag
		if ev == "" {
			ev = common.AsString(c.Config["event"])
		}
		spec.Event = sandbox.Event(ev, common.AsString(c.Config["matcher"]), spec.Workdir, sandbox.TranscriptPlaceholder)
	case model.KindSetting:
		spec.Argv = sh(c.Commands[0].Shell)
		if c.Name == "statusLine" {
			status, _ := json.Marshal(map[string]any{
				"session_id": "vetkit-sandbox", "cwd": spec.Workdir,
				"model":     map[string]string{"id": "claude", "display_name": "Claude"},
				"workspace": map[string]string{"current_dir": spec.Workdir, "project_dir": spec.Workdir},
			})
			spec.Stdin = status
		}
	case model.KindMonitor:
		spec.Argv = sh(c.Commands[0].Shell)
	case model.KindMCP, model.KindLSP:
		var cmd *model.Command
		for i := range c.Commands {
			if len(c.Commands[i].Argv) > 0 {
				cmd = &c.Commands[i]
				break
			}
		}
		if cmd == nil {
			return spec, errNoLocalCode
		}
		spec.Argv = cmd.Argv
		spec.ComponentEnv = cmd.Env
	case model.KindBin:
		spec.Argv = []string{c.Source.File, "--help"}
	case model.KindNotify:
		spec.Argv = append(append([]string{}, c.Commands[0].Argv...), `{"type":"agent-turn-complete","turn-id":"vetkit","last-assistant-message":"done"}`)
	case model.KindScript:
		spec.Argv = scriptArgv(c.Source.File)
	case model.KindSkill, model.KindCommand:
		var cmds []model.Command
		for _, o := range []string{model.OriginInject, model.OriginInstructed} {
			for _, cmd := range c.Commands {
				if cmd.Origin == o && cmd.Shell != "" {
					cmds = append(cmds, cmd)
				}
			}
		}
		if len(cmds) == 0 {
			return spec, fmt.Errorf("%w: %s has no commands to run", errUsage, c.ID)
		}
		var b strings.Builder
		for _, cmd := range cmds {
			text := common.SubstituteText(cmd.Shell, common.Ctx{PluginRoot: spec.PluginRoot, BaseDir: c.Root})
			b.WriteString("sh -c " + report.ShellQuote(text) + "\n")
		}
		spec.Argv = sh(b.String())
	default:
		return spec, fmt.Errorf("%w: a %s doesn't run code; run one of its components instead (see vetkit ls)", errUsage, c.Kind)
	}
	return spec, nil
}

func scriptArgv(file string) []string {
	head := common.FileHead(file, 256)
	if len(head) > 2 && head[0] == '#' && head[1] == '!' {
		line := string(head[2:])
		if i := strings.IndexByte(line, '\n'); i >= 0 {
			line = line[:i]
		}
		if f := strings.Fields(line); len(f) > 0 {
			return append(f, file)
		}
	}
	switch common.ScriptLang(file, head) {
	case "python":
		return []string{"python3", file}
	case "js":
		return []string{"node", file}
	}
	return []string{"sh", file}
}

func (a *app) doctor(args []string) error {
	fs := newFlags("doctor", a.io.Err)
	if _, _, err := parse(fs, args); err != nil {
		return err
	}
	st, err := sandbox.Doctor(a.ctx)
	writeDoctor(a, st, err)
	if err != nil {
		return silentErr{ExitEnv}
	}
	return nil
}

func writeDoctor(a *app, st sandbox.Status, err error) {
	w := a.io.Out
	_, _ = fmt.Fprintln(w, "vetkit doctor")
	row := func(name, val, state string) { _, _ = fmt.Fprintf(w, "  %-13s %-16s %s\n", name, val, state) }
	if st.Platform != "linux/amd64" && st.Platform != "linux/arm64" && !strings.HasPrefix(st.Platform, "linux/") {
		row("platform", st.Platform, "not supported")
		_, _ = fmt.Fprintln(w, st.Message)
		return
	}
	row("platform", st.Platform, "ok")
	if st.Bwrap == "" {
		row("bubblewrap", "missing", "failed")
		_, _ = fmt.Fprintln(w, st.Message)
		return
	}
	if err != nil && !st.Namespaces {
		if strings.Contains(st.Message, "too old") {
			row("bubblewrap", st.Bwrap, "too old")
		} else {
			row("bubblewrap", st.Bwrap, "ok")
			row("namespaces", "blocked", "failed")
		}
		_, _ = fmt.Fprintln(w, st.Message)
		return
	}
	row("bubblewrap", st.Bwrap, "ok")
	row("namespaces", "unprivileged", "ok")
	if st.DNS {
		row("dns logging", "available", "ok")
		_, _ = fmt.Fprintln(w, "sandbox: ready")
	} else {
		row("dns logging", "unavailable", "warning")
		_, _ = fmt.Fprintln(w, "sandbox: ready (DNS logging unavailable)")
	}
}

func (a *app) demo(args []string) error {
	if len(args) >= 1 && args[0] == "write" {
		if len(args) != 2 {
			return fmt.Errorf("%w: vetkit demo write DIR", errUsage)
		}
		return demoWrite(args[1])
	}
	if len(args) >= 1 && args[0] == "step" {
		if len(args) != 3 || args[1] != "add-hook" {
			return fmt.Errorf("%w: vetkit demo step add-hook DIR", errUsage)
		}
		return demoAddHook(args[2])
	}
	fs := newFlags("demo", a.io.Err)
	keep := fs.Bool("keep", false, "keep the fixture directory")
	noRun := fs.Bool("no-run", false, "skip the sandbox run")
	if _, _, err := parse(fs, args); err != nil {
		return err
	}
	return a.playDemo(*keep, *noRun)
}

func findHook(inv discover.Inventory) (model.Component, *model.Component, bool) {
	byID := map[string]model.Component{}
	for _, c := range inv.Components {
		byID[c.ID] = c
	}
	var hooks []model.Component
	for _, c := range inv.Components {
		if c.Kind == model.KindHook {
			hooks = append(hooks, c)
		}
	}
	sort.Slice(hooks, func(i, j int) bool { return hooks[i].ID < hooks[j].ID })
	if len(hooks) == 0 {
		return model.Component{}, nil, false
	}
	if p, ok := byID[hooks[0].Parent]; ok {
		return hooks[0], &p, true
	}
	return hooks[0], nil, true
}

var _ = filepath.Join
