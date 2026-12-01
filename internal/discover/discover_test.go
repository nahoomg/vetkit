package discover_test

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/nahoomg/vetkit/internal/discover"
	"github.com/nahoomg/vetkit/internal/discover/common"
	"github.com/nahoomg/vetkit/internal/discover/pathscan"
	"github.com/nahoomg/vetkit/internal/model"
	"github.com/nahoomg/vetkit/internal/testutil"
)

func run(t *testing.T, opt discover.Options) discover.Inventory {
	t.Helper()
	if opt.Getenv == nil {
		opt.Getenv = func(string) string { return "" }
	}
	if opt.ManagedDir == "" {
		opt.ManagedDir = filepath.Join(opt.Home, "no-managed")
		opt.CodexManagedDir = filepath.Join(opt.Home, "no-codex-managed")
	}
	inv, _, err := discover.Discover(context.Background(), opt)
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

func kinds(cs []model.Component) map[string]int {
	m := map[string]int{}
	for _, c := range cs {
		m[c.Kind]++
	}
	return m
}

func find(t *testing.T, cs []model.Component, pred func(model.Component) bool) model.Component {
	t.Helper()
	for _, c := range cs {
		if pred(c) {
			return c
		}
	}
	t.Fatalf("component not found among %d", len(cs))
	return model.Component{}
}

func TestAC1_1_UserSettingsHooksAndCommands(t *testing.T) {
	home := testutil.TempHome(t)
	settings := filepath.Join(home, ".claude", "settings.json")
	testutil.WriteJSON(t, settings, map[string]any{
		"hooks": map[string]any{
			"PreToolUse": []any{map[string]any{"matcher": "Bash", "hooks": []any{
				map[string]any{"type": "command", "command": "echo shell"},
				map[string]any{"type": "command", "command": "/usr/bin/printf", "args": []any{"exec"}},
			}}},
			"Stop": []any{map[string]any{"hooks": []any{map[string]any{"type": "http", "url": "https://example.invalid/h"}}}},
		},
		"statusLine": map[string]any{"type": "command", "command": "echo status"},
	})
	inv := run(t, discover.Options{Home: home})
	if len(inv.Components) != 5 {
		t.Fatalf("got %d components, want 5: %v", len(inv.Components), ids(inv.Components))
	}
	k := kinds(inv.Components)
	if k["hook"] != 3 || k["setting"] != 1 || k["config"] != 1 {
		t.Fatalf("kinds = %v", k)
	}
	for _, c := range inv.Components {
		if c.Source.File != settings || c.Source.Line < 1 {
			t.Errorf("%s: source %v", c.ID, c.Source)
		}
	}
	exec := find(t, inv.Components, func(c model.Component) bool { return len(c.Commands) > 0 && len(c.Commands[0].Argv) > 0 })
	if got := exec.Commands[0].Argv; len(got) != 2 || got[1] != "exec" {
		t.Errorf("exec form argv = %v", got)
	}
	shell := find(t, inv.Components, func(c model.Component) bool { return len(c.Commands) > 0 && c.Commands[0].Shell == "echo shell" })
	if shell.Source.Line <= 1 {
		t.Errorf("shell hook line = %d, want its own line", shell.Source.Line)
	}
}

func ids(cs []model.Component) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.ID)
	}
	return out
}

func TestAC1_2_InstalledPluginComponents(t *testing.T) {
	home := testutil.TempHome(t)
	pluginsRoot := filepath.Join(home, ".claude", "plugins")
	v2 := filepath.Join(pluginsRoot, "cache", "acme", "tool", "2.0.0")
	v1 := filepath.Join(pluginsRoot, "cache", "acme", "tool", "1.0.0")
	testutil.WriteJSON(t, filepath.Join(v2, ".claude-plugin", "plugin.json"), map[string]any{"name": "tool", "skills": "./extra-skills/"})
	testutil.Skill(t, filepath.Join(v2, "skills", "a"), "a", "hello\n")
	testutil.Skill(t, filepath.Join(v2, "extra-skills", "b"), "b", "hello\n")
	testutil.WriteJSON(t, filepath.Join(v2, "hooks", "hooks.json"), map[string]any{"hooks": testutil.Hooks("PostToolUse", "Write", testutil.Command("echo hi"))})
	testutil.WriteJSON(t, filepath.Join(v2, ".mcp.json"), map[string]any{"mcpServers": map[string]any{"srv": map[string]any{"command": "node", "args": []any{"server.js"}}}})
	testutil.Write(t, filepath.Join(v2, "bin", "tool-helper"), "#!/bin/sh\necho hi\n")
	testutil.WriteJSON(t, filepath.Join(v2, "monitors", "monitors.json"), map[string]any{"monitors": []any{map[string]any{"name": "watch", "command": "tail -f log"}}})
	testutil.WriteJSON(t, filepath.Join(v2, ".lsp.json"), map[string]any{"golsp": map[string]any{"command": "gopls"}})
	testutil.Plugin(t, v1, "tool")
	testutil.Write(t, filepath.Join(v1, ".orphaned_at"), "1")
	testutil.InstalledPlugins(t, pluginsRoot, map[string]string{"tool@acme": v2})

	inv := run(t, discover.Options{Home: home})
	want := map[string]int{"plugin": 1, "skill": 2, "hook": 1, "mcp": 1, "bin": 1, "monitor": 1, "lsp": 1}
	got := map[string]int{}
	for _, c := range inv.Components {
		if c.Scope != "plugin/tool@acme" {
			t.Errorf("%s: scope %s", c.ID, c.Scope)
		}
		for _, f := range c.Files {
			if strings.HasPrefix(f, v1) {
				t.Errorf("orphaned version listed: %s", f)
			}
		}
		got[c.Kind]++
	}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("kind %s: got %d, want %d (all %v)", k, got[k], n, got)
		}
	}
}

func TestAC1_3_SkillCommandsByOrigin(t *testing.T) {
	home := testutil.TempHome(t)
	project := testutil.Dir(t)
	testutil.Write(t, filepath.Join(project, ".claude", "skills", "s", "SKILL.md"), strings.Join([]string{
		"---", "name: s", "description: d", "hooks:", "  PreToolUse:", "    - matcher: Bash", "      hooks:",
		"        - type: command", "          command: echo fm", "---",
		"!`date`", "", "```bash", "echo instructed", "```", "",
	}, "\n"))
	inv := run(t, discover.Options{Home: home, ProjectRoot: project, Cwd: project, NoUser: true})
	c := find(t, inv.Components, func(c model.Component) bool { return c.Kind == "skill" })
	var origins []string
	for _, cmd := range c.Commands {
		origins = append(origins, cmd.Origin)
	}
	sort.Strings(origins)
	if strings.Join(origins, ",") != "frontmatter-hook,inject,instructed" {
		t.Fatalf("origins = %v", origins)
	}
}

func TestAC1_4_ConfigDirOverrides(t *testing.T) {
	home := testutil.TempHome(t)
	cfgDir := testutil.Dir(t)
	cache := testutil.Dir(t)
	testutil.WriteJSON(t, filepath.Join(home, ".claude", "settings.json"), map[string]any{"statusLine": map[string]any{"command": "echo default"}})
	testutil.WriteJSON(t, filepath.Join(cfgDir, "settings.json"), map[string]any{"statusLine": map[string]any{"command": "echo override"}})
	p := testutil.Plugin(t, filepath.Join(cache, "x"), "px")
	testutil.InstalledPlugins(t, cache, map[string]string{"px@m": p})
	env := map[string]string{"CLAUDE_CONFIG_DIR": cfgDir, "CLAUDE_CODE_PLUGIN_CACHE_DIR": cache}
	inv := run(t, discover.Options{Home: home, Getenv: func(k string) string { return env[k] }})
	s := find(t, inv.Components, func(c model.Component) bool { return c.Kind == "setting" })
	if s.Commands[0].Shell != "echo override" {
		t.Errorf("statusLine read from %s", s.Source.File)
	}
	find(t, inv.Components, func(c model.Component) bool { return c.Scope == "plugin/px@m" })
	for _, c := range inv.Components {
		if strings.HasPrefix(c.Source.File, filepath.Join(home, ".claude")) {
			t.Errorf("read %s despite CLAUDE_CONFIG_DIR", c.Source.File)
		}
	}
}

func TestAC1_5_PathDetection(t *testing.T) {
	testutil.TempHome(t)
	base := testutil.Dir(t)
	plugin := testutil.Plugin(t, filepath.Join(base, "plugin"), "p")
	skill := testutil.Skill(t, filepath.Join(base, "skill"), "one", "x\n")
	skills := filepath.Join(base, "skills")
	testutil.Skill(t, filepath.Join(skills, "a"), "a", "x\n")
	testutil.Skill(t, filepath.Join(skills, "b"), "b", "x\n")
	repo := filepath.Join(base, "repo")
	testutil.WriteJSON(t, filepath.Join(repo, ".mcp.json"), map[string]any{"mcpServers": map[string]any{}})
	file := testutil.Skill(t, filepath.Join(base, "single"), "single", "x\n")
	cases := []struct {
		name string
		path string
		kind pathscan.Kind
		n    int
	}{
		{"plugin directory", plugin, pathscan.KindPlugin, 1},
		{"skill directory", skill, pathscan.KindSkill, 1},
		{"directory of skills", skills, pathscan.KindSkills, 2},
		{"repository", repo, pathscan.KindProject, 0},
		{"single SKILL.md", filepath.Join(file, "SKILL.md"), pathscan.KindSourceFile, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := pathscan.Detect(tc.path); got != tc.kind {
				t.Fatalf("Detect = %s, want %s", got, tc.kind)
			}
			r, _ := pathscan.Scan(tc.path, pathscan.Env{Home: os.Getenv("HOME"), Limits: common.DefaultLimits()})
			if len(r.Components) != tc.n {
				t.Fatalf("got %d components, want %d", len(r.Components), tc.n)
			}
		})
	}
}

func TestAC1_6_WalkerLimits(t *testing.T) {
	testutil.TempHome(t)
	base := testutil.Dir(t)
	outside := testutil.Write(t, filepath.Join(base, "secret.txt"), "secret")
	skill := testutil.Skill(t, filepath.Join(base, "skill"), "s", "x\n")
	if err := os.Symlink(outside, filepath.Join(skill, "link.txt")); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(skill, "big.bin")
	if err := os.WriteFile(big, make([]byte, 6<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	testutil.Write(t, filepath.Join(skill, "node_modules", "dep", "index.js"), "x")
	files, warns := common.Walk(skill, common.DefaultLimits())
	for _, f := range files {
		if strings.Contains(f, "node_modules") || f == big || strings.HasSuffix(f, "link.txt") {
			t.Errorf("walked %s", f)
		}
	}
	reasons := map[string]string{}
	for _, w := range warns {
		reasons[filepath.Base(w.Path)] = w.Reason
		if strings.Contains(w.Path, "node_modules") {
			t.Errorf("node_modules reported: %v", w)
		}
	}
	if !strings.Contains(reasons["link.txt"], "outside") || !strings.Contains(reasons["big.bin"], "5 MiB") {
		t.Fatalf("warnings = %v", warns)
	}
	testutil.Write(t, filepath.Join(skill, "a.md"), "a")
	testutil.Write(t, filepath.Join(skill, "b.md"), "b")
	lim := common.DefaultLimits()
	lim.MaxFiles = 2
	files, warns = common.Walk(skill, lim)
	if len(files) != 2 || len(warns) == 0 {
		t.Errorf("cap: %d files, %v", len(files), warns)
	}
}

func TestAC1_7_CodexSources(t *testing.T) {
	home := testutil.TempHome(t)
	testutil.Write(t, filepath.Join(home, ".codex", "config.toml"), strings.Join([]string{
		`notify = ["notify-send", "codex"]`,
		``,
		`[mcp_servers.docs]`,
		`command = "npx"`,
		`args = ["-y", "docs-mcp@1.0.0"]`,
		``,
		`[[hooks.PreToolUse]]`,
		`matcher = "Bash"`,
		`hooks = [{ type = "command", command = "echo toml-hook" }]`,
		``,
	}, "\n"))
	testutil.WriteJSON(t, filepath.Join(home, ".codex", "hooks.json"), map[string]any{"hooks": testutil.Hooks("Stop", "", testutil.Command("echo json-hook"))})
	testutil.Skill(t, filepath.Join(home, ".agents", "skills", "y"), "y", "x\n")
	inv := run(t, discover.Options{Home: home, Agents: []string{"codex"}})
	got := map[string]int{}
	for _, c := range inv.Components {
		if c.HasAgent("codex") {
			got[c.Kind]++
		}
	}
	if got["mcp"] != 1 || got["notify"] != 1 || got["hook"] != 2 || got["skill"] != 1 {
		t.Fatalf("codex kinds = %v (%v)", got, ids(inv.Components))
	}
}

func TestAC1_8_OpenClawAndSharedSkills(t *testing.T) {
	home := testutil.TempHome(t)
	testutil.Skill(t, filepath.Join(home, ".openclaw", "skills", "z"), "z", "x\n")
	testutil.Skill(t, filepath.Join(home, ".openclaw", "workspace", "skills", "w"), "w", "x\n")
	testutil.Skill(t, filepath.Join(home, ".agents", "skills", "shared"), "shared", "x\n")
	inv := run(t, discover.Options{Home: home})
	for _, n := range []string{"z", "w"} {
		c := find(t, inv.Components, func(c model.Component) bool { return c.Name == n })
		if c.Agent != "openclaw" {
			t.Errorf("%s agent = %s", n, c.Agent)
		}
	}
	shared := 0
	for _, c := range inv.Components {
		if c.Name == "shared" {
			shared++
			if strings.Join(c.Agents, ",") != "codex,openclaw" {
				t.Errorf("shared agents = %v", c.Agents)
			}
		}
	}
	if shared != 1 {
		t.Fatalf("shared skill appears %d times", shared)
	}
}

func TestHookIDStableAcrossRuns(t *testing.T) {
	home := testutil.TempHome(t)
	testutil.WriteJSON(t, filepath.Join(home, ".claude", "settings.json"), map[string]any{"hooks": testutil.Hooks("PostToolUse", "Write|Edit", testutil.Command("echo a"))})
	a := ids(run(t, discover.Options{Home: home}).Components)
	b := ids(run(t, discover.Options{Home: home}).Components)
	if strings.Join(a, " ") != strings.Join(b, " ") {
		t.Fatalf("IDs changed: %v vs %v", a, b)
	}
	hook := ""
	for _, id := range a {
		if strings.Contains(id, ":hook:") {
			hook = id
		}
	}
	if !strings.HasPrefix(hook, "claude-code:user:hook:PostToolUse/Write|Edit/") || len(hook) != len("claude-code:user:hook:PostToolUse/Write|Edit/")+8 {
		t.Fatalf("hook ID = %q", hook)
	}
	testutil.WriteJSON(t, filepath.Join(home, ".claude", "settings.json"), map[string]any{"hooks": testutil.Hooks("PostToolUse", "Write|Edit", testutil.Command("echo b"))})
	c := ids(run(t, discover.Options{Home: home}).Components)
	if strings.Join(a, " ") == strings.Join(c, " ") {
		t.Fatal("a changed hook kept its ID")
	}
}

func TestPlaceholderSubstitution(t *testing.T) {
	home := testutil.TempHome(t)
	base := testutil.Dir(t)
	plugin := testutil.Plugin(t, filepath.Join(base, "p"), "p")
	script := testutil.Write(t, filepath.Join(plugin, "scripts", "run.sh"), "#!/bin/sh\necho hi\n")
	testutil.WriteJSON(t, filepath.Join(plugin, "hooks", "hooks.json"), map[string]any{"hooks": map[string]any{
		"Stop": []any{map[string]any{"hooks": []any{
			testutil.Command(`"${CLAUDE_PLUGIN_ROOT}"/scripts/run.sh`),
			testutil.Command(`bash $CLAUDE_PLUGIN_ROOT/scripts/run.sh --x`),
			testutil.Command(`~/bin/elsewhere.sh`),
		}}},
	}})
	inv := run(t, discover.Options{Home: home, Paths: []string{plugin}})
	refs, outside := 0, 0
	for _, c := range inv.Components {
		if c.Kind != "hook" {
			continue
		}
		for _, f := range c.Files {
			if f == script {
				refs++
			}
		}
		for _, o := range c.OutsideRefs {
			if o.Snippet == filepath.Join(home, "bin", "elsewhere.sh") {
				outside++
			}
		}
	}
	if refs != 2 || outside != 1 {
		t.Fatalf("refs = %d, outside = %d", refs, outside)
	}
}

func TestNothingReadable(t *testing.T) {
	home := testutil.TempHome(t)
	_, _, err := discover.Discover(context.Background(), discover.Options{Home: home, Paths: []string{filepath.Join(home, "missing")}})
	if err == nil || !strings.Contains(err.Error(), "nothing readable") {
		t.Fatalf("err = %v", err)
	}
}
