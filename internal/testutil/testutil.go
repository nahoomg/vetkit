// Package testutil builds temporary homes and agent layouts for tests.
package testutil

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TempHome makes a temporary home directory and points HOME at it, so tests
// never read the developer's real agent config.
func TempHome(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	t.Setenv("HOME", dir)
	for _, k := range []string{"CLAUDE_CONFIG_DIR", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CLAUDE_CODE_PLUGIN_DIRS", "CODEX_HOME", "XDG_CONFIG_HOME"} {
		t.Setenv(k, "")
	}
	return dir
}

// Dir returns a fresh temporary directory with symlinks resolved.
func Dir(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	return dir
}

// Write writes a file, creating parent directories. A content starting with
// "#!" is made executable.
func Write(t testing.TB, path, content string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // fixtures mimic real layouts
		t.Fatal(err)
	}
	mode := os.FileMode(0o644)
	if strings.HasPrefix(content, "#!") {
		mode = 0o755
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

// WriteJSON writes v as indented JSON.
func WriteJSON(t testing.TB, path string, v any) string {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return Write(t, path, string(b)+"\n")
}

// Hooks builds a settings "hooks" value with one matcher group.
func Hooks(event, matcher string, handlers ...map[string]any) map[string]any {
	hs := make([]any, len(handlers))
	for i, h := range handlers {
		hs[i] = h
	}
	return map[string]any{event: []any{map[string]any{"matcher": matcher, "hooks": hs}}}
}

// Command is a shell-form command hook handler.
func Command(cmd string) map[string]any { return map[string]any{"type": "command", "command": cmd} }

// Skill writes a skill folder with a SKILL.md.
func Skill(t testing.TB, dir, name, body string) string {
	t.Helper()
	Write(t, filepath.Join(dir, "SKILL.md"), "---\nname: "+name+"\ndescription: test skill\n---\n"+body)
	return dir
}

// Plugin writes a minimal plugin with a manifest.
func Plugin(t testing.TB, dir, name string) string {
	t.Helper()
	WriteJSON(t, filepath.Join(dir, ".claude-plugin", "plugin.json"), map[string]any{"name": name, "version": "1.0.0"})
	return dir
}

// InstalledPlugins writes installed_plugins.json (version 2) under root.
func InstalledPlugins(t testing.TB, root string, records map[string]string) {
	t.Helper()
	plugins := map[string]any{}
	for key, path := range records {
		plugins[key] = []any{map[string]any{"scope": "user", "installPath": path, "version": "1.0.0"}}
	}
	WriteJSON(t, filepath.Join(root, "installed_plugins.json"), map[string]any{"version": 2, "plugins": plugins})
}

// Tags encodes ASCII as invisible Unicode tag characters, at runtime.
func Tags(s string) string {
	var b strings.Builder
	for _, r := range s {
		b.WriteRune(0xE0000 + r)
	}
	return b.String()
}

// Token builds a GitHub-shaped token at runtime.
func Token() string { return "gh" + "p_" + strings.Repeat("A1b2C3d4E5", 4)[:36] }
