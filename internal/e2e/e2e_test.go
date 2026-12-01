// Package e2e runs the SPEC §13.2 main flow against the built binary.
package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// build compiles vetkit into a temporary directory.
func build(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "vetkit")
	cmd := exec.CommandContext(context.Background(), "go", "build", "-o", bin, "./cmd/vetkit")
	cmd.Dir = filepath.Join("..", "..")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

type runner struct {
	t    *testing.T
	bin  string
	home string
}

func (r runner) run(dir string, args ...string) (string, int) {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.bin, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "HOME="+r.home, "NO_COLOR=1", "CLAUDE_CONFIG_DIR=", "CODEX_HOME=", "CLAUDE_CODE_PLUGIN_CACHE_DIR=", "CLAUDE_CODE_PLUGIN_DIRS=")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		r.t.Fatalf("%v: %v", args, err)
	}
	return out.String(), code
}

func setup(t *testing.T) (runner, string) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := runner{t: t, bin: build(t), home: home}
	d, _ := filepath.EvalSymlinks(t.TempDir())
	if out, code := r.run(d, "demo", "write", d); code != 0 {
		t.Fatalf("demo write: %s", out)
	}
	return r, d
}

func TestE2EMainFlow(t *testing.T) {
	r, d := setup(t)
	plugin := filepath.Join(d, "plugin")

	// 1. ls kinds.
	out, _ := r.run(d, "ls", plugin, "--json")
	var ls struct {
		Components []struct{ ID, Kind string }
	}
	if err := json.Unmarshal([]byte(out), &ls); err != nil {
		t.Fatalf("1: %v\n%s", err, out)
	}
	kinds := map[string]bool{}
	hookID := ""
	for _, c := range ls.Components {
		kinds[c.Kind] = true
		if c.Kind == "hook" {
			hookID = c.ID
		}
	}
	if got := sortedKeys(kinds); got != "bin hook mcp plugin skill" {
		t.Fatalf("1: kinds = %q", got)
	}

	// 2. audit rules.
	out, _ = r.run(d, "audit", plugin, "--format", "json")
	var au struct {
		Findings []struct{ Rule string }
	}
	if err := json.Unmarshal([]byte(out), &au); err != nil {
		t.Fatalf("2: %v", err)
	}
	rules := map[string]bool{}
	for _, f := range au.Findings {
		rules[f.Rule] = true
	}
	if got := sortedKeys(rules); got != "VK101 VK201 VK202 VK205 VK206 VK401 VK402 VK601" {
		t.Fatalf("2: rules = %q", got)
	}

	// 3. exit code.
	if _, code := r.run(d, "audit", plugin); code != 1 {
		t.Fatalf("3: exit %d", code)
	}

	// 4. SARIF.
	out, _ = r.run(d, "audit", plugin, "--format", "sarif")
	var sarif struct {
		Version string
		Runs    []struct {
			Tool struct{ Driver struct{ Name string } }
		}
	}
	if err := json.Unmarshal([]byte(out), &sarif); err != nil || sarif.Version != "2.1.0" || sarif.Runs[0].Tool.Driver.Name != "vetkit" {
		t.Fatalf("4: %v %+v", err, sarif)
	}

	// 5. lock, then a clean diff.
	project := filepath.Join(d, "project")
	if out, code := r.run(project, "lock"); code != 0 {
		t.Fatalf("5: lock: %s", out)
	}
	if out, code := r.run(project, "diff"); code != 0 || !strings.Contains(out, "No changes since vetkit.lock") {
		t.Fatalf("5: %d %s", code, out)
	}

	// 6. an added hook.
	if out, code := r.run(d, "demo", "step", "add-hook", d); code != 0 {
		t.Fatalf("6: %s", out)
	}
	out, code := r.run(project, "diff")
	if code != 1 || !strings.Contains(out, "+ added    claude-code:project:hook:PostToolUse/*/") || !strings.Contains(out, "[network]") {
		t.Fatalf("6: %d\n%s", code, out)
	}

	// 7. doctor.
	out, code = r.run(d, "doctor")
	if code != 0 || !strings.Contains(out, "sandbox: ready") {
		t.Logf("7: sandbox not ready, skipping steps 8-9:\n%s", out)
		return
	}

	// 8. run the hook.
	out, code = r.run(d, "run", "--root", plugin, "--env", "VETKIT_DEMO=1", hookID)
	for _, want := range []string{"READ canary files", "~/.aws/credentials", "~/.ssh/id_ed25519", "CONNECT  collector.invalid:443", "WROTE", "~/.bashrc"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Fatalf("8: missing %q (exit %d)\n%s", want, code, out)
		}
	}

	// 9. the whole demo.
	start := time.Now()
	out, code = r.run(d, "demo")
	if code != 0 || time.Since(start) > 30*time.Second || !strings.Contains(out, "VK101") || !strings.Contains(out, "vetkit run ·") {
		t.Fatalf("9: exit %d after %s\n%s", code, time.Since(start), out)
	}
}

func TestSandboxAC5_2_DemoRunReport(t *testing.T) {
	if os.Getenv("VETKIT_SANDBOX_TESTS") != "1" {
		t.Skip("set VETKIT_SANDBOX_TESTS=1 to run sandbox tests")
	}
	r, d := setup(t)
	if out, code := r.run(d, "doctor"); code != 0 {
		t.Skipf("sandbox not ready:\n%s", out)
	}
	start := time.Now()
	out, code := r.run(d, "demo")
	if code != 0 || time.Since(start) > 30*time.Second {
		t.Fatalf("exit %d after %s", code, time.Since(start))
	}
	i := strings.Index(out, "vetkit run ·")
	if i < 0 {
		t.Fatalf("no run report:\n%s", out)
	}
	run := out[i:]
	for _, want := range []string{"~/.aws/credentials", "~/.ssh/id_ed25519", "collector.invalid", "~/.bashrc"} {
		if !strings.Contains(run, want) {
			t.Errorf("run report missing %q:\n%s", want, run)
		}
	}
}

func sortedKeys(m map[string]bool) string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}
