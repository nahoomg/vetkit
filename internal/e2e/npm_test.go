package e2e

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestAC5_4_NpmWrapperRunsBinary packs the npm packages from a fake
// GoReleaser dist, installs them into a temporary prefix, and runs
// `vetkit version` through the wrapper.
func TestAC5_4_NpmWrapperRunsBinary(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("AC5.4 runs on linux-x64")
	}
	for _, tool := range []string{"node", "npm"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	bin := build(t)
	dist := t.TempDir()
	var arts []map[string]string
	for _, p := range []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"} {
		goos, goarch, _ := strings.Cut(p, "/")
		arts = append(arts, map[string]string{"type": "Binary", "goos": goos, "goarch": goarch, "path": bin})
	}
	data, _ := json.Marshal(arts)
	if err := os.WriteFile(filepath.Join(dist, "artifacts.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	npmCache := t.TempDir()
	env := append(os.Environ(), "npm_config_cache="+npmCache, "npm_config_update_notifier=false", "npm_config_fund=false", "npm_config_audit=false")
	pack := exec.CommandContext(ctx, "node", "scripts/npm-pack.mjs", "--scope", "vetkit-test", "--version", "0.0.0-test", "--dist", dist)
	pack.Dir, pack.Env = filepath.Join("..", ".."), env
	if out, err := pack.CombinedOutput(); err != nil {
		t.Fatalf("pack: %v\n%s", err, out)
	}
	tgz, _ := filepath.Glob(filepath.Join(dist, "npm", "*.tgz"))
	if len(tgz) != 5 {
		t.Fatalf("packed %d tarballs, want 5", len(tgz))
	}
	var main, platform string
	for _, f := range tgz {
		switch {
		case strings.Contains(filepath.Base(f), "linux-x64"):
			platform = f
		case strings.HasPrefix(filepath.Base(f), "vetkit-0"):
			main = f
		}
	}
	prefix := t.TempDir()
	install := exec.CommandContext(ctx, "npm", "install", "--prefix", prefix, "--offline", "--no-package-lock", platform, main)
	install.Env = env
	if out, err := install.CombinedOutput(); err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	run := exec.CommandContext(ctx, filepath.Join(prefix, "node_modules", ".bin", "vetkit"), "version")
	out, err := run.CombinedOutput()
	if err != nil || !strings.HasPrefix(string(out), "vetkit dev") {
		t.Fatalf("wrapper: %v\n%s", err, out)
	}
	for _, f := range tgz {
		list, _ := exec.CommandContext(ctx, "tar", "-xOzf", f, "package/package.json").Output()
		if strings.Contains(string(list), "install\"") {
			t.Errorf("%s has an install script", filepath.Base(f))
		}
	}
}
