package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), ".vetkit.toml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadMergesAndMatches(t *testing.T) {
	a := write(t, "exclude = [\"internal/**/testdata/**\"]\n[[ignore]]\nrule = \"VK204\"\ncomponent = \"claude-code:project:hook:*\"\nreason = \"ours\"\n")
	b := write(t, "[[ignore]]\nrule = \"VK101\"\ncomponent = \"x\"\nreason = \"r\"\n")
	cfg, err := Load(a, b, filepath.Join(t.TempDir(), "missing.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Ignore) != 2 {
		t.Fatalf("ignores = %d", len(cfg.Ignore))
	}
	if _, ok := cfg.Suppression("VK204", "claude-code:project:hook:PostToolUse/*/9a1b2c3d"); !ok {
		t.Error("glob didn't match")
	}
	if _, ok := cfg.Suppression("VK204", "claude-code:user:hook:x"); ok {
		t.Error("glob matched another scope")
	}
	dir := filepath.Dir(a)
	if !cfg.Excluded(filepath.Join(dir, "internal", "x", "testdata", "a", "SKILL.md")) || cfg.Excluded(filepath.Join(dir, "internal", "x", "SKILL.md")) {
		t.Error("exclude glob")
	}
}

func TestInvalidConfig(t *testing.T) {
	for _, c := range []string{"[[ignore]]\nrule = \"VK1\"\ncomponent = \"x\"\nreason = \"\"\n", "bogus = 1\n", "not toml ["} {
		if _, err := Load(write(t, c)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: err = %v", c, err)
		}
	}
}
