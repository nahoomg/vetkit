package lock

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nahoomg/vetkit/internal/discover/common"
	"github.com/nahoomg/vetkit/internal/model"
	"github.com/nahoomg/vetkit/internal/testutil"
)

func TestDigestIgnoresSkippedDirs(t *testing.T) {
	dir := testutil.Skill(t, filepath.Join(testutil.Dir(t), "s"), "s", "hello\n")
	ctx := common.Ctx{Agent: "generic", Scope: "path", Base: dir, Limits: common.DefaultLimits()}
	c, _ := common.Skill(dir, ctx)
	before, files, err := Digest(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["SKILL.md"]; !ok || len(files) != 1 {
		t.Fatalf("files = %v", files)
	}
	testutil.Write(t, filepath.Join(dir, "node_modules", "x", "index.js"), "x")
	testutil.Write(t, filepath.Join(dir, ".git", "HEAD"), "ref")
	c2, _ := common.Skill(dir, ctx)
	after, _, _ := Digest(c2)
	if before != after {
		t.Fatal("skipped directories changed the digest")
	}
	testutil.Write(t, filepath.Join(dir, "run.sh"), "#!/bin/sh\n")
	c3, _ := common.Skill(dir, ctx)
	if d, _, _ := Digest(c3); d == before {
		t.Fatal("a new script didn't change the digest")
	}
}

func TestWriteReadDeterministic(t *testing.T) {
	lf := Lockfile{Version: 1, Tool: "vetkit test", Scope: "project", Components: []Entry{
		{ID: "b", Kind: "hook", Digest: "2", Files: map[string]string{"z": "1", "a": "2"}, Capabilities: []string{}, MaxSeverity: "none"},
		{ID: "a", Kind: "hook", Digest: "1", Files: map[string]string{}, Capabilities: []string{"network"}, MaxSeverity: "medium"},
	}}
	p := filepath.Join(testutil.Dir(t), "vetkit.lock")
	if err := Write(p, lf); err != nil {
		t.Fatal(err)
	}
	one, _ := Marshal(lf)
	two, _ := Marshal(lf)
	if !bytes.Equal(one, two) || !strings.HasSuffix(string(one), "}\n") || strings.Index(string(one), `"a"`) > strings.Index(string(one), `"b"`) {
		t.Fatalf("not deterministic or sorted:\n%s", one)
	}
	back, err := Read(p)
	if err != nil || len(back.Components) != 2 {
		t.Fatalf("read: %v %v", back, err)
	}
	bad := testutil.Write(t, filepath.Join(testutil.Dir(t), "v2.lock"), `{"version": 2}`)
	if _, err := Read(bad); !errors.Is(err, ErrUnknownVersion) {
		t.Fatalf("err = %v", err)
	}
}

func TestDiffKinds(t *testing.T) {
	old := Lockfile{Components: []Entry{
		{ID: "same", Digest: "1"},
		{ID: "chg", Digest: "1", Files: map[string]string{"a": "1", "b": "1"}, Capabilities: []string{"exec"}},
		{ID: "gone", Digest: "1"},
	}}
	cur := Lockfile{Components: []Entry{
		{ID: "same", Digest: "1"},
		{ID: "chg", Digest: "2", Files: map[string]string{"a": "2", "c": "1"}, Capabilities: []string{"exec", "network"}},
		{ID: "new", Digest: "1", Capabilities: []string{"network"}},
	}}
	cs := Diff(old, cur)
	if len(cs) != 3 || cs[0].Kind != Added || cs[1].Kind != Changed || cs[2].Kind != Removed {
		t.Fatalf("changes = %+v", cs)
	}
	ch := cs[1]
	if strings.Join(ch.FilesChanged, ",") != "a" || strings.Join(ch.FilesAdded, ",") != "c" || strings.Join(ch.FilesRemoved, ",") != "b" || strings.Join(ch.NewCapabilities, ",") != "network" {
		t.Fatalf("changed = %+v", ch)
	}
	if !NeedsApproval(cs) || NeedsApproval(cs[2:]) {
		t.Fatal("NeedsApproval")
	}
	_ = model.Info
}
