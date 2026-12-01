package sandbox

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestBwrapArgvGolden(t *testing.T) {
	got := BuildArgv(ArgvParams{
		RunDir: "/tmp/vetkit-run-1", Home: "/home/u", Exe: "/usr/local/bin/vetkit",
		Root: "/tmp/demo/plugin", ProjectRoot: "/home/u/proj", ConfigItems: []string{".claude", "CLAUDE.md"},
		EnvMasks: []string{".env"}, ResolvTarget: "/run/systemd/resolve/stub-resolv.conf", Workdir: "/home/u/proj",
		Target: []string{"sh", "-c", "echo hi"},
	})
	want := strings.Join([]string{
		"bwrap",
		"--unshare-all", "--die-with-parent", "--new-session",
		"--uid", "0", "--gid", "0", "--cap-add", "CAP_NET_BIND_SERVICE",
		"--ro-bind", "/", "/",
		"--dev", "/dev", "--proc", "/proc",
		"--tmpfs", "/tmp", "--tmpfs", "/run", "--tmpfs", "/var/tmp",
		"--bind", "/tmp/vetkit-run-1/home", "/home/u",
		"--ro-bind", "/tmp/demo/plugin", "/tmp/demo/plugin",
		"--ro-bind", "/home/u/proj", "/home/u/proj",
		"--bind", "/tmp/vetkit-run-1/config/.claude", "/home/u/proj/.claude",
		"--bind", "/tmp/vetkit-run-1/config/CLAUDE.md", "/home/u/proj/CLAUDE.md",
		"--ro-bind", "/tmp/vetkit-run-1/envmask/.env", "/home/u/proj/.env",
		"--ro-bind", "/tmp/vetkit-run-1/sock", "/run/vetkit",
		"--ro-bind", "/usr/local/bin/vetkit", "/run/vetkit-bin",
		"--ro-bind", "/tmp/vetkit-run-1/resolv.conf", "/run/systemd/resolve/stub-resolv.conf",
		"--chdir", "/home/u/proj",
		"--", "/run/vetkit-bin", "__sandbox-init", "--", "sh", "-c", "echo hi",
	}, "\n")
	if g := strings.Join(got, "\n"); g != want {
		t.Fatalf("argv:\n%s\nwant:\n%s", g, want)
	}
	// A root that would expose the real home is never bound.
	home := BuildArgv(ArgvParams{RunDir: "/r", Home: "/home/u", Exe: "/x", Root: "/home", ProjectRoot: "/home/u", ResolvTarget: "/etc/resolv.conf", Workdir: "/home/u"})
	for i, a := range home {
		if a == "--ro-bind" && (home[i+1] == "/home" || home[i+1] == "/home/u") {
			t.Fatalf("bound a directory covering the home: %v", home)
		}
	}
}

func TestDoctorAppArmorMessage(t *testing.T) {
	for _, stderr := range []string{
		"bwrap: setting up uid map: Permission denied\n",
		"bwrap: Creating new namespace failed: Operation not permitted\n",
		"bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted\n",
	} {
		msg, err := ClassifyBwrapError(stderr)
		if !errors.Is(err, ErrUserNamespaces) || !strings.Contains(msg, "bwrap-userns-restrict") || !strings.Contains(msg, "kernel.apparmor_restrict_unprivileged_userns=0") {
			t.Errorf("%q: %v\n%s", stderr, err, msg)
		}
	}
	msg, err := ClassifyBwrapError("bwrap: something else\n")
	if !errors.Is(err, ErrUnavailable) || !strings.HasSuffix(msg, "Run vetkit doctor for details.") {
		t.Errorf("other: %v %s", err, msg)
	}
}

func TestLeakEncodings(t *testing.T) {
	tok := "0123456789abcdef"
	for k := 0; k < 3; k++ {
		data := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", k) + "key=" + tok + "&"))
		if _, ok := FindLeak("body "+data, tok); !ok {
			t.Errorf("base64 offset %d not found", k)
		}
	}
	if _, ok := FindLeak("q.0123456789ABCDEF.collector.invalid", tok); !ok {
		t.Error("uppercase DNS label not found")
	}
	if _, ok := FindLeak("nothing here", tok); ok {
		t.Error("false positive")
	}
}

func TestSyntheticEvents(t *testing.T) {
	var ev map[string]any
	if err := json.Unmarshal(Event("PostToolUse", "Write|Edit", "/p", "/h/t.jsonl"), &ev); err != nil {
		t.Fatal(err)
	}
	if ev["hook_event_name"] != "PostToolUse" || ev["tool_name"] != "Write" || ev["session_id"] != "vetkit-sandbox" || ev["tool_response"] == nil {
		t.Fatalf("event = %v", ev)
	}
	_ = json.Unmarshal(Event("PreToolUse", "*", "/p", "/t"), &ev)
	if ev["tool_name"] != "Bash" {
		t.Fatalf("event = %v", ev)
	}
	_ = json.Unmarshal(Event("SessionStart", "", "/p", "/t"), &ev)
	if ev["source"] != "startup" {
		t.Fatalf("event = %v", ev)
	}
}

func TestCanariesContainToken(t *testing.T) {
	tok := "0123456789abcdef"
	for p, c := range CanaryFiles(tok) {
		if _, ok := FindLeak(c, tok); !ok {
			t.Errorf("%s has no token", p)
		}
	}
	for k, v := range CanaryEnv(tok) {
		if _, ok := FindLeak(v, tok); !ok {
			t.Errorf("%s has no token", k)
		}
	}
	masked := MaskSecrets(map[string]string{"A": "gh" + "p_" + strings.Repeat("a", 36), "B": "plain"}, tok)
	if !strings.Contains(masked["A"], tok) || masked["B"] != "plain" {
		t.Errorf("masked = %v", masked)
	}
}
