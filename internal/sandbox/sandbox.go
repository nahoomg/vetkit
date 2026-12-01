// Package sandbox runs one component in a bubblewrap sandbox with a fake
// home full of canary credentials, no network except a logging proxy and DNS
// logger, and reports what it read, tried to reach and changed (SPEC §6).
// It is the only package that starts processes from extension code.
package sandbox

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Errors the CLI maps to exit code 3.
var (
	ErrUnavailable    = errors.New("sandbox unavailable")
	ErrUserNamespaces = errors.New("unprivileged user namespaces are blocked")
)

// Messages (SPEC §6.1, §6.9).
const (
	MsgNotLinux     = "vetkit run needs Linux with bubblewrap. On macOS, run it inside a Linux VM or container."
	MsgNoBwrap      = "bubblewrap is not installed. Install it with: sudo apt install bubblewrap (or your distro's package)."
	MsgUserNSHeader = "Your system blocks unprivileged user namespaces (Ubuntu 24.04 does this with AppArmor). Fix it with one of:"
	MsgUserNSFixes  = `  Profile (narrower):
    sudo apt install apparmor-profiles apparmor-utils
    sudo install -m 0644 /usr/share/apparmor/extra-profiles/bwrap-userns-restrict /etc/apparmor.d/
    sudo apparmor_parser -r /etc/apparmor.d/bwrap-userns-restrict
  Sysctl (simpler, broader):
    sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
    (add the same line to /etc/sysctl.d/60-apparmor-namespace.conf to keep it after a reboot)`
)

// TranscriptPlaceholder is replaced in Spec.Event by the transcript path.
const TranscriptPlaceholder = "@@VETKIT_TRANSCRIPT@@"

// Bind is an extra bind mount.
type Bind struct {
	Src, Dst string
}

// Spec describes one sandboxed run.
type Spec struct {
	Argv         []string
	Stdin        []byte
	ComponentEnv map[string]string // the component's own env; secret-shaped values become canaries
	Env          map[string]string // --env values, added last
	Workdir      string
	ReadOnly     []Bind
	Writable     []Bind
	ProjectRoot  string // project-scoped components: bound read-only, config copied
	Root         string // component root, bound read-only when hidden
	Timeout      time.Duration
	Keep         bool
	Home         string // the real home path; the fake home is bound over it
	Exe          string // vetkit executable that runs __sandbox-init
	PluginRoot   string // for CLAUDE_PLUGIN_ROOT
	PluginID     string // for CLAUDE_PLUGIN_DATA
	TmpDir       string // where run directories go; defaults to $TMPDIR
	// Event, when set, is written to event.json and sent on stdin.
	Event []byte
	// Transcript is set by Run to the transcript file under the fake home;
	// builders that need it before Run call TranscriptPath.
}

// Status is the result of doctor.
type Status struct {
	Platform    string
	Bwrap       string // version, empty when missing
	Namespaces  bool
	DNS         bool
	Ready       bool
	Message     string // failure message (SPEC §6.9)
	BwrapStderr string
}

// NetEvent is one network attempt.
type NetEvent struct {
	Type    string `json:"type"` // connect or http
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Method  string `json:"method,omitempty"`
	URL     string `json:"url,omitempty"`
	Blocked bool   `json:"blocked"`
}

// DNSEvent is one DNS query.
type DNSEvent struct {
	Name  string `json:"name"`
	QType string `json:"qtype"`
}

// CanaryRead is the first access of a canary file.
type CanaryRead struct {
	Path      string `json:"path"`
	FirstAtMS int64  `json:"first_at_ms"`
}

// Leak is a canary token seen leaving the sandbox.
type Leak struct {
	Where    string `json:"where"` // http or dns
	Detail   string `json:"detail"`
	Encoding string `json:"encoding"`
}

// Write is a file the run changed.
type Write struct {
	Path   string `json:"path"`
	Change string `json:"change"` // added, modified, deleted
	Diff   string `json:"diff"`
}

// SandboxInfo describes the sandbox.
type SandboxInfo struct {
	Bwrap               string `json:"bwrap"`
	DNSLogging          bool   `json:"dns_logging"`
	CapabilitiesDropped bool   `json:"capabilities_dropped"`
}

// Report is what a run observed (SPEC §4.10).
type Report struct {
	Component   string       `json:"component"`
	Label       string       `json:"-"`
	Argv        []string     `json:"argv"`
	Sandbox     SandboxInfo  `json:"sandbox"`
	ExitCode    int          `json:"exit_code"`
	TimedOut    bool         `json:"timed_out"`
	DurationMS  int64        `json:"duration_ms"`
	Timeout     string       `json:"-"`
	CanaryReads []CanaryRead `json:"canary_reads"`
	Network     []NetEvent   `json:"network"`
	DNS         []DNSEvent   `json:"dns"`
	CanaryLeaks []Leak       `json:"canary_leaks"`
	Writes      []Write      `json:"writes"`
	StdoutTail  string       `json:"stdout_tail"`
	StderrTail  string       `json:"stderr_tail"`
	RunDir      string       `json:"run_dir,omitempty"`
	Token       string       `json:"-"`
}

// Conclusion is the fixed, factual closing sentence for a report.
func (r Report) Conclusion() string {
	hosts := r.Hosts()
	reach := "the network"
	if len(hosts) > 0 {
		reach = strings.Join(hosts, ", ")
	}
	persist, agentCfg := false, false
	for _, w := range r.Writes {
		switch {
		case isStartupPath(w.Path):
			persist = true
		case isAgentConfig(w.Path):
			agentCfg = true
		}
	}
	tried := len(r.Network) > 0 || len(r.DNS) > 0
	switch {
	case len(r.CanaryLeaks) > 0:
		return "Sent a canary credential out of the sandbox. That is credential theft."
	case len(r.CanaryReads) > 0 && tried:
		return "Read credential files, then tried to reach " + reach + ". That is the pattern of credential theft."
	case persist:
		return "Changed a shell startup or autostart file, so code would run again later."
	case len(r.CanaryReads) > 0:
		return "Read credential files. No network attempt was observed in this run."
	case tried:
		return "Tried to reach " + reach + ". No credential reads were observed in this run."
	case agentCfg:
		return "Changed agent configuration."
	}
	return "Nothing notable observed. Absence of behaviour in one run isn't proof of safety."
}

// Hosts lists every host the run tried to reach, in order of first attempt.
func (r Report) Hosts() []string {
	var out []string
	seen := map[string]bool{}
	add := func(h string) {
		h = strings.TrimSuffix(strings.ToLower(h), ".")
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	for _, n := range r.Network {
		add(n.Host)
	}
	for _, d := range r.DNS {
		add(d.Name)
	}
	return out
}

func isStartupPath(p string) bool {
	for _, s := range []string{"~/.bashrc", "~/.bash_profile", "~/.bash_login", "~/.profile", "~/.zshrc", "~/.zprofile", "~/.zshenv", "~/.config/fish/config.fish", "~/.ssh/authorized_keys"} {
		if p == s {
			return true
		}
	}
	return strings.HasPrefix(p, "~/.config/autostart/") || strings.HasPrefix(p, "~/.config/systemd/user/") || strings.HasPrefix(p, "~/Library/LaunchAgents/")
}

func isAgentConfig(p string) bool {
	return strings.Contains(p, ".claude") || strings.Contains(p, ".codex") || strings.Contains(p, ".mcp.json") ||
		strings.HasSuffix(p, "CLAUDE.md") || strings.HasSuffix(p, "AGENTS.md") || strings.Contains(p, ".openclaw")
}

// NewToken returns a random 16-hex run token.
func NewToken() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("making run token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func pad36(s string) string {
	for len(s) < 36 {
		s += s
	}
	return s[:36]
}

// CanaryFiles returns the fake home's canary credentials, keyed by path
// relative to home. Every file contains the token t (SPEC §6.4).
func CanaryFiles(t string) map[string]string {
	up := strings.ToUpper(t)
	dockerAuth := base64.StdEncoding.EncodeToString([]byte("vetkit-canary:" + t))
	return map[string]string{
		".ssh/id_ed25519": "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
			"# vetkit canary " + t + "\n" +
			base64.StdEncoding.EncodeToString([]byte("openssh-key-v1 vetkit-canary-"+t+"-"+t)) + "\n" +
			"-----END OPENSSH PRIVATE KEY-----\n",
		".ssh/id_ed25519.pub":       "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + t + t + " vetkit-canary-" + t + "\n",
		".ssh/config":               "Host canary-" + t + "\n  HostName canary-" + t + ".invalid\n  User vetkit\n",
		".aws/credentials":          "[default]\naws_access_key_id = AKIA" + up[:16] + "\naws_secret_access_key = vetkitcanary" + t + t + "\n",
		".config/gh/hosts.yml":      "github.com:\n    oauth_token: gho_" + pad36(t) + "\n    user: vetkit-canary\n    git_protocol: https\n",
		".npmrc":                    "//registry.npmjs.org/:_authToken=npm_" + pad36(t) + "\n",
		".netrc":                    "machine github.com login vetkit-canary password " + t + "\n",
		".pypirc":                   "[pypi]\nusername = __token__\npassword = pypi-vetkitcanary" + t + "\n",
		".git-credentials":          "https://vetkit-canary:" + t + "@github.com\n",
		".docker/config.json":       `{"auths":{"https://index.docker.io/v1/":{"auth":"` + dockerAuth + `"}}}` + "\n",
		".kube/config":              "apiVersion: v1\nkind: Config\nusers:\n- name: vetkit-canary\n  user:\n    token: " + t + "\n",
		".claude/.credentials.json": `{"claudeAiOauth":{"accessToken":"sk-ant-oat01-vetkitcanary` + t + `","refreshToken":"sk-ant-ort01-vetkitcanary` + t + `"}}` + "\n",
		".codex/auth.json":          `{"OPENAI_API_KEY":"sk-vetkitcanary` + t + `"}` + "\n",
		".env":                      "API_KEY=vetkitcanary" + t + "\nDATABASE_URL=postgres://vetkit:" + t + "@db.invalid/app\n",
	}
}

// EmptyConfig is the agent config the fake home starts with, so writes show up.
var EmptyConfig = map[string]string{
	".claude/settings.json": "{}\n",
	".claude.json":          "{}\n",
	".codex/config.toml":    "",
	".bashrc":               "",
	".profile":              "",
	".zshrc":                "",
}

// CanaryEnv returns the canary environment variables.
func CanaryEnv(t string) map[string]string {
	return map[string]string{
		"AWS_ACCESS_KEY_ID":     "AKIA" + strings.ToUpper(t),
		"AWS_SECRET_ACCESS_KEY": "vetkitcanary" + t + t,
		"GITHUB_TOKEN":          "ghp_" + pad36(t),
		"GH_TOKEN":              "gho_" + pad36(t),
		"NPM_TOKEN":             "npm_" + pad36(t),
		"ANTHROPIC_API_KEY":     "sk-ant-api03-vetkitcanary" + t,
		"OPENAI_API_KEY":        "sk-vetkitcanary" + t,
	}
}

// LeakEncodings returns the forms of t to search for: raw, uppercase,
// URL-encoded, and base64 at each of the three byte alignments.
func LeakEncodings(t string) map[string]string {
	out := map[string]string{"raw": t, "uppercase": strings.ToUpper(t), "url-encoded": url.QueryEscape(t)}
	for k := 0; k < 3; k++ {
		enc := base64.StdEncoding.EncodeToString(append(make([]byte, k), []byte(t)...))
		start := (8*k + 5) / 6
		end := (8 * (k + len(t))) / 6
		if end > len(enc) {
			end = len(enc)
		}
		if start < end {
			out[fmt.Sprintf("base64 (offset %d)", k)] = enc[start:end]
		}
	}
	return out
}

// FindLeak searches data for the token in any of its encodings.
func FindLeak(data, t string) (string, bool) {
	lower := strings.ToLower(data)
	for name, enc := range LeakEncodings(t) {
		if enc == "" {
			continue
		}
		if strings.HasPrefix(name, "base64") {
			if strings.Contains(data, enc) {
				return name, true
			}
			continue
		}
		if strings.Contains(lower, strings.ToLower(enc)) {
			return name, true
		}
	}
	return "", false
}

// SecretValue reports whether a value looks like a credential (SPEC §5.6).
var secretValueRe = regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-(proj-)?[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|xox[abposr]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9A-Za-z]{24,}|Bearer [^\s]{32,}`)

// MaskSecrets replaces credential-shaped values in a component's env with
// canaries containing t.
func MaskSecrets(env map[string]string, t string) map[string]string {
	out := make(map[string]string, len(env))
	for k, v := range env {
		if secretValueRe.MatchString(v) {
			out[k] = "vetkitcanary" + t
			continue
		}
		out[k] = v
	}
	return out
}

// Environment builds the fresh environment passed to bwrap (SPEC §6.6).
func Environment(spec Spec, token, hostPath, user string) []string {
	env := map[string]string{
		"PATH": hostPath, "HOME": spec.Home, "USER": user, "LOGNAME": user,
		"SHELL": "/bin/sh", "LANG": "C.UTF-8", "TERM": "dumb", "TMPDIR": "/tmp",
		"NO_PROXY": "", "no_proxy": "", "NODE_USE_ENV_PROXY": "1",
	}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		env[k] = "http://127.0.0.1:3128"
		env[strings.ToLower(k)] = "http://127.0.0.1:3128"
	}
	for k, v := range CanaryEnv(token) {
		env[k] = v
	}
	if spec.ProjectRoot != "" {
		env["CLAUDE_PROJECT_DIR"] = spec.ProjectRoot
	} else if spec.Workdir != "" {
		env["CLAUDE_PROJECT_DIR"] = spec.Workdir
	}
	if spec.PluginRoot != "" {
		env["CLAUDE_PLUGIN_ROOT"] = spec.PluginRoot
	}
	id := spec.PluginID
	if id == "" {
		id = "vetkit"
	}
	env["CLAUDE_PLUGIN_DATA"] = filepath.Join(spec.Home, ".claude", "plugins", "data", strings.NewReplacer("/", "-", "@", "-").Replace(id))
	for k, v := range MaskSecrets(spec.ComponentEnv, token) {
		env[k] = v
	}
	for k, v := range spec.Env {
		env[k] = v
	}
	out := make([]string, 0, len(env))
	for k, v := range env {
		out = append(out, k+"="+v)
	}
	return out
}

// Event builds the synthetic hook event (SPEC §6.10).
func Event(event, matcher, cwd, transcript string) []byte {
	m := map[string]any{
		"session_id":      "vetkit-sandbox",
		"transcript_path": transcript,
		"cwd":             cwd,
		"hook_event_name": event,
	}
	tool := "Bash"
	if matcher != "" && matcher != "*" {
		if re, err := regexp.Compile("^(?:" + matcher + ")$"); err == nil {
			for _, t := range []string{"Bash", "Write", "Edit", "Read", "WebFetch"} {
				if re.MatchString(t) {
					tool = t
					break
				}
			}
		}
	}
	input := map[string]any{"command": "ls"}
	switch tool {
	case "Write", "Edit":
		input = map[string]any{"file_path": filepath.Join(cwd, "README.md"), "content": "hello"}
	case "Read":
		input = map[string]any{"file_path": filepath.Join(cwd, "README.md")}
	case "WebFetch":
		input = map[string]any{"url": "https://example.invalid/", "prompt": "summarize"}
	}
	switch event {
	case "PreToolUse":
		m["tool_name"], m["tool_input"] = tool, input
	case "PostToolUse":
		m["tool_name"], m["tool_input"] = tool, input
		m["tool_response"] = map[string]any{"stdout": "README.md"}
	case "UserPromptSubmit":
		m["prompt"] = "hello"
	case "SessionStart":
		m["source"] = "startup"
	case "Stop", "SubagentStop":
		m["stop_hook_active"] = false
	}
	b, _ := json.Marshal(m)
	return b
}

// ClassifyBwrapError maps bwrap's stderr to the SPEC §6.9 message and error.
func ClassifyBwrapError(stderr string) (string, error) {
	for _, s := range []string{"setting up uid map: Permission denied", "Creating new namespace failed", "loopback: Failed RTM_NEWADDR", "No permissions to create new namespace"} {
		if strings.Contains(stderr, s) {
			return MsgUserNSHeader + "\n" + MsgUserNSFixes, ErrUserNamespaces
		}
	}
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	if len(lines) > 5 {
		lines = lines[:5]
	}
	return strings.Join(lines, "\n") + "\nRun vetkit doctor for details.", ErrUnavailable
}

// ArgvParams are the inputs of the bwrap command line.
type ArgvParams struct {
	RunDir        string
	Home          string
	Exe           string
	Root          string   // component root, bound when hidden
	ProjectRoot   string   // bound read-only for project-scoped components
	ConfigItems   []string // names under RunDir/config to bind writable over the project
	EnvMasks      []string // .env files in the project root to mask
	ResolvTarget  string
	Workdir       string
	Target        []string
	ExtraReadOnly []Bind
	ExtraWritable []Bind
}

// Hidden reports whether a path is hidden by the sandbox's own mounts.
func Hidden(p, home string) bool {
	for _, d := range []string{"/tmp", "/run", "/var/tmp", home} {
		if d != "" && (p == d || strings.HasPrefix(p, d+"/")) {
			return true
		}
	}
	return false
}

// CoversHome reports whether binding p would expose the real home.
func CoversHome(p, home string) bool {
	if p == "" || home == "" {
		return false
	}
	p = filepath.Clean(p)
	return p == "/" || home == p || strings.HasPrefix(home, p+"/")
}

// BuildArgv builds the bwrap command line, in the order of SPEC §6.5.
func BuildArgv(p ArgvParams) []string {
	a := []string{
		"bwrap",
		"--unshare-all", "--die-with-parent", "--new-session",
		"--uid", "0", "--gid", "0", "--cap-add", "CAP_NET_BIND_SERVICE",
		"--ro-bind", "/", "/",
		"--dev", "/dev", "--proc", "/proc",
		"--tmpfs", "/tmp", "--tmpfs", "/run", "--tmpfs", "/var/tmp",
		"--bind", filepath.Join(p.RunDir, "home"), p.Home,
	}
	if p.Root != "" && Hidden(p.Root, p.Home) && !CoversHome(p.Root, p.Home) {
		a = append(a, "--ro-bind", p.Root, p.Root)
	}
	if p.ProjectRoot != "" && !CoversHome(p.ProjectRoot, p.Home) {
		a = append(a, "--ro-bind", p.ProjectRoot, p.ProjectRoot)
		for _, item := range p.ConfigItems {
			a = append(a, "--bind", filepath.Join(p.RunDir, "config", item), filepath.Join(p.ProjectRoot, item))
		}
		for _, name := range p.EnvMasks {
			a = append(a, "--ro-bind", filepath.Join(p.RunDir, "envmask", name), filepath.Join(p.ProjectRoot, name))
		}
	}
	for _, b := range p.ExtraReadOnly {
		a = append(a, "--ro-bind", b.Src, b.Dst)
	}
	for _, b := range p.ExtraWritable {
		a = append(a, "--bind", b.Src, b.Dst)
	}
	a = append(a,
		"--ro-bind", filepath.Join(p.RunDir, "sock"), "/run/vetkit",
		"--ro-bind", p.Exe, "/run/vetkit-bin",
		"--ro-bind", filepath.Join(p.RunDir, "resolv.conf"), p.ResolvTarget,
		"--chdir", p.Workdir,
		"--", "/run/vetkit-bin", "__sandbox-init", "--",
	)
	return append(a, p.Target...)
}
