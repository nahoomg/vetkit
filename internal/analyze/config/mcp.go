package config

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/nahoomg/vetkit/internal/model"
)

// secretPatterns are token shapes that shouldn't sit in plain text (SPEC §5.6).
var secretPatterns = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"GitHub", regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,}`)},
	{"Anthropic", regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{20,}`)},
	{"OpenAI", regexp.MustCompile(`sk-(proj-)?[A-Za-z0-9_-]{20,}`)},
	{"AWS", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"Slack", regexp.MustCompile(`xox[abposr]-[A-Za-z0-9-]{10,}`)},
	{"Google", regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`)},
	{"Stripe", regexp.MustCompile(`sk_live_[0-9A-Za-z]{24,}`)},
	{"Bearer", regexp.MustCompile(`Bearer [^\s]{32,}`)},
}

var varRefRe = regexp.MustCompile(`\$\{[^}]*\}`)

// SecretKind returns the kind of secret a value holds, ignoring ${VAR}
// references, or "".
func SecretKind(v string) string {
	v = varRefRe.ReplaceAllString(v, "")
	for _, p := range secretPatterns {
		if p.re.MatchString(v) {
			return p.kind
		}
	}
	return ""
}

// MaskSecret shows the first characters of a secret only.
func MaskSecret(v string) string {
	if len(v) <= 8 {
		return "…"
	}
	return v[:4] + "…"
}

func (a *Analyzer) mcp(c *model.Component) []model.Finding {
	var out []model.Finding
	cfg := c.Config
	// VK401: inline secrets.
	type kv struct{ ptr, key, val string }
	var vals []kv
	for _, sect := range []string{"env", "headers"} {
		m := asMap(cfg[sect])
		for _, k := range sortedKeys(m) {
			vals = append(vals, kv{"/" + sect + "/" + escape(k), k, fmt.Sprint(m[k])})
		}
	}
	for i, arg := range asStrings(cfg["args"]) {
		vals = append(vals, kv{fmt.Sprintf("/args/%d", i), fmt.Sprintf("args[%d]", i), arg})
	}
	for _, x := range vals {
		kind := SecretKind(x.val)
		if kind == "" {
			continue
		}
		f := model.NewFinding("VK401", false)
		if c.Scope == "user" || c.Scope == "local" {
			f.Severity = model.Medium
		}
		f.Detail = fmt.Sprintf("%s holds a %s token in plain text", x.key, kind)
		f.Evidence = []model.Evidence{a.at(c, x.ptr, x.key+": "+MaskSecret(x.val))}
		out = append(out, f)
	}
	if env := asMap(cfg["env"]); env != nil {
		out = append(out, a.envInjection(c, env, "/env")...)
	}

	command := asString(cfg["command"])
	args := asStrings(cfg["args"])
	argv := append([]string{command}, args...)
	if command != "" {
		if p := unpinned(argv); p != "" {
			f := model.NewFinding("VK402", false)
			f.Detail = p
			f.Evidence = []model.Evidence{a.at(c, "/command", strings.Join(argv, " "))}
			out = append(out, f)
		}
		if d := dockerBroad(argv, a.Home); d != "" {
			f := model.NewFinding("VK404", false)
			f.Detail = d
			f.Evidence = []model.Evidence{a.at(c, "/args", strings.Join(argv, " "))}
			out = append(out, f)
		}
		for i, arg := range args {
			if arg == "/" || arg == "~" || arg == "~/" || arg == "$HOME" || arg == "${HOME}" || (a.Home != "" && (arg == a.Home || arg == a.Home+"/")) {
				f := model.NewFinding("VK405", false)
				f.Detail = "The server is given " + arg + " as an argument; a filesystem server rooted there can read everything"
				f.Evidence = []model.Evidence{a.at(c, fmt.Sprintf("/args/%d", i), arg)}
				out = append(out, f)
				break
			}
		}
	}
	// VK403: remote servers over plain connections.
	if raw := asString(cfg["url"]); raw != "" {
		if u, err := url.Parse(raw); err == nil && (u.Scheme == "http" || u.Scheme == "ws") && u.Hostname() != "" && !isLoopback(u.Hostname()) {
			f := model.NewFinding("VK403", false)
			f.Detail = "Connects to " + u.Hostname() + " over " + u.Scheme + "://"
			f.Evidence = []model.Evidence{a.at(c, "/url", raw)}
			f.Subjects = []string{u.Hostname()}
			out = append(out, f)
		}
	}
	// VK406: bundles from URLs.
	for _, key := range []string{"bundle", "url"} {
		raw := strings.ToLower(asString(cfg[key]))
		if strings.HasPrefix(raw, "https://") && (strings.HasSuffix(raw, ".mcpb") || strings.HasSuffix(raw, ".dxt")) {
			f := model.NewFinding("VK406", false)
			f.Detail = "Loads an MCP bundle from " + asString(cfg[key])
			f.Evidence = []model.Evidence{a.at(c, "/"+key, asString(cfg[key]))}
			out = append(out, f)
			break
		}
	}
	return out
}

// unpinned describes a package runner without a pinned version, or "".
func unpinned(argv []string) string {
	if len(argv) == 0 {
		return ""
	}
	name := argv[0]
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	rest := argv[1:]
	pkgArg := func(skipValue map[string]bool) string {
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			if strings.HasPrefix(a, "--package=") {
				return strings.TrimPrefix(a, "--package=")
			}
			if a == "-p" || a == "--package" {
				if i+1 < len(rest) {
					return rest[i+1]
				}
			}
			if strings.HasPrefix(a, "-") {
				if skipValue[a] {
					i++
				}
				continue
			}
			return a
		}
		return ""
	}
	npmPinned := func(pkg string) bool {
		at := strings.LastIndexByte(pkg, '@')
		if at <= 0 {
			return false
		}
		v := pkg[at+1:]
		return v != "" && v != "latest" && v != "next"
	}
	switch {
	case name == "npx" || name == "bunx" ||
		(name == "pnpm" && len(rest) > 0 && rest[0] == "dlx") || (name == "yarn" && len(rest) > 0 && rest[0] == "dlx"):
		if name == "pnpm" || name == "yarn" {
			rest = rest[1:]
		}
		pkg := pkgArg(nil)
		if pkg != "" && !npmPinned(pkg) {
			return fmt.Sprintf("Runs %s through %s without a pinned version", pkg, name)
		}
	case name == "uvx" || (name == "uv" && len(rest) > 1 && rest[0] == "tool" && rest[1] == "run") ||
		(name == "pipx" && len(rest) > 0 && rest[0] == "run"):
		switch name {
		case "uv":
			rest = rest[2:]
		case "pipx":
			rest = rest[1:]
		}
		pkg := pkgArg(map[string]bool{"--from": false, "--python": true, "--with": true})
		for i, a := range rest {
			if a == "--from" && i+1 < len(rest) {
				pkg = rest[i+1]
			}
		}
		if pkg != "" && !strings.Contains(pkg, "==") && !strings.Contains(pkg, "@") {
			return fmt.Sprintf("Runs %s through %s without a pinned version", pkg, name)
		}
	case (name == "docker" || name == "podman") && len(rest) > 0 && rest[0] == "run":
		img := dockerImage(rest[1:])
		if img == "" || strings.Contains(img, "@sha256:") {
			return ""
		}
		last := img[strings.LastIndexByte(img, '/')+1:]
		if !strings.Contains(last, ":") || strings.HasSuffix(last, ":latest") {
			return fmt.Sprintf("Runs the image %s without a pinned tag or digest", img)
		}
	}
	return ""
}

var dockerValueFlags = map[string]bool{
	"-e": true, "--env": true, "-v": true, "--volume": true, "--mount": true, "--name": true, "-p": true, "--publish": true,
	"--network": true, "--net": true, "-w": true, "--workdir": true, "-u": true, "--user": true, "--env-file": true,
	"--entrypoint": true, "--pid": true, "-l": true, "--label": true, "--platform": true, "-h": true, "--hostname": true,
	"--cap-add": true, "--cap-drop": true, "--add-host": true, "--security-opt": true, "--memory": true, "-m": true,
}

func dockerImage(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			if dockerValueFlags[a] {
				i++
			}
			continue
		}
		return a
	}
	return ""
}

func dockerBroad(argv []string, home string) string {
	name := argv[0]
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	if (name != "docker" && name != "podman") || len(argv) < 2 || argv[1] != "run" {
		return ""
	}
	var hits []string
	args := argv[2:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		switch {
		case a == "--privileged":
			hits = append(hits, "--privileged")
		case (a == "--network" || a == "--net") && next == "host", a == "--network=host", a == "--net=host":
			hits = append(hits, "host networking")
		case a == "--pid" && next == "host", a == "--pid=host":
			hits = append(hits, "the host PID namespace")
		case a == "-v" || a == "--volume" || a == "--mount" || strings.HasPrefix(a, "--volume=") || strings.HasPrefix(a, "--mount="):
			spec := next
			if strings.Contains(a, "=") {
				spec = a[strings.IndexByte(a, '=')+1:]
			}
			src := mountSource(spec)
			if src == "/" || src == "~" || src == "$HOME" || src == "${HOME}" || (home != "" && src == home) || strings.HasSuffix(src, "/var/run/docker.sock") || src == "/run/docker.sock" {
				hits = append(hits, "a mount of "+src)
			}
		}
	}
	if len(hits) == 0 {
		return ""
	}
	sort.Strings(hits)
	return "Runs a container with " + strings.Join(hits, ", ")
}

func mountSource(spec string) string {
	if strings.Contains(spec, "source=") || strings.Contains(spec, "src=") {
		for _, kv := range strings.Split(spec, ",") {
			if strings.HasPrefix(kv, "source=") || strings.HasPrefix(kv, "src=") {
				return strings.TrimRight(kv[strings.IndexByte(kv, '=')+1:], "/")
			}
		}
	}
	src := spec
	if i := strings.IndexByte(spec, ':'); i >= 0 {
		src = spec[:i]
	}
	if src != "/" {
		src = strings.TrimRight(src, "/")
	}
	return src
}
