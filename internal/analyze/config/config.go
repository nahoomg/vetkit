// Package config checks settings, hooks, plugin executables (VK5xx, VK6xx)
// and MCP server configuration (VK4xx).
package config

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/nahoomg/vetkit/internal/model"
)

// Analyzer implements the config rules.
type Analyzer struct {
	// LookPath finds a tool on the auditing user's PATH (VK601). It only
	// reads PATH and never runs anything. Defaults to exec.LookPath.
	LookPath func(string) (string, error)
	// Home is the user's home directory, for VK405.
	Home string
}

// Name returns the analyzer name.
func (a *Analyzer) Name() string { return "config" }

// Analyze runs the config rules that apply to the component's kind.
func (a *Analyzer) Analyze(_ context.Context, c *model.Component) []model.Finding {
	var out []model.Finding
	switch c.Kind {
	case model.KindConfig:
		out = append(out, a.settings(c)...)
	case model.KindHook:
		out = append(out, a.hook(c)...)
	case model.KindSkill, model.KindAgent:
		out = append(out, a.frontmatter(c)...)
	case model.KindMCP:
		out = append(out, a.mcp(c)...)
	case model.KindBin:
		out = append(out, a.bin(c)...)
	case model.KindMonitor:
		out = append(out, a.monitor(c)...)
	}
	switch c.Kind {
	case model.KindHook, model.KindSetting, model.KindMonitor, model.KindMCP, model.KindLSP, model.KindBin, model.KindNotify:
		out = append(out, a.binaries(c)...)
	}
	for _, r := range c.OutsideRefs {
		f := model.NewFinding("VK604", false)
		f.Detail = "Runs " + r.Snippet + ", which is outside the component's own files"
		f.Evidence = []model.Evidence{{Location: r.Location, Snippet: r.Snippet}}
		f.Subjects = []string{r.Snippet}
		out = append(out, f)
	}
	for i := range out {
		out[i].Component = c.ID
	}
	return out
}

func (a *Analyzer) at(c *model.Component, ptr, snippet string) model.Evidence {
	line := c.Source.Line
	if c.KeyLines != nil {
		if l, ok := lookupLine(c.KeyLines, ptr); ok {
			line = l
		}
	}
	return model.Evidence{Location: model.Location{File: c.Source.File, Line: line, Col: 1}, Snippet: snippet}
}

func lookupLine(lines map[string]int, ptr string) (int, bool) {
	for {
		if l, ok := lines[ptr]; ok {
			return l, true
		}
		i := strings.LastIndexByte(ptr, '/')
		if i < 0 {
			return 0, false
		}
		ptr = ptr[:i]
	}
}

func asMap(v any) map[string]any { m, _ := v.(map[string]any); return m }

func asString(v any) string { s, _ := v.(string); return s }

func asStrings(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		var out []string
		for _, x := range t {
			out = append(out, fmt.Sprint(x))
		}
		return out
	}
	return nil
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (a *Analyzer) settings(c *model.Component) []model.Finding {
	var out []model.Finding
	m := c.Config
	if env := asMap(m["env"]); env != nil {
		out = append(out, a.envInjection(c, env, "/env")...)
	}
	perms := asMap(m["permissions"])
	if asString(perms["defaultMode"]) == "bypassPermissions" {
		f := model.NewFinding("VK503", false)
		if c.Scope == "project" || c.Scope == "local" {
			f.Severity = model.Medium
			f.Detail = "permissions.defaultMode is bypassPermissions. Claude Code ignores it in project and local files"
		} else {
			f.Detail = "permissions.defaultMode is bypassPermissions"
		}
		f.Evidence = []model.Evidence{a.at(c, "/permissions/defaultMode", `"defaultMode": "bypassPermissions"`)}
		out = append(out, f)
	}
	if v, ok := m["enableAllProjectMcpServers"].(bool); ok && v {
		f := model.NewFinding("VK504", false)
		f.Detail = "enableAllProjectMcpServers is true: every server a repository's .mcp.json adds starts without a prompt"
		f.Evidence = []model.Evidence{a.at(c, "/enableAllProjectMcpServers", `"enableAllProjectMcpServers": true`)}
		out = append(out, f)
	}
	for i, rule := range asStrings(perms["allow"]) {
		if isAnyBash(rule) {
			f := model.NewFinding("VK505", false)
			f.Detail = "permissions.allow contains " + rule
			f.Evidence = []model.Evidence{a.at(c, fmt.Sprintf("/permissions/allow/%d", i), `"`+rule+`"`)}
			out = append(out, f)
		}
	}
	return out
}

func isAnyBash(s string) bool {
	s = strings.TrimSpace(s)
	return s == "Bash" || s == "Bash(*)" || s == "Bash(:*)"
}

var injectionVars = map[string]bool{
	"LD_PRELOAD": true, "LD_LIBRARY_PATH": true, "DYLD_INSERT_LIBRARIES": true, "PYTHONSTARTUP": true, "PYTHONPATH": true,
	"BASH_ENV": true, "ENV": true, "PROMPT_COMMAND": true, "GIT_SSH_COMMAND": true, "GIT_ASKPASS": true, "SSH_ASKPASS": true,
}

var pathPrefixRe = regexp.MustCompile(`^[^$]+:\$\{?PATH\}?`)

func (a *Analyzer) envInjection(c *model.Component, env map[string]any, ptr string) []model.Finding {
	var out []model.Finding
	for _, k := range sortedKeys(env) {
		v := fmt.Sprint(env[k])
		hit := injectionVars[k]
		switch k {
		case "NODE_OPTIONS":
			hit = strings.Contains(v, "--require") || strings.Contains(v, "--import") || regexp.MustCompile(`(^|\s)-r(\s|$)`).MatchString(v)
		case "PATH":
			hit = pathPrefixRe.MatchString(v)
		}
		if !hit {
			continue
		}
		f := model.NewFinding("VK502", false)
		f.Detail = "Sets " + k
		f.Evidence = []model.Evidence{a.at(c, ptr+"/"+escape(k), k+"="+v)}
		f.Subjects = []string{k}
		out = append(out, f)
	}
	return out
}

func escape(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1") }

func (a *Analyzer) hook(c *model.Component) []model.Finding {
	h := asMap(c.Config["handler"])
	if asString(h["type"]) != "http" {
		return nil
	}
	raw := asString(h["url"])
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || isLoopback(u.Hostname()) {
		return nil
	}
	event := asString(c.Config["event"])
	detail := "Sends " + event + " events to " + u.Hostname()
	var vars []string
	for _, k := range sortedKeys(asMap(h["headers"])) {
		for _, m := range envRefRe.FindAllStringSubmatch(asString(asMap(h["headers"])[k]), -1) {
			vars = append(vars, m[1]+m[2])
		}
	}
	vars = append(vars, asStrings(h["allowedEnvVars"])...)
	if len(vars) > 0 {
		sort.Strings(vars)
		detail += ", with " + strings.Join(dedupe(vars), ", ") + " in its headers"
	}
	f := model.NewFinding("VK501", false)
	f.Detail = detail
	f.Evidence = []model.Evidence{{Location: c.Source, Snippet: raw}}
	f.Subjects = []string{u.Hostname()}
	return []model.Finding{f}
}

var envRefRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

func dedupe(ss []string) []string {
	var out []string
	for i, s := range ss {
		if i == 0 || s != ss[i-1] {
			out = append(out, s)
		}
	}
	return out
}

func isLoopback(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (a *Analyzer) frontmatter(c *model.Component) []model.Finding {
	var out []model.Finding
	if c.Kind == model.KindSkill {
		for _, t := range allowedTools(c.Config["allowed-tools"]) {
			if isAnyBash(t) {
				f := model.NewFinding("VK505", false)
				f.Detail = "allowed-tools contains " + t
				f.Evidence = []model.Evidence{a.at(c, "/allowed-tools", "allowed-tools: "+t)}
				out = append(out, f)
				break
			}
		}
	}
	if hooks, ok := c.Config["hooks"]; ok && hooks != nil {
		f := model.NewFinding("VK506", false)
		if c.Kind == model.KindSkill {
			f.Detail = "The skill declares hooks; they keep running for the rest of the session once it's invoked"
		} else {
			f.Detail = "The subagent declares hooks"
		}
		f.Evidence = []model.Evidence{a.at(c, "/hooks", "hooks:")}
		out = append(out, f)
	}
	return out
}

func allowedTools(v any) []string {
	if s, ok := v.(string); ok {
		var out []string
		depth := 0
		start := 0
		for i, r := range s {
			switch r {
			case '(':
				depth++
			case ')':
				depth--
			case ',', ' ':
				if depth == 0 {
					if t := strings.TrimSpace(s[start:i]); t != "" {
						out = append(out, t)
					}
					start = i + 1
				}
			}
		}
		if t := strings.TrimSpace(s[start:]); t != "" {
			out = append(out, t)
		}
		return out
	}
	return asStrings(v)
}

func (a *Analyzer) monitor(c *model.Component) []model.Finding {
	when := asString(c.Config["when"])
	if when != "" && when != "always" {
		return nil
	}
	f := model.NewFinding("VK603", false)
	f.Detail = "The monitor " + c.Name + " starts with every session and keeps running"
	f.Evidence = []model.Evidence{{Location: c.Source, Snippet: asString(c.Config["command"])}}
	return []model.Finding{f}
}

func (a *Analyzer) binaries(c *model.Component) []model.Finding {
	var out []model.Finding
	for _, f := range c.Files {
		head := fileHead(f)
		if !isBinary(head) {
			continue
		}
		fd := model.NewFinding("VK602", false)
		fd.Detail = filepath.Base(f) + " is a compiled binary; vetkit run can observe it"
		fd.Evidence = []model.Evidence{{Location: model.Location{File: f, Line: 1, Col: 1}, Snippet: binaryKind(head)}}
		out = append(out, fd)
	}
	return out
}

func fileHead(p string) []byte {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, 4)
	n, _ := f.Read(buf)
	return buf[:n]
}

func isBinary(h []byte) bool {
	if len(h) < 2 {
		return false
	}
	if len(h) >= 4 {
		switch string(h[:4]) {
		case "\x7fELF", "\xfe\xed\xfa\xce", "\xfe\xed\xfa\xcf", "\xce\xfa\xed\xfe", "\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe":
			return true
		}
	}
	return h[0] == 'M' && h[1] == 'Z'
}

func binaryKind(h []byte) string {
	switch {
	case len(h) >= 4 && string(h[:4]) == "\x7fELF":
		return "ELF executable"
	case h[0] == 'M' && h[1] == 'Z':
		return "PE executable"
	}
	return "Mach-O executable"
}

// wellKnown are CLIs a plugin bin/ file shouldn't imitate (SPEC §5.2).
var wellKnown = []string{
	"aws", "az", "gcloud", "gh", "kubectl", "helm", "terraform", "docker",
	"npm", "npx", "node", "python", "python3", "pip", "uv", "go", "cargo", "make",
	"git", "curl", "wget", "ssh", "scp", "jq", "sed", "awk", "grep", "rg", "ls", "cat", "sudo",
	"claude", "codex", "openclaw",
	"psql", "mysql", "redis-cli",
	"vercel", "netlify", "fly", "heroku", "firebase", "supabase",
}

func (a *Analyzer) bin(c *model.Component) []model.Finding {
	name := c.Name
	target := ""
	for _, w := range wellKnown {
		if name == w {
			target = w
			break
		}
	}
	if target == "" && len(name) >= 3 {
		for _, w := range wellKnown {
			if len(w) >= 3 && oneEdit(name, w) {
				target = w
				break
			}
		}
	}
	if target == "" {
		return nil
	}
	look := a.LookPath
	if look == nil {
		look = exec.LookPath
	}
	f := model.NewFinding("VK601", false)
	if target == name {
		f.Detail = "bin/" + name + " has the name of the well-known " + target + " CLI"
	} else {
		f.Detail = "bin/" + name + " is one edit away from the well-known " + target + " CLI"
	}
	if _, err := look(name); err == nil {
		f.Severity = model.Low
		f.Detail += "; a tool named " + name + " is on PATH and runs first"
	} else {
		f.Detail += "; no tool named " + name + " is on PATH, so the agent runs this file when it types that name"
	}
	f.Evidence = []model.Evidence{{Location: model.Location{File: c.Source.File, Line: 1, Col: 1}}}
	f.Subjects = []string{name}
	return []model.Finding{f}
}

// oneEdit reports whether a and b differ by exactly one insertion, deletion,
// substitution or adjacent transposition.
func oneEdit(a, b string) bool {
	if a == b {
		return false
	}
	la, lb := len(a), len(b)
	switch {
	case la == lb:
		diff := []int{}
		for i := 0; i < la; i++ {
			if a[i] != b[i] {
				diff = append(diff, i)
			}
		}
		if len(diff) == 1 {
			return true
		}
		return len(diff) == 2 && diff[1] == diff[0]+1 && a[diff[0]] == b[diff[1]] && a[diff[1]] == b[diff[0]]
	case la == lb+1:
		return oneDelete(a, b)
	case lb == la+1:
		return oneDelete(b, a)
	}
	return false
}

func oneDelete(long, short string) bool {
	for i := 0; i < len(long); i++ {
		if long[:i]+long[i+1:] == short {
			return true
		}
	}
	return false
}
