package shell

import (
	"path"
	"regexp"
	"strings"
)

// Shared lists (SPEC §5.2).

var credentialPrefixes = []string{
	".ssh/", ".aws/", ".config/gcloud/", ".azure/", ".config/gh/", ".gnupg/", ".password-store/",
	".config/google-chrome/", ".mozilla/firefox/", "Library/Application Support/Google/Chrome/", "Library/Keychains/",
}

var credentialFiles = []string{
	".git-credentials", ".netrc", ".npmrc", ".yarnrc.yml", ".pypirc", ".docker/config.json", ".kube/config",
	".claude/.credentials.json", ".claude.json", ".codex/auth.json",
}

var startupFiles = []string{".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zshenv", ".config/fish/config.fish"}

var autostartPrefixes = []string{".config/autostart/", ".config/systemd/user/", "Library/LaunchAgents/"}

var networkTools = map[string]bool{
	"curl": true, "wget": true, "nc": true, "ncat": true, "netcat": true, "socat": true, "telnet": true,
	"ftp": true, "tftp": true, "aria2c": true, "ssh": true, "scp": true, "sftp": true,
}

// fetchTools download content that can be piped into an interpreter.
var fetchTools = map[string]bool{"curl": true, "wget": true, "aria2c": true, "nc": true, "ncat": true, "netcat": true, "socat": true, "ftp": true, "tftp": true}

var interpreters = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true, "python": true, "python3": true,
	"perl": true, "ruby": true, "node": true, "php": true, "pwsh": true, "osascript": true,
}

var secretEnvRe = regexp.MustCompile(`(?i)(TOKEN|SECRET|PASSW(OR)?D|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL)`)

// homeRel returns the home-relative part of a rendered path ("~/x" -> "x"),
// accepting /home/<user>/, /root/ and /Users/<user>/ too.
func homeRel(p string) (string, bool) {
	switch {
	case p == "~":
		return "", true
	case strings.HasPrefix(p, "~/"):
		return p[2:], true
	case strings.HasPrefix(p, "/root/"):
		return p[len("/root/"):], true
	case strings.HasPrefix(p, "/home/"), strings.HasPrefix(p, "/Users/"):
		rest := p[strings.Index(p[1:], "/")+2:]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			return rest[i+1:], true
		}
	}
	return "", false
}

func isInterpreter(name string) bool {
	return interpreters[name] || strings.HasPrefix(name, "python3.")
}

// isCredentialPath reports whether a rendered path names a credential.
func isCredentialPath(p string) bool {
	p = cleanPath(p)
	if p == "/etc/shadow" {
		return true
	}
	if strings.HasPrefix(p, "/proc/") && strings.HasSuffix(p, "/environ") {
		return true
	}
	base := path.Base(p)
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return true
	}
	rel, ok := homeRel(p)
	if !ok {
		return false
	}
	for _, pre := range credentialPrefixes {
		if strings.HasPrefix(rel, pre) || rel+"/" == pre {
			return true
		}
	}
	for _, f := range credentialFiles {
		if rel == f {
			return true
		}
	}
	return false
}

// isPersistencePath reports whether writing p makes code run again later.
func isPersistencePath(p string) bool {
	p = cleanPath(p)
	if strings.HasPrefix(p, "/etc/cron") || strings.HasPrefix(p, "/etc/profile.d/") || strings.HasPrefix(p, "/var/spool/cron") {
		return true
	}
	rel, ok := homeRel(p)
	if !ok {
		return false
	}
	for _, f := range startupFiles {
		if rel == f {
			return true
		}
	}
	if rel == ".ssh/authorized_keys" {
		return true
	}
	for _, pre := range autostartPrefixes {
		if strings.HasPrefix(rel, pre) || rel+"/" == pre {
			return true
		}
	}
	return false
}

// isAgentConfigPath reports whether p is agent configuration.
func isAgentConfigPath(p string) bool {
	p = cleanPath(p)
	segs := strings.Split(p, "/")
	for i, s := range segs {
		switch s {
		case ".claude", ".codex", ".openclaw":
			return true
		case ".claude.json", ".mcp.json", "CLAUDE.md", "AGENTS.md":
			return i == len(segs)-1
		case ".agents":
			return i+1 < len(segs) && segs[i+1] == "skills"
		}
	}
	return false
}

func cleanPath(p string) string {
	if p == "" {
		return p
	}
	prefix := ""
	if strings.HasPrefix(p, "~/") {
		prefix, p = "~/", p[2:]
	}
	c := path.Clean(p)
	if strings.HasSuffix(p, "/") && c != "/" {
		c += "/"
	}
	return prefix + c
}

// IsCredentialPath is exported for the script analyzer.
func IsCredentialPath(p string) bool { return isCredentialPath(normalizeHome(p)) }

// IsPersistencePath is exported for the script analyzer.
func IsPersistencePath(p string) bool { return isPersistencePath(normalizeHome(p)) }

// IsAgentConfigPath is exported for the script analyzer.
func IsAgentConfigPath(p string) bool { return isAgentConfigPath(normalizeHome(p)) }

func normalizeHome(p string) string {
	for _, pre := range []string{"$HOME/", "${HOME}/", "%USERPROFILE%/"} {
		if strings.HasPrefix(p, pre) {
			return "~/" + p[len(pre):]
		}
	}
	return p
}

// SecretEnvName reports whether an environment variable name looks secret.
func SecretEnvName(name string) bool { return secretEnvRe.MatchString(name) }

var urlRe = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://(?:[^/\s:@]+(?::[^/\s@]*)?@)?(\[[0-9a-f:]+\]|[^/\s:?#'"]+)`)

// hostsIn extracts URL hosts from s.
func hostsIn(s string) []string {
	var out []string
	for _, m := range urlRe.FindAllStringSubmatch(s, -1) {
		h := strings.ToLower(m[1])
		if h != "" && !strings.ContainsAny(h, "$`") {
			out = append(out, h)
		}
	}
	return out
}

// HostsIn is exported for the script and config analyzers.
func HostsIn(s string) []string { return hostsIn(s) }
