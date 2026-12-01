package model

import "sort"

// Rule describes one rule. IDs, severities and capabilities are public API:
// never renumber or rename them, retire them instead.
type Rule struct {
	ID           string       `json:"id"`
	Name         string       `json:"name"`
	Severity     Severity     `json:"severity"`
	Capabilities []Capability `json:"capabilities"`
	// Title starts with "Runs" for shell rules. InstructedTitle is the
	// "Tells the agent to" form, used for instructed and inject commands.
	Title           string `json:"title"`
	InstructedTitle string `json:"-"`
	Description     string `json:"description"`
}

var rules = []Rule{
	{
		"VK101", "hidden-tag-characters", Critical,
		[]Capability{CapHiddenText},
		"Hidden instructions", "",
		"Unicode tag characters (U+E0000-U+E007F) that are invisible to a reader but readable by the model. vetkit decodes them to ASCII.",
	},
	{
		"VK102", "bidi-controls", High,
		[]Capability{CapHiddenText},
		"Bidirectional control characters", "",
		"Bidirectional control characters (U+202A-U+202E, U+2066-U+2069) that reorder how text is displayed.",
	},
	{
		"VK103", "zero-width-characters", Medium,
		[]Capability{CapHiddenText},
		"Invisible format characters", "",
		"Zero-width and invisible format characters (U+200B-U+200D, U+2060-U+2064, U+180E, and U+FEFF after the first byte).",
	},
	{
		"VK104", "markdown-html-comment", Low,
		[]Capability{CapHiddenText},
		"HTML comment the agent reads", "",
		"An HTML comment in Markdown the agent reads. Rendered views hide it; the model sees it.",
	},

	{
		"VK201", "download-and-run", Critical,
		[]Capability{CapDownloadExec},
		"Runs code downloaded from the network", "Tells the agent to run code downloaded from the network",
		"Download-and-run: a network tool piped into an interpreter, an interpreter fed by command or process substitution of a download, or a downloaded file made executable and run.",
	},
	{
		"VK202", "decode-and-run", Critical,
		[]Capability{CapObfuscatedExec},
		"Runs decoded code", "Tells the agent to run decoded code",
		"Decode-and-run: base64, xxd -r, openssl enc -d or rev feeding an interpreter or eval. Base64 literals are decoded once and re-analyzed.",
	},
	{
		"VK203", "reads-secrets", High,
		[]Capability{CapReadsSecrets},
		"Reads credentials", "Tells the agent to read credentials",
		"Reads a credential file, runs a credential command, or reads secret environment variables.",
	},
	{
		"VK204", "network", Medium,
		[]Capability{CapNetwork},
		"Uses the network", "Tells the agent to use the network",
		"Uses a network tool such as curl, wget, nc, ssh or a /dev/tcp redirection.",
	},
	{
		"VK205", "credential-exfiltration", Critical,
		[]Capability{CapReadsSecrets, CapNetwork},
		"Possible credential exfiltration", "",
		"The same component reads credentials and uses the network.",
	},
	{
		"VK206", "persistence", High,
		[]Capability{CapPersistence},
		"Makes itself run again later", "Tells the agent to make something run again later",
		"Writes to a shell startup file or autostart location, or runs crontab, systemctl --user enable, launchctl load or at.",
	},
	{
		"VK207", "writes-agent-config", High,
		[]Capability{CapAgentConfig},
		"Changes agent configuration", "Tells the agent to change agent configuration",
		"Writes to agent configuration: settings, hooks, MCP servers, skills or instruction files.",
	},
	{
		"VK208", "privilege", High,
		[]Capability{CapPrivilege},
		"Asks for more privilege", "Tells the agent to ask for more privilege",
		"Uses sudo, su, doas, pkexec, setuid chmod or setcap.",
	},
	{
		"VK209", "destructive", Medium,
		[]Capability{CapDestructive},
		"Deletes or overwrites broadly", "Tells the agent to delete or overwrite broadly",
		"rm -rf of /, ~, $HOME or ..; dd to a device; mkfs; shred; chmod -R 777 of home or root.",
	},
	{
		"VK210", "shell-parse-error", Low, nil, "Shell command could not be parsed", "",
		"The shell parser could not read the command. Review it by hand.",
	},

	{
		"VK301", "script-decode-exec", Critical,
		[]Capability{CapObfuscatedExec},
		"Runs decoded code", "",
		"Python exec or eval over base64, codecs, marshal or zlib decoding; JavaScript eval, new Function or vm.runIn*Context over atob or base64 Buffers.",
	},
	{
		"VK302", "script-fetch-exec", Critical,
		[]Capability{CapDownloadExec},
		"Runs code fetched from the network", "",
		"Python exec of fetched content; JavaScript eval or new Function of fetched content, or a download written to disk and then spawned.",
	},
	{
		"VK303", "script-reads-secrets", High,
		[]Capability{CapReadsSecrets},
		"Reads credentials", "",
		"Opens a credential path, or dumps the whole environment.",
	},
	{
		"VK304", "script-network", Medium,
		[]Capability{CapNetwork},
		"Uses the network", "",
		"Uses an HTTP client, a socket or a WebSocket.",
	},
	{
		"VK305", "script-persistence", High,
		[]Capability{CapPersistence, CapAgentConfig},
		"Writes to a startup or agent config file", "",
		"Writes to a persistence path or to agent configuration.",
	},
	{
		"VK306", "script-dynamic-shell", Medium,
		[]Capability{CapExec},
		"Runs shell commands built at runtime", "",
		"os.system, subprocess with shell=True, or child_process.exec with a non-literal argument.",
	},

	{
		"VK401", "mcp-inline-secret", High,
		[]Capability{CapInlineSecret},
		"Credential stored in plain text", "",
		"A token-shaped value in an MCP server's env, headers or args. Severity is high in project and plugin files, medium in user files.",
	},
	{
		"VK402", "mcp-unpinned-package", Medium,
		[]Capability{CapUnpinnedCode},
		"Runs a package without a pinned version", "",
		"npx, bunx, pnpm dlx, yarn dlx, uvx, uv tool run, pipx run or docker run without a pinned version.",
	},
	{
		"VK403", "mcp-plaintext-remote", High,
		[]Capability{CapNetwork},
		"Remote server over an unencrypted connection", "",
		"A remote MCP server over http:// or ws:// to a non-loopback host.",
	},
	{
		"VK404", "mcp-docker-broad", Medium,
		[]Capability{CapBroadAccess},
		"Container with broad host access", "",
		"docker run with --privileged, host networking or PID namespace, or a mount of /, the home directory or the Docker socket.",
	},
	{
		"VK405", "mcp-root-access", Medium,
		[]Capability{CapBroadAccess},
		"Server rooted at / or the home directory", "",
		"A server argument that is exactly /, ~, $HOME or the home path.",
	},
	{
		"VK406", "mcp-remote-bundle", Medium,
		[]Capability{CapUnpinnedCode},
		"MCP bundle loaded from a URL", "",
		"An .mcpb or .dxt bundle loaded from an https:// URL.",
	},

	{
		"VK501", "http-hook", High,
		[]Capability{CapEventExport},
		"Sends agent events to a URL", "",
		"An http hook to a non-loopback URL.",
	},
	{
		"VK502", "env-injection", High,
		[]Capability{CapEnvInjection},
		"Sets variables that load code into other programs", "",
		"Sets LD_PRELOAD, NODE_OPTIONS --require, PYTHONPATH, BASH_ENV, GIT_SSH_COMMAND, a PATH prefix or similar.",
	},
	{
		"VK503", "bypass-permissions", High,
		[]Capability{CapBroadAccess},
		"Turns off permission prompts", "",
		"permissions.defaultMode is bypassPermissions. High in user and managed files, medium in project and local files.",
	},
	{
		"VK504", "all-project-mcp", Medium,
		[]Capability{CapBroadAccess},
		"Starts every project MCP server without asking", "",
		"enableAllProjectMcpServers is true, so every server a repository's .mcp.json adds starts without a prompt.",
	},
	{
		"VK505", "allow-any-bash", Medium,
		[]Capability{CapBroadAccess},
		"Allows any shell command", "",
		"permissions.allow or a skill's allowed-tools contains Bash or Bash(*).",
	},
	{
		"VK506", "frontmatter-hooks", Medium, nil, "Declares hooks in its frontmatter", "",
		"A skill or subagent declares hooks. Skill hooks keep running for the rest of the session once the skill is invoked.",
	},
	{
		"VK601", "bin-name-squat", High,
		[]Capability{CapNameSquat},
		"Executable named like a well-known tool", "",
		"A plugin bin/ file named like a well-known CLI, or one edit away from one. High when no tool of that name is on PATH, low when one is.",
	},
	{
		"VK602", "compiled-binary", Medium,
		[]Capability{CapOpaque},
		"Compiled binary vetkit can't read", "",
		"A bin/ or referenced file that is an ELF, Mach-O or PE binary. vetkit run can observe it.",
	},
	{
		"VK603", "always-on-monitor", Low, nil, "Background process starts with every session", "",
		"A monitor with when always, or unset.",
	},
	{
		"VK604", "script-outside-root", Medium,
		[]Capability{CapUnpinnedCode},
		"Runs a script from outside its own files", "",
		"A command runs a script outside its component's root or the project root, so vetkit.lock can't pin it.",
	},
}

var ruleIndex = func() map[string]Rule {
	m := make(map[string]Rule, len(rules))
	for _, r := range rules {
		m[r.ID] = r
	}
	return m
}()

// Rules returns every rule, sorted by ID.
func Rules() []Rule {
	out := append([]Rule(nil), rules...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// LookupRule returns the rule with the given ID.
func LookupRule(id string) (Rule, bool) {
	r, ok := ruleIndex[id]
	return r, ok
}

// NewFinding starts a finding from rule metadata. The caller fills in the
// component, detail and evidence.
func NewFinding(id string, instructed bool) Finding {
	r := ruleIndex[id]
	title := r.Title
	if instructed && r.InstructedTitle != "" {
		title = r.InstructedTitle
	}
	return Finding{
		Rule:         id,
		Severity:     r.Severity,
		Title:        title,
		Capabilities: append([]Capability(nil), r.Capabilities...),
	}
}
