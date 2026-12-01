// Package model holds the types shared by every vetkit package: components,
// commands, findings, capabilities, severities and rule metadata.
package model

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Severity orders findings from Info (lowest) to Critical (highest).
type Severity int

// Severities, lowest first.
const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < Info || s > Critical {
		return "none"
	}
	return severityNames[s]
}

// ParseSeverity parses a severity name. "none" parses to -1, which no finding reaches.
func ParseSeverity(name string) (Severity, error) {
	if name == "none" {
		return Severity(-1), nil
	}
	for i, n := range severityNames {
		if n == name {
			return Severity(i), nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q", name)
}

// MarshalJSON writes the severity name.
func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// UnmarshalJSON reads a severity name.
func (s *Severity) UnmarshalJSON(b []byte) error {
	var name string
	if err := json.Unmarshal(b, &name); err != nil {
		return fmt.Errorf("decoding severity: %w", err)
	}
	v, err := ParseSeverity(name)
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Capability names what a component can do. The names are public API.
type Capability string

// Capabilities (SPEC §5.1).
const (
	CapNetwork        Capability = "network"
	CapReadsSecrets   Capability = "reads-secrets"
	CapDownloadExec   Capability = "download-exec"
	CapObfuscatedExec Capability = "obfuscated-exec"
	CapPersistence    Capability = "persistence"
	CapAgentConfig    Capability = "agent-config"
	CapPrivilege      Capability = "privilege"
	CapDestructive    Capability = "destructive"
	CapHiddenText     Capability = "hidden-text"
	CapEventExport    Capability = "event-export"
	CapEnvInjection   Capability = "env-injection"
	CapUnpinnedCode   Capability = "unpinned-code"
	CapInlineSecret   Capability = "inline-secret"
	CapBroadAccess    Capability = "broad-access"
	CapNameSquat      Capability = "name-squat"
	CapExec           Capability = "exec"
	CapOpaque         Capability = "opaque"
)

// Agents.
const (
	AgentClaudeCode = "claude-code"
	AgentCodex      = "codex"
	AgentOpenClaw   = "openclaw"
	AgentGeneric    = "generic"
)

// Component kinds.
const (
	KindHook         = "hook"
	KindSkill        = "skill"
	KindCommand      = "command"
	KindAgent        = "agent"
	KindMCP          = "mcp"
	KindLSP          = "lsp"
	KindMonitor      = "monitor"
	KindBin          = "bin"
	KindSetting      = "setting"
	KindConfig       = "config"
	KindNotify       = "notify"
	KindInstructions = "instructions"
	KindPlugin       = "plugin"
	KindScript       = "script"
)

// Command origins (SPEC §4.3).
const (
	OriginHook            = "hook"
	OriginFrontmatterHook = "frontmatter-hook"
	OriginSetting         = "setting"
	OriginMCP             = "mcp"
	OriginMCPHeaders      = "mcp-headers"
	OriginLSP             = "lsp"
	OriginMonitor         = "monitor"
	OriginNotify          = "notify"
	OriginInject          = "inject"
	OriginInstructed      = "instructed"
	OriginScript          = "script"
	OriginInlineCode      = "inline-code"
)

// Location points into a file. File is absolute inside vetkit and made
// relative only when printed.
type Location struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Col  int    `json:"column"`
}

// Command is something a component runs or tells the agent to run.
type Command struct {
	Origin string            `json:"origin"`
	Shell  string            `json:"shell,omitempty"`
	Argv   []string          `json:"argv,omitempty"`
	Lang   string            `json:"lang,omitempty"`
	Env    map[string]string `json:"env,omitempty"`
	Where  Location          `json:"where"`
}

// Instructed reports whether the agent is told to run the command, rather
// than the command running directly.
func (c Command) Instructed() bool {
	return c.Origin == OriginInstructed || c.Origin == OriginInject
}

// Text is extra text to scan with the hidden-text rules, such as a prompt hook.
type Text struct {
	Body  string
	Where Location
}

// Component is one thing that can run code or steer the agent.
type Component struct {
	ID, Agent, Scope, Kind, Name string
	Agents                       []string       // every agent that loads it
	Source                       Location       // where it is declared
	Base                         string         // scan root that printed paths are relative to
	Root                         string         // directory whose files belong to it; empty when none
	Files                        []string       // absolute paths to hash
	ScanFiles                    []string       // files to analyze; nil means Files
	Commands                     []Command      // commands it runs or tells the agent to run
	Texts                        []Text         // extra text for the hidden-text rules
	Config                       map[string]any // the declaring config fragment
	KeyLines                     map[string]int // JSON pointer within the source file to line
	OutsideRefs                  []Evidence     // scripts run from outside the component's roots
	Parent                       string         // plugin component ID, for plugin children
	Enabled                      *bool          // plugin enabled state when known
}

// AnalyzedFiles returns the files analyzers read.
func (c *Component) AnalyzedFiles() []string {
	if c.ScanFiles != nil {
		return c.ScanFiles
	}
	return c.Files
}

// HasAgent reports whether the component is loaded by agent a.
func (c *Component) HasAgent(a string) bool {
	if c.Agent == a {
		return true
	}
	for _, x := range c.Agents {
		if x == a {
			return true
		}
	}
	return false
}

// MakeID builds a component ID.
func MakeID(agent, scope, kind, name string) string {
	return agent + ":" + scope + ":" + kind + ":" + name
}

// Evidence is one place that supports a finding.
type Evidence struct {
	Location
	Snippet string `json:"snippet"`
	Note    string `json:"note"`
}

// Finding is a rule match on a component.
type Finding struct {
	Rule           string
	Severity       Severity
	Component      string
	Title, Detail  string
	Capabilities   []Capability
	Evidence       []Evidence
	Suppressed     bool
	SuppressReason string
	// Subjects are the paths or hosts the finding is about. VK205 combines them.
	Subjects []string
}

// Warning records a file or directory that was skipped or unreadable.
type Warning struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// SortCapabilities sorts and dedupes a capability list.
func SortCapabilities(cs []Capability) []Capability {
	seen := map[Capability]bool{}
	out := make([]Capability, 0, len(cs))
	for _, c := range cs {
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// CapabilityStrings converts capabilities to strings.
func CapabilityStrings(cs []Capability) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = string(c)
	}
	return out
}

// LowerFirst lowercases the first letter of s.
func LowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}
