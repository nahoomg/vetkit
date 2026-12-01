package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/nahoomg/vetkit/internal/analyze"
	"github.com/nahoomg/vetkit/internal/discover/common"
	"github.com/nahoomg/vetkit/internal/model"
)

// JSONTool names the tool in JSON output.
type JSONTool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// JSONScanned summarizes the scan.
type JSONScanned struct {
	Components int             `json:"components"`
	Agents     map[string]int  `json:"agents"`
	Skipped    []model.Warning `json:"skipped"`
}

// JSONComponent is one component in JSON output.
type JSONComponent struct {
	ID           string   `json:"id"`
	Agent        string   `json:"agent"`
	Agents       []string `json:"agents,omitempty"`
	Scope        string   `json:"scope"`
	Kind         string   `json:"kind"`
	Name         string   `json:"name"`
	Source       string   `json:"source"`
	Line         int      `json:"line"`
	Capabilities []string `json:"capabilities"`
	MaxSeverity  string   `json:"max_severity"`
}

// JSONFinding is one finding in JSON output.
type JSONFinding struct {
	Rule           string           `json:"rule"`
	Severity       string           `json:"severity"`
	Component      string           `json:"component"`
	Title          string           `json:"title"`
	Detail         string           `json:"detail"`
	Capabilities   []string         `json:"capabilities"`
	Evidence       []model.Evidence `json:"evidence"`
	Suppressed     bool             `json:"suppressed"`
	SuppressReason string           `json:"suppress_reason"`
}

// JSONSummary counts findings.
type JSONSummary struct {
	Critical   int    `json:"critical"`
	High       int    `json:"high"`
	Medium     int    `json:"medium"`
	Low        int    `json:"low"`
	Info       int    `json:"info"`
	Suppressed int    `json:"suppressed"`
	FailOn     string `json:"fail_on"`
	Failed     bool   `json:"failed"`
}

// JSONAudit is the whole `audit --format json` document (SPEC §4.6).
type JSONAudit struct {
	Tool       JSONTool        `json:"tool"`
	Scanned    JSONScanned     `json:"scanned"`
	Components []JSONComponent `json:"components"`
	Findings   []JSONFinding   `json:"findings"`
	Summary    JSONSummary     `json:"summary"`
}

// BuildJSON converts an audit into its JSON document. Paths are relative to
// the scan root, and home paths start with ~/.
func BuildJSON(a Audit) JSONAudit {
	res := a.Result
	paths := NewPaths(a.Home, res.Components)
	doc := JSONAudit{
		Tool:       JSONTool{Name: "vetkit", Version: a.Version},
		Scanned:    JSONScanned{Components: len(res.Components), Agents: map[string]int{}, Skipped: []model.Warning{}},
		Components: []JSONComponent{},
		Findings:   []JSONFinding{},
	}
	for _, s := range a.Skipped {
		doc.Scanned.Skipped = append(doc.Scanned.Skipped, model.Warning{Path: common.Display(s.Path, "", a.Home), Reason: s.Reason})
	}
	for _, c := range res.Components {
		doc.Scanned.Agents[c.Agent]++
		sum := res.Summary[c.ID]
		var agents []string
		if len(c.Agents) > 1 {
			agents = append([]string{}, c.Agents...)
			sort.Strings(agents)
		}
		doc.Components = append(doc.Components, JSONComponent{
			ID: c.ID, Agent: c.Agent, Agents: agents, Scope: c.Scope, Kind: c.Kind, Name: c.Name,
			Source: paths.Rel(c.ID, c.Source.File), Line: c.Source.Line,
			Capabilities: nonNil(model.CapabilityStrings(sum.Capabilities)), MaxSeverity: sum.MaxSeverity.String(),
		})
	}
	for _, f := range res.Findings {
		ev := make([]model.Evidence, len(f.Evidence))
		for i, e := range f.Evidence {
			e.File = paths.Rel(f.Component, e.File)
			e.Snippet, e.Note = Sanitize(e.Snippet), Sanitize(e.Note)
			ev[i] = e
		}
		doc.Findings = append(doc.Findings, JSONFinding{
			Rule: f.Rule, Severity: f.Severity.String(), Component: f.Component, Title: Sanitize(f.Title), Detail: Sanitize(f.Detail),
			Capabilities: nonNil(model.CapabilityStrings(f.Capabilities)), Evidence: ev,
			Suppressed: f.Suppressed, SuppressReason: f.SuppressReason,
		})
	}
	counts, sup := analyze.Counts(res.Findings)
	doc.Summary = JSONSummary{
		Critical: counts[model.Critical], High: counts[model.High], Medium: counts[model.Medium],
		Low: counts[model.Low], Info: counts[model.Info], Suppressed: sup,
		FailOn: a.FailOn.String(), Failed: a.Failed(),
	}
	return doc
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// WriteJSON writes the audit as indented JSON.
func WriteJSON(w io.Writer, a Audit) error {
	return encode(w, BuildJSON(a))
}

func encode(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("writing JSON: %w", err)
	}
	return nil
}

// Encode writes v as indented JSON.
func Encode(w io.Writer, v any) error { return encode(w, v) }
