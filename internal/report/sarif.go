package report

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"sort"
	"strings"

	"github.com/nahoomg/vetkit/internal/model"
)

// RepoURL is the informationUri in SARIF output.
const RepoURL = "https://github.com/nahoomg/vetkit"

// SARIF 2.1.0 document types (SPEC §4.8).
type (
	sarifDoc struct {
		Schema  string     `json:"$schema"`
		Version string     `json:"version"`
		Runs    []sarifRun `json:"runs"`
	}
	sarifRun struct {
		Tool    sarifTool     `json:"tool"`
		Results []sarifResult `json:"results"`
	}
	sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}
	sarifDriver struct {
		Name           string      `json:"name"`
		Version        string      `json:"version"`
		InformationURI string      `json:"informationUri"`
		Rules          []sarifRule `json:"rules"`
	}
	sarifText struct {
		Text string `json:"text"`
	}
	sarifRule struct {
		ID                   string         `json:"id"`
		Name                 string         `json:"name"`
		ShortDescription     sarifText      `json:"shortDescription"`
		FullDescription      sarifText      `json:"fullDescription"`
		Help                 sarifText      `json:"help"`
		DefaultConfiguration sarifLevel     `json:"defaultConfiguration"`
		Properties           sarifRuleProps `json:"properties"`
	}
	sarifLevel struct {
		Level string `json:"level"`
	}
	sarifRuleProps struct {
		SecuritySeverity string   `json:"security-severity"`
		Tags             []string `json:"tags"`
	}
	sarifResult struct {
		RuleID              string             `json:"ruleId"`
		Level               string             `json:"level"`
		Message             sarifText          `json:"message"`
		Locations           []sarifLocation    `json:"locations"`
		PartialFingerprints map[string]string  `json:"partialFingerprints"`
		Suppressions        []sarifSuppression `json:"suppressions,omitempty"`
	}
	sarifLocation struct {
		PhysicalLocation sarifPhysical `json:"physicalLocation"`
	}
	sarifPhysical struct {
		ArtifactLocation sarifArtifact `json:"artifactLocation"`
		Region           sarifRegion   `json:"region"`
	}
	sarifArtifact struct {
		URI       string `json:"uri"`
		URIBaseID string `json:"uriBaseId,omitempty"`
	}
	sarifRegion struct {
		StartLine   int `json:"startLine"`
		StartColumn int `json:"startColumn"`
	}
	sarifSuppression struct {
		Kind          string `json:"kind"`
		Justification string `json:"justification"`
	}
)

func sarifLevelOf(s model.Severity) (string, string) {
	switch s {
	case model.Critical:
		return "error", "9.5"
	case model.High:
		return "error", "8.0"
	case model.Medium:
		return "warning", "5.5"
	case model.Low:
		return "note", "3.0"
	}
	return "note", "1.0"
}

// WriteSARIF writes findings as a SARIF 2.1.0 log.
func WriteSARIF(w io.Writer, version string, comps []model.Component, findings []model.Finding, home string) error {
	paths := NewPaths(home, comps)
	used := map[string]bool{}
	results := []sarifResult{}
	for _, f := range findings {
		used[f.Rule] = true
		level, _ := sarifLevelOf(f.Severity)
		msg := f.Title
		if f.Detail != "" {
			msg += ": " + f.Detail
		}
		uri, base := "", "%SRCROOT%"
		line, col := 1, 1
		snippet := ""
		if len(f.Evidence) > 0 {
			e := f.Evidence[0]
			uri = paths.Rel(f.Component, e.File)
			if e.Line > 0 {
				line = e.Line
			}
			if e.Col > 0 {
				col = e.Col
			}
			snippet = e.Snippet
		}
		if strings.HasPrefix(uri, "/") || strings.HasPrefix(uri, "~/") || uri == "" {
			base = ""
			if strings.HasPrefix(uri, "/") {
				uri = "file://" + uri
			}
		}
		sum := sha256.Sum256([]byte(f.Rule + "\x00" + f.Component + "\x00" + snippet))
		r := sarifResult{
			RuleID: f.Rule, Level: level, Message: sarifText{Text: Sanitize(msg)},
			Locations: []sarifLocation{{PhysicalLocation: sarifPhysical{
				ArtifactLocation: sarifArtifact{URI: uri, URIBaseID: base},
				Region:           sarifRegion{StartLine: line, StartColumn: col},
			}}},
			PartialFingerprints: map[string]string{"vetkit/v1": hex.EncodeToString(sum[:])},
		}
		if f.Suppressed {
			r.Suppressions = []sarifSuppression{{Kind: "external", Justification: f.SuppressReason}}
		}
		results = append(results, r)
	}
	ids := make([]string, 0, len(used))
	for id := range used {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rules := []sarifRule{}
	for _, id := range ids {
		meta, _ := model.LookupRule(id)
		level, sev := sarifLevelOf(meta.Severity)
		rules = append(rules, sarifRule{
			ID: id, Name: meta.Name,
			ShortDescription:     sarifText{Text: meta.Title},
			FullDescription:      sarifText{Text: meta.Description},
			Help:                 sarifText{Text: meta.Description + " Run `vetkit rules` for every rule, and `vetkit run` to observe a component in a sandbox."},
			DefaultConfiguration: sarifLevel{Level: level},
			Properties:           sarifRuleProps{SecuritySeverity: sev, Tags: []string{"security"}},
		})
	}
	doc := sarifDoc{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: "vetkit", Version: version, InformationURI: RepoURL, Rules: rules}},
			Results: results,
		}},
	}
	return encode(w, doc)
}
