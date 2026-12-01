package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/nahoomg/vetkit/internal/lock"
	"github.com/nahoomg/vetkit/internal/model"
)

// WriteDiff renders `vetkit diff` text output (SPEC §4.7). Added and
// changed components get their findings printed, as in audit.
func WriteDiff(w io.Writer, changes []lock.Change, lockName string, a Audit) {
	if len(changes) == 0 {
		_, _ = fmt.Fprintf(w, "No changes since %s\n", lockName)
		return
	}
	word := "changes"
	if len(changes) == 1 {
		word = "change"
	}
	_, _ = fmt.Fprintf(w, "vetkit diff · %d %s since %s\n\n", len(changes), word, lockName)
	comps := map[string]model.Component{}
	for _, c := range a.Result.Components {
		comps[c.ID] = c
	}
	pending := 0
	for _, ch := range changes {
		id := Sanitize(ch.ID)
		switch ch.Kind {
		case lock.Added:
			pending++
			caps := ""
			if len(ch.New.Capabilities) > 0 {
				caps = "   [" + strings.Join(ch.New.Capabilities, ", ") + "]"
			}
			sev := ""
			if ch.New.MaxSeverity != "" && ch.New.MaxSeverity != "none" {
				sev = "   " + ch.New.MaxSeverity
			}
			_, _ = fmt.Fprintf(w, "+ added    %s%s%s\n", id, caps, sev)
			if ch.New.Runs != "" {
				_, _ = fmt.Fprintf(w, "           runs: %s\n", truncate(Sanitize(ch.New.Runs), 160))
			}
		case lock.Changed:
			pending++
			var parts []string
			if n := len(ch.FilesChanged); n > 0 {
				parts = append(parts, plural(n, "file")+" changed")
			}
			if n := len(ch.FilesAdded); n > 0 {
				parts = append(parts, fmt.Sprintf("%d added", n))
			}
			if n := len(ch.FilesRemoved); n > 0 {
				parts = append(parts, fmt.Sprintf("%d removed", n))
			}
			if len(parts) == 0 {
				parts = append(parts, "configuration changed")
			}
			_, _ = fmt.Fprintf(w, "~ changed  %s   %s\n", id, strings.Join(parts, ", "))
			if len(ch.NewCapabilities) > 0 {
				_, _ = fmt.Fprintf(w, "           new capabilities: %s\n", strings.Join(ch.NewCapabilities, ", "))
			}
			for _, f := range ch.FilesAdded {
				_, _ = fmt.Fprintf(w, "           + %s\n", Sanitize(f))
			}
			for _, f := range ch.FilesChanged {
				_, _ = fmt.Fprintf(w, "           ~ %s\n", Sanitize(f))
			}
			for _, f := range ch.FilesRemoved {
				_, _ = fmt.Fprintf(w, "           - %s\n", Sanitize(f))
			}
		case lock.Removed:
			_, _ = fmt.Fprintf(w, "- removed  %s\n", id)
		}
	}
	// Findings for added and changed components.
	paths := NewPaths(a.Home, a.Result.Components)
	printed := false
	for _, ch := range changes {
		if ch.Kind == lock.Removed {
			continue
		}
		c, ok := comps[ch.ID]
		if !ok {
			continue
		}
		var fs []model.Finding
		for _, f := range a.Result.Findings {
			if f.Component == ch.ID && !f.Suppressed && (a.ShowAll || f.Severity >= model.Medium) {
				fs = append(fs, f)
			}
		}
		if len(fs) == 0 {
			continue
		}
		if !printed {
			_, _ = fmt.Fprintln(w)
			printed = true
		}
		_, _ = fmt.Fprintf(w, "%s  %s\n", sevLabel(a.Result.Summary[c.ID].MaxSeverity, a.Color), ComponentLabel(c, a.Home))
		for _, f := range fs {
			writeFinding(w, f, paths, a.Color)
		}
	}
	_, _ = fmt.Fprintln(w)
	if pending > 0 {
		_, _ = fmt.Fprintf(w, "%d need approval: review them, then run vetkit lock.\n", pending)
	} else {
		_, _ = fmt.Fprintln(w, "Only removals: nothing needs approval. Run vetkit lock to record them.")
	}
}

func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// DiffJSON is the `diff --format json` document.
type DiffJSON struct {
	Lockfile string        `json:"lockfile"`
	Changes  []DiffChange  `json:"changes"`
	Findings []JSONFinding `json:"findings"`
	Failed   bool          `json:"failed"`
}

// DiffChange is one change in JSON output.
type DiffChange struct {
	Change          string   `json:"change"`
	ID              string   `json:"id"`
	Capabilities    []string `json:"capabilities,omitempty"`
	NewCapabilities []string `json:"new_capabilities,omitempty"`
	FilesAdded      []string `json:"files_added,omitempty"`
	FilesChanged    []string `json:"files_changed,omitempty"`
	FilesRemoved    []string `json:"files_removed,omitempty"`
}

// WriteDiffJSON renders diff as JSON.
func WriteDiffJSON(w io.Writer, changes []lock.Change, lockName string, a Audit) error {
	doc := DiffJSON{Lockfile: lockName, Changes: []DiffChange{}, Findings: []JSONFinding{}, Failed: lock.NeedsApproval(changes)}
	ids := map[string]bool{}
	for _, ch := range changes {
		dc := DiffChange{Change: ch.Kind, ID: ch.ID, NewCapabilities: ch.NewCapabilities, FilesAdded: ch.FilesAdded, FilesChanged: ch.FilesChanged, FilesRemoved: ch.FilesRemoved}
		if ch.New != nil {
			dc.Capabilities = ch.New.Capabilities
		}
		doc.Changes = append(doc.Changes, dc)
		if ch.Kind != lock.Removed {
			ids[ch.ID] = true
		}
	}
	full := BuildJSON(a)
	for _, f := range full.Findings {
		if ids[f.Component] {
			doc.Findings = append(doc.Findings, f)
		}
	}
	return encode(w, doc)
}
