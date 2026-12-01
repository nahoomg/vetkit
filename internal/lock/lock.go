// Package lock computes component digests, writes and reads vetkit.lock,
// and diffs a lockfile against the current inventory (SPEC §4.4, §4.7).
package lock

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/nahoomg/vetkit/internal/analyze"
	"github.com/nahoomg/vetkit/internal/discover"
	"github.com/nahoomg/vetkit/internal/discover/common"
	"github.com/nahoomg/vetkit/internal/model"
)

// Version is the lockfile format version.
const Version = 1

// ErrUnknownVersion means a lockfile has a version this vetkit can't read.
var ErrUnknownVersion = errors.New("unknown lockfile version")

// Entry is one pinned component.
type Entry struct {
	ID           string            `json:"id"`
	Kind         string            `json:"kind"`
	Source       string            `json:"source"`
	Digest       string            `json:"digest"`
	Files        map[string]string `json:"files"`
	Capabilities []string          `json:"capabilities"`
	MaxSeverity  string            `json:"max_severity"`
	// Runs is the first command, shown by diff; not written to the file.
	Runs string `json:"-"`
}

// Lockfile is the vetkit.lock document.
type Lockfile struct {
	Version    int     `json:"version"`
	Tool       string  `json:"tool"`
	Scope      string  `json:"scope"`
	Components []Entry `json:"components"`
}

// Digest hashes a component's files and its declaring config fragment.
// files maps each file's relative path to the SHA-256 of its contents.
func Digest(c model.Component) (string, map[string]string, error) {
	files := map[string]string{}
	var lines []string
	for _, f := range c.Files {
		data, err := common.ReadFile(f)
		if err != nil {
			return "", nil, fmt.Errorf("hashing %s: %w", f, err)
		}
		sum := sha256.Sum256(data)
		rel := relPath(c, f)
		h := hex.EncodeToString(sum[:])
		files[rel] = h
		lines = append(lines, rel+"\t"+common.FileMode(f)+"\t"+h+"\n")
	}
	sort.Strings(lines)
	cfg := sha256.Sum256(common.Canonical(c.Config))
	var buf bytes.Buffer
	for _, l := range lines {
		buf.WriteString(l)
	}
	buf.WriteString("config\t" + hex.EncodeToString(cfg[:]) + "\n")
	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:]), files, nil
}

// relPath is relative to the component's own root (a skill or plugin
// folder) when it has one, else to the scan root.
func relPath(c model.Component, f string) string {
	if c.Root != "" && common.Within(f, c.Root) {
		return common.Display(f, c.Root, "")
	}
	return common.Display(f, c.Base, "")
}

// InScope reports whether a component belongs to the lockfile of scope.
func InScope(c model.Component, scope string) bool {
	switch scope {
	case "project":
		return c.Scope == "project" || c.Scope == "local"
	case "user":
		return c.Scope != "project" && c.Scope != "local" && c.Scope != "path"
	}
	return true
}

// Build pins every component of the scope.
func Build(inv discover.Inventory, res analyze.Result, scope, tool string) (Lockfile, error) {
	lf := Lockfile{Version: Version, Tool: tool, Scope: scope, Components: []Entry{}}
	for _, c := range inv.Components {
		if !InScope(c, scope) {
			continue
		}
		e, err := entryFor(c, res, inv.Home)
		if err != nil {
			return lf, err
		}
		lf.Components = append(lf.Components, e)
	}
	sort.Slice(lf.Components, func(i, j int) bool { return lf.Components[i].ID < lf.Components[j].ID })
	return lf, nil
}

func entryFor(c model.Component, res analyze.Result, home string) (Entry, error) {
	digest, files, err := Digest(c)
	if err != nil {
		return Entry{}, err
	}
	sum, ok := res.Summary[c.ID]
	sev := "none"
	var caps []string
	if ok {
		sev = sum.MaxSeverity.String()
		caps = model.CapabilityStrings(sum.Capabilities)
	}
	if caps == nil {
		caps = []string{}
	}
	return Entry{
		ID: c.ID, Kind: c.Kind, Source: common.Display(c.Source.File, c.Base, home), Digest: digest,
		Files: files, Capabilities: caps, MaxSeverity: sev, Runs: firstCommand(c),
	}, nil
}

func firstCommand(c model.Component) string {
	for _, cmd := range c.Commands {
		switch {
		case cmd.Shell != "":
			return cmd.Shell
		case len(cmd.Argv) > 0:
			return strings.Join(cmd.Argv, " ")
		}
	}
	return ""
}

// Marshal renders a lockfile deterministically: sorted components and file
// keys, 2-space indentation, a trailing newline and no timestamps.
func Marshal(lf Lockfile) ([]byte, error) {
	sort.Slice(lf.Components, func(i, j int) bool { return lf.Components[i].ID < lf.Components[j].ID })
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(lf); err != nil {
		return nil, fmt.Errorf("encoding lockfile: %w", err)
	}
	return buf.Bytes(), nil
}

// Write writes a lockfile atomically.
func Write(path string, lf Lockfile) error {
	data, err := Marshal(lf)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // lockfiles are committed and readable
		return fmt.Errorf("creating %s: %w", filepath.Dir(path), err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".vetkit-lock-*")
	if err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}

// Read reads a lockfile, rejecting unknown versions.
func Read(path string) (Lockfile, error) {
	f, err := os.Open(path)
	if err != nil {
		return Lockfile{}, fmt.Errorf("reading %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	return Decode(f, path)
}

// Decode parses a lockfile.
func Decode(r io.Reader, name string) (Lockfile, error) {
	var lf Lockfile
	data, err := io.ReadAll(io.LimitReader(r, 64<<20))
	if err != nil {
		return lf, fmt.Errorf("reading %s: %w", name, err)
	}
	var probe struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return lf, fmt.Errorf("parsing %s: %w", name, err)
	}
	if probe.Version != Version {
		return lf, fmt.Errorf("%s has version %d: %w", name, probe.Version, ErrUnknownVersion)
	}
	if err := json.Unmarshal(data, &lf); err != nil {
		return lf, fmt.Errorf("parsing %s: %w", name, err)
	}
	return lf, nil
}

// Change kinds.
const (
	Added   = "added"
	Changed = "changed"
	Removed = "removed"
)

// Change is one difference between a lockfile and the current state.
type Change struct {
	Kind            string
	ID              string
	Old, New        *Entry
	FilesAdded      []string
	FilesChanged    []string
	FilesRemoved    []string
	NewCapabilities []string
}

// Diff compares a lockfile with the current state, sorted by ID.
func Diff(old, current Lockfile) []Change {
	oldByID := map[string]*Entry{}
	for i := range old.Components {
		oldByID[old.Components[i].ID] = &old.Components[i]
	}
	curByID := map[string]*Entry{}
	for i := range current.Components {
		curByID[current.Components[i].ID] = &current.Components[i]
	}
	var out []Change
	for i := range current.Components {
		n := &current.Components[i]
		o, ok := oldByID[n.ID]
		if !ok {
			out = append(out, Change{Kind: Added, ID: n.ID, New: n, NewCapabilities: n.Capabilities})
			continue
		}
		if o.Digest == n.Digest {
			continue
		}
		ch := Change{Kind: Changed, ID: n.ID, Old: o, New: n}
		for f, h := range n.Files {
			oh, ok := o.Files[f]
			switch {
			case !ok:
				ch.FilesAdded = append(ch.FilesAdded, f)
			case oh != h:
				ch.FilesChanged = append(ch.FilesChanged, f)
			}
		}
		for f := range o.Files {
			if _, ok := n.Files[f]; !ok {
				ch.FilesRemoved = append(ch.FilesRemoved, f)
			}
		}
		sort.Strings(ch.FilesAdded)
		sort.Strings(ch.FilesChanged)
		sort.Strings(ch.FilesRemoved)
		had := map[string]bool{}
		for _, c := range o.Capabilities {
			had[c] = true
		}
		for _, c := range n.Capabilities {
			if !had[c] {
				ch.NewCapabilities = append(ch.NewCapabilities, c)
			}
		}
		out = append(out, ch)
	}
	for i := range old.Components {
		o := &old.Components[i]
		if _, ok := curByID[o.ID]; !ok {
			out = append(out, Change{Kind: Removed, ID: o.ID, Old: o})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if order(out[i].Kind) != order(out[j].Kind) {
			return order(out[i].Kind) < order(out[j].Kind)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func order(k string) int {
	switch k {
	case Added:
		return 0
	case Changed:
		return 1
	}
	return 2
}

// NeedsApproval reports whether any change is an addition or a change.
func NeedsApproval(cs []Change) bool {
	for _, c := range cs {
		if c.Kind != Removed {
			return true
		}
	}
	return false
}
