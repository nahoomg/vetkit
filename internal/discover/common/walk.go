// Package common holds the discovery helpers every adapter shares: the safe
// walker, frontmatter and Markdown parsing, JSON line numbers, hook parsing
// and script references.
package common

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/nahoomg/vetkit/internal/model"
)

// Default safety limits (CLAUDE.md).
const (
	MaxFileSize = 5 << 20
	MaxFiles    = 2000
)

// SkippedDirs are never entered, and never reported.
var SkippedDirs = map[string]bool{"node_modules": true, ".git": true, ".mcpb-cache": true}

// Limits bounds a walk.
type Limits struct {
	MaxFileSize int64
	MaxFiles    int
	// Exclude reports whether an absolute path should be skipped silently.
	Exclude func(abs string) bool
}

// DefaultLimits returns the CLAUDE.md limits with no exclusions.
func DefaultLimits() Limits { return Limits{MaxFileSize: MaxFileSize, MaxFiles: MaxFiles} }

func (l Limits) normalized() Limits {
	if l.MaxFileSize <= 0 {
		l.MaxFileSize = MaxFileSize
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = MaxFiles
	}
	return l
}

// Walk lists the regular files under root (or root itself, when it's a file),
// applying the limits. It never follows a symlink out of root and reports
// every file it skips, except files in SkippedDirs.
func Walk(root string, lim Limits) ([]string, []model.Warning) {
	lim = lim.normalized()
	var files []string
	var warns []model.Warning
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, []model.Warning{{Path: root, Reason: fmt.Sprintf("unreadable: %v", errors.Unwrap(err))}}
	}
	capped := false
	add := func(p string) bool {
		if len(files) >= lim.MaxFiles {
			if !capped {
				capped = true
				warns = append(warns, model.Warning{Path: root, Reason: fmt.Sprintf("more than %d files; the rest were skipped", lim.MaxFiles)})
			}
			return false
		}
		files = append(files, p)
		return true
	}
	walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			warns = append(warns, model.Warning{Path: p, Reason: "unreadable"})
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if lim.Exclude != nil && p != root && lim.Exclude(p) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if p != root && SkippedDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			target, err := filepath.EvalSymlinks(p)
			if err != nil {
				warns = append(warns, model.Warning{Path: p, Reason: "broken symlink; not followed"})
				return nil
			}
			if !Within(target, realRoot) {
				warns = append(warns, model.Warning{Path: p, Reason: "symlink points outside the scanned root; not followed"})
				return nil
			}
			info, err := os.Stat(target)
			if err != nil || !info.Mode().IsRegular() {
				return nil
			}
			if info.Size() > lim.MaxFileSize {
				warns = append(warns, model.Warning{Path: p, Reason: "larger than 5 MiB; skipped"})
				return nil
			}
			if !add(p) {
				return fs.SkipAll
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			warns = append(warns, model.Warning{Path: p, Reason: "unreadable"})
			return nil
		}
		if info.Size() > lim.MaxFileSize {
			warns = append(warns, model.Warning{Path: p, Reason: "larger than 5 MiB; skipped"})
			return nil
		}
		if !add(p) {
			return fs.SkipAll
		}
		return nil
	})
	if walkErr != nil {
		warns = append(warns, model.Warning{Path: root, Reason: fmt.Sprintf("walk stopped: %v", walkErr)})
	}
	sort.Strings(files)
	return files, warns
}

// Within reports whether p is root or inside it. Both must be clean paths.
func Within(p, root string) bool {
	if root == "" {
		return false
	}
	if p == root {
		return true
	}
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// ReadFile reads a file, refusing files over the size limit.
func ReadFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("reading %s: not a regular file", path)
	}
	if info.Size() > MaxFileSize {
		return nil, fmt.Errorf("reading %s: %w", path, ErrTooLarge)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}
	return data, nil
}

// ErrTooLarge is returned for files over the size limit.
var ErrTooLarge = errors.New("larger than 5 MiB")

// IsFile reports whether p is a regular file (following symlinks).
func IsFile(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.Mode().IsRegular()
}

// IsDir reports whether p is a directory (following symlinks).
func IsDir(p string) bool {
	info, err := os.Stat(p)
	return err == nil && info.IsDir()
}

// Exists reports whether p exists.
func Exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// Display formats an absolute path for output: relative to base when inside
// it, "~/"-relative when inside home, absolute otherwise.
func Display(abs, base, home string) string {
	if abs == "" {
		return ""
	}
	if base != "" && base != home && Within(abs, base) {
		rel, _ := filepath.Rel(base, abs)
		return filepath.ToSlash(rel)
	}
	if home != "" && Within(abs, home) {
		rel, _ := filepath.Rel(home, abs)
		if rel == "." {
			return "~"
		}
		return "~/" + filepath.ToSlash(rel)
	}
	return abs
}

// ScriptLang detects a script by extension or shebang. It returns "sh",
// "python" or "js", or "" when the file isn't a script.
func ScriptLang(path string, head []byte) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".sh", ".bash", ".zsh":
		return "sh"
	case ".py":
		return "python"
	case ".js", ".mjs", ".cjs", ".ts":
		return "js"
	}
	if len(head) < 3 || head[0] != '#' || head[1] != '!' {
		return ""
	}
	line := string(head)
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	fields := strings.Fields(strings.TrimPrefix(line, "#!"))
	if len(fields) == 0 {
		return ""
	}
	interp := filepath.Base(fields[0])
	if interp == "env" {
		for _, f := range fields[1:] {
			if !strings.HasPrefix(f, "-") {
				interp = filepath.Base(f)
				break
			}
		}
	}
	return LangOfInterpreter(interp)
}

// LangOfInterpreter maps an interpreter name to a script language.
func LangOfInterpreter(name string) string {
	switch {
	case name == "sh" || name == "bash" || name == "zsh" || name == "dash" || name == "ksh" || name == "ash":
		return "sh"
	case strings.HasPrefix(name, "python"):
		return "python"
	case name == "node" || name == "nodejs" || name == "deno" || name == "bun" || name == "tsx" || name == "ts-node":
		return "js"
	}
	return ""
}

// FileHead returns up to n bytes from the start of a file.
func FileHead(path string, n int) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, n)
	k, _ := io.ReadFull(f, buf)
	return buf[:k]
}

// IsBinary reports whether the head starts with ELF, Mach-O or PE magic bytes.
func IsBinary(head []byte) bool {
	if len(head) >= 4 {
		switch {
		case string(head[:4]) == "\x7fELF":
			return true
		case string(head[:4]) == "\xfe\xed\xfa\xce", string(head[:4]) == "\xfe\xed\xfa\xcf",
			string(head[:4]) == "\xce\xfa\xed\xfe", string(head[:4]) == "\xcf\xfa\xed\xfe",
			string(head[:4]) == "\xca\xfe\xba\xbe":
			return true
		}
	}
	return len(head) >= 2 && head[0] == 'M' && head[1] == 'Z'
}

// ScriptCommands returns a script command for every script among files.
func ScriptCommands(files []string) []model.Command {
	var out []model.Command
	for _, f := range files {
		if lang := ScriptLang(f, FileHead(f, 256)); lang != "" {
			out = append(out, model.Command{Origin: model.OriginScript, Lang: lang, Where: model.Location{File: f, Line: 1, Col: 1}})
		}
	}
	return out
}
