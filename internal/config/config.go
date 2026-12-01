// Package config loads and validates .vetkit.toml (SPEC §4.9).
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"
)

// ErrInvalid means a configuration file is malformed or incomplete.
var ErrInvalid = errors.New("invalid configuration")

// Ignore suppresses one rule on matching components.
type Ignore struct {
	Rule      string `toml:"rule"`
	Component string `toml:"component"`
	Reason    string `toml:"reason"`
	re        *regexp.Regexp
}

// Pattern is an exclude glob, relative to the file that declared it.
type Pattern struct {
	Glob string
	Dir  string
	re   *regexp.Regexp
}

// Config is the merged configuration.
type Config struct {
	Exclude []Pattern
	Ignore  []Ignore
}

type fileFormat struct {
	Exclude []string `toml:"exclude"`
	Ignore  []Ignore `toml:"ignore"`
}

// Load reads and merges the given files. Missing files are skipped.
func Load(paths ...string) (Config, error) {
	var cfg Config
	for _, p := range paths {
		if p == "" {
			continue
		}
		data, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return cfg, fmt.Errorf("reading %s: %w", p, err)
		}
		var f fileFormat
		md, err := toml.Decode(string(data), &f)
		if err != nil {
			return cfg, fmt.Errorf("%s: %w: %w", p, err, ErrInvalid)
		}
		if und := md.Undecoded(); len(und) > 0 {
			return cfg, fmt.Errorf("%s: unknown key %q: %w", p, und[0].String(), ErrInvalid)
		}
		dir := filepath.Dir(p)
		for _, g := range f.Exclude {
			if g == "" {
				continue
			}
			cfg.Exclude = append(cfg.Exclude, Pattern{Glob: g, Dir: dir, re: globRegexp(g, true)})
		}
		for i, ig := range f.Ignore {
			if strings.TrimSpace(ig.Rule) == "" || strings.TrimSpace(ig.Component) == "" || strings.TrimSpace(ig.Reason) == "" {
				return cfg, fmt.Errorf("%s: [[ignore]] entry %d needs rule, component and a non-empty reason: %w", p, i+1, ErrInvalid)
			}
			ig.re = globRegexp(ig.Component, false)
			cfg.Ignore = append(cfg.Ignore, ig)
		}
	}
	return cfg, nil
}

// Excluded reports whether an absolute path matches an exclude glob.
func (c Config) Excluded(abs string) bool {
	for _, p := range c.Exclude {
		rel, err := filepath.Rel(p.Dir, abs)
		if err != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		rel = filepath.ToSlash(rel)
		if p.re.MatchString(rel) {
			return true
		}
	}
	return false
}

// Suppression returns the reason a finding is suppressed, if it is.
func (c Config) Suppression(rule, component string) (string, bool) {
	for _, ig := range c.Ignore {
		if ig.Rule == rule && ig.re.MatchString(component) {
			return ig.Reason, true
		}
	}
	return "", false
}

// globRegexp converts a glob to a regular expression. For paths, "*" stays
// within one segment and "**" spans segments, and a pattern also matches
// everything below a matching directory. For component IDs, "*" matches
// anything.
func globRegexp(g string, paths bool) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(g); i++ {
		ch := g[i]
		switch {
		case ch == '*' && paths && i+1 < len(g) && g[i+1] == '*':
			i++
			if i+1 < len(g) && g[i+1] == '/' {
				i++
				b.WriteString("(?:.*/)?")
			} else {
				b.WriteString(".*")
			}
		case ch == '*' && paths:
			b.WriteString("[^/]*")
		case ch == '*':
			b.WriteString(".*")
		case ch == '?' && paths:
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	if paths {
		b.WriteString("(?:/.*)?")
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}
