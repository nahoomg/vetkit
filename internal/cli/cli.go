// Package cli parses flags, wires discovery, analysis, reports, the lockfile
// and the sandbox together, and maps errors to exit codes (SPEC §4.1).
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/nahoomg/vetkit/internal/config"
	"github.com/nahoomg/vetkit/internal/discover"
	"github.com/nahoomg/vetkit/internal/lock"
	"github.com/nahoomg/vetkit/internal/sandbox"
)

// Exit codes (SPEC §4.1).
const (
	ExitOK       = 0
	ExitFindings = 1
	ExitUsage    = 2
	ExitEnv      = 3
)

// IO holds the standard streams.
type IO struct {
	In       io.Reader
	Out, Err io.Writer
}

// BuildInfo describes the binary.
type BuildInfo struct {
	Version, Commit, Date string
}

const usage = `vetkit shows what your coding agent's extensions can do before they do it.

Usage:
  vetkit audit [PATH...] [--format text|json|sarif] [--fail-on critical|high|medium|low|none] [--all] [--agents LIST] [--no-user]
  vetkit ls [PATH...] [--json]
  vetkit lock [--scope project|user|all]
  vetkit diff [--scope project|user|all] [--format text|json|sarif]
  vetkit run COMPONENT [--root PATH] [--event NAME] [--timeout DURATION] [--env KEY=VALUE]... [--keep] [--json]
  vetkit run [--timeout DURATION] [--env KEY=VALUE]... -- COMMAND [ARG...]
  vetkit doctor
  vetkit demo [--keep] [--no-run]
  vetkit rules [--json]
  vetkit version

Add --debug to any command for debug logs on stderr.
Exit codes: 0 ok, 1 findings or changes, 2 usage or configuration error, 3 environment problem.
`

// errUsage marks command-line mistakes.
var errUsage = errors.New("usage error")

type app struct {
	ctx   context.Context
	io    IO
	build BuildInfo
	log   *slog.Logger
}

// Run runs vetkit with args (without the program name) and returns the exit code.
func Run(ctx context.Context, args []string, stdio IO, build BuildInfo) int {
	if build.Version == "" {
		build.Version = "dev"
	}
	debug := false
	var rest []string
	for i, a := range args {
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		if a == "--debug" || a == "-debug" {
			debug = true
			continue
		}
		rest = append(rest, a)
	}
	level := slog.LevelWarn + 100
	if debug {
		level = slog.LevelDebug
	}
	a := &app{ctx: ctx, io: stdio, build: build, log: slog.New(slog.NewTextHandler(stdio.Err, &slog.HandlerOptions{Level: level}))}
	if len(rest) == 0 {
		_, _ = fmt.Fprint(stdio.Err, usage)
		return ExitUsage
	}
	cmd, cargs := rest[0], rest[1:]
	var err error
	switch cmd {
	case "audit":
		return a.exit(a.audit(cargs))
	case "ls":
		err = a.ls(cargs)
	case "lock":
		err = a.lock(cargs)
	case "diff":
		return a.exit(a.diff(cargs))
	case "run":
		err = a.run(cargs)
	case "doctor":
		err = a.doctor(cargs)
	case "demo":
		err = a.demo(cargs)
	case "rules":
		err = a.rules(cargs)
	case "version", "--version", "-version":
		_, _ = fmt.Fprintf(stdio.Out, "vetkit %s (commit %s, built %s)\n", build.Version, orDefault(build.Commit, "none"), orDefault(build.Date, "unknown"))
		return ExitOK
	case "help", "-h", "--help", "-help":
		_, _ = fmt.Fprint(stdio.Out, usage)
		return ExitOK
	case "__sandbox-init":
		return sandbox.Init(cargs)
	default:
		_, _ = fmt.Fprintf(stdio.Err, "vetkit: unknown command %q\n\n", cmd)
		_, _ = fmt.Fprint(stdio.Err, usage)
		return ExitUsage
	}
	if err != nil {
		return a.exit(0, err)
	}
	return ExitOK
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// exit maps an error to an exit code and prints it.
func (a *app) exit(code int, err error) int {
	if err == nil {
		return code
	}
	var silent silentErr
	if errors.As(err, &silent) {
		return silent.code
	}
	_, _ = fmt.Fprintf(a.io.Err, "vetkit: %v\n", err)
	switch {
	case errors.Is(err, errUsage), errors.Is(err, flag.ErrHelp), errors.Is(err, config.ErrInvalid):
		return ExitUsage
	case errors.Is(err, discover.ErrNothingReadable), errors.Is(err, lock.ErrUnknownVersion), sandbox.IsUnavailable(err):
		return ExitEnv
	}
	return ExitEnv
}

// silentErr carries an exit code whose message was already printed.
type silentErr struct{ code int }

func (s silentErr) Error() string { return fmt.Sprintf("exit %d", s.code) }

// parse parses flags that may appear before, between or after positional
// arguments. Arguments after "--" are returned separately.
func parse(fs *flag.FlagSet, args []string) ([]string, []string, error) {
	var after []string
	for i, a := range args {
		if a == "--" {
			after = append([]string{}, args[i+1:]...)
			args = args[:i]
			break
		}
	}
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, nil, fmt.Errorf("%w: %w", errUsage, err)
		}
		rest := fs.Args()
		if len(rest) == 0 {
			break
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
	return pos, after, nil
}

func newFlags(name string, out io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(out)
	fs.Usage = func() { _, _ = fmt.Fprint(out, usage) }
	return fs
}

// env collects what discovery needs from the process environment.
type env struct {
	home, cwd, project string
}

func (a *app) env() (env, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return env{}, fmt.Errorf("finding the home directory: %w", err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		return env{}, fmt.Errorf("finding the working directory: %w", err)
	}
	if h, err := filepath.EvalSymlinks(home); err == nil {
		home = h
	}
	if c, err := filepath.EvalSymlinks(cwd); err == nil {
		cwd = c
	}
	return env{home: home, cwd: cwd, project: discover.ProjectRoot(cwd)}, nil
}

func (a *app) loadConfig(e env) (config.Config, error) {
	return config.Load(filepath.Join(e.project, ".vetkit.toml"), filepath.Join(e.home, ".config", "vetkit", "config.toml"))
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// isTTY reports whether w is a terminal.
func isTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func (a *app) color() bool {
	return isTTY(a.io.Out) && os.Getenv("NO_COLOR") == ""
}
