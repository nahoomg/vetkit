package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/nahoomg/vetkit/internal/analyze"
	"github.com/nahoomg/vetkit/internal/lock"
	"github.com/nahoomg/vetkit/internal/model"
	"github.com/nahoomg/vetkit/internal/report"
)

type lockTarget struct {
	scope, path string
}

func (a *app) lockTargets(scope string, e env) ([]lockTarget, error) {
	project := lockTarget{"project", filepath.Join(e.project, "vetkit.lock")}
	user := lockTarget{"user", filepath.Join(e.home, ".config", "vetkit", "user.lock")}
	switch scope {
	case "project":
		return []lockTarget{project}, nil
	case "user":
		return []lockTarget{user}, nil
	case "all":
		return []lockTarget{project, user}, nil
	}
	return nil, fmt.Errorf("%w: --scope must be project, user or all", errUsage)
}

// lockState discovers and analyzes what a scope covers, and builds the
// current lockfile for each target.
func (a *app) lockState(scope string) (scanResult, []lockTarget, map[string]lock.Lockfile, error) {
	e, err := a.env()
	if err != nil {
		return scanResult{}, nil, nil, err
	}
	targets, err := a.lockTargets(scope, e)
	if err != nil {
		return scanResult{}, nil, nil, err
	}
	r, err := a.scan(scanOptions{noUser: scope == "project"}, true)
	if err != nil {
		return r, nil, nil, err
	}
	tool := "vetkit " + a.build.Version
	current := map[string]lock.Lockfile{}
	for _, t := range targets {
		lf, err := lock.Build(r.inv, r.res, t.scope, tool)
		if err != nil {
			return r, nil, nil, err
		}
		current[t.scope] = lf
	}
	return r, targets, current, nil
}

func (a *app) lock(args []string) error {
	fs := newFlags("lock", a.io.Err)
	scope := fs.String("scope", "project", "project, user or all")
	if _, _, err := parse(fs, args); err != nil {
		return err
	}
	_, targets, current, err := a.lockState(*scope)
	if err != nil {
		return err
	}
	for _, t := range targets {
		lf := current[t.scope]
		if err := lock.Write(t.path, lf); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(a.io.Out, "Wrote %s: %d %s pinned.\n", t.path, len(lf.Components), pluralize(len(lf.Components), "component"))
	}
	return nil
}

func (a *app) diff(args []string) (int, error) {
	fs := newFlags("diff", a.io.Err)
	scope := fs.String("scope", "project", "project, user or all")
	format := fs.String("format", "text", "text, json or sarif")
	if _, _, err := parse(fs, args); err != nil {
		return 0, err
	}
	if *format != "text" && *format != "json" && *format != "sarif" {
		return 0, fmt.Errorf("%w: --format must be text, json or sarif", errUsage)
	}
	r, targets, current, err := a.lockState(*scope)
	if err != nil {
		return 0, err
	}
	var changes []lock.Change
	var names []string
	found := 0
	for _, t := range targets {
		old, err := lock.Read(t.path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return 0, err
		}
		found++
		names = append(names, filepath.Base(t.path))
		changes = append(changes, lock.Diff(old, current[t.scope])...)
	}
	if found == 0 {
		return 0, fmt.Errorf("%w: no lockfile for scope %s; run vetkit lock first", errUsage, *scope)
	}
	name := names[0]
	if len(names) > 1 {
		name = "vetkit.lock and user.lock"
	}
	au := report.Audit{Version: a.build.Version, Result: r.res, Home: r.env.home, FailOn: model.High, Color: a.color() && *format == "text"}
	switch *format {
	case "json":
		if err := report.WriteDiffJSON(a.io.Out, changes, name, au); err != nil {
			return 0, err
		}
	case "sarif":
		ids := map[string]bool{}
		for _, c := range changes {
			if c.Kind != lock.Removed {
				ids[c.ID] = true
			}
		}
		var fs []model.Finding
		for _, f := range r.res.Findings {
			if ids[f.Component] {
				fs = append(fs, f)
			}
		}
		if err := report.WriteSARIF(a.io.Out, a.build.Version, r.res.Components, fs, r.env.home); err != nil {
			return 0, err
		}
	default:
		report.WriteDiff(a.io.Out, changes, name, au)
	}
	if lock.NeedsApproval(changes) {
		return ExitFindings, nil
	}
	return ExitOK, nil
}

var _ = analyze.Counts
