package cli

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/nahoomg/vetkit/internal/analyze"
	"github.com/nahoomg/vetkit/internal/config"
	"github.com/nahoomg/vetkit/internal/demo"
	"github.com/nahoomg/vetkit/internal/discover"
	"github.com/nahoomg/vetkit/internal/model"
	"github.com/nahoomg/vetkit/internal/report"
	"github.com/nahoomg/vetkit/internal/sandbox"
)

func demoWrite(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // the fixture is meant to be readable
		return fmt.Errorf("creating %s: %w", dir, err)
	}
	return demo.Write(dir)
}

func demoAddHook(dir string) error { return demo.AddHook(dir) }

func (a *app) playDemo(keep, noRun bool) error {
	deps := demo.Deps{
		Audit: func(ctx context.Context, paths []string) error {
			start := time.Now()
			e, err := a.env()
			if err != nil {
				return err
			}
			inv, warns, err := discover.Discover(ctx, discover.Options{Home: e.home, Paths: paths, Getenv: os.Getenv})
			if err != nil {
				return err
			}
			res := analyze.RunWith(ctx, inv, config.Config{}, analyze.Options{Home: e.home})
			report.WriteText(a.io.Out, report.Audit{
				Version: a.build.Version, Result: res, Checked: inv.Checked, Skipped: warns, Home: e.home,
				Duration: time.Since(start), FailOn: model.High, Color: a.color(),
			})
			return nil
		},
		Doctor: func(ctx context.Context) bool {
			st, err := sandbox.Doctor(ctx)
			if err != nil {
				writeDoctor(a, st, err)
				return false
			}
			return true
		},
		RunHook: func(ctx context.Context, pluginDir string) error {
			e, err := a.env()
			if err != nil {
				return err
			}
			inv, _, err := discover.Discover(ctx, discover.Options{Home: e.home, Paths: []string{pluginDir}, Getenv: os.Getenv})
			if err != nil {
				return err
			}
			c, plugin, ok := findHook(inv)
			if !ok {
				return fmt.Errorf("the demo plugin has no hook")
			}
			spec, err := specFor(c, plugin, e, "")
			if err != nil {
				return err
			}
			spec.Home = e.home
			spec.Env["VETKIT_DEMO"] = "1"
			_, _ = fmt.Fprintf(a.io.Out, "$ vetkit run --env VETKIT_DEMO=1 %s\n\n", report.Sanitize(report.ShellQuote(c.ID)))
			rep, err := sandbox.Run(ctx, spec)
			if err != nil {
				return err
			}
			rep.Component = c.ID
			rep.Label = report.ComponentLabel(c, e.home)
			if plugin != nil {
				rep.Label = "hook" + rep.Label[len(report.ComponentLabel(*plugin, e.home)+" → hook"):] + " · " + report.ComponentLabel(*plugin, e.home)
			}
			report.WriteRun(a.io.Out, rep)
			return nil
		},
	}
	return demo.Play(a.ctx, a.io.Out, demo.Options{Keep: keep, NoRun: noRun}, deps)
}
