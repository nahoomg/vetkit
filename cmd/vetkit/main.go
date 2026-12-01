// Command vetkit shows what a coding agent's extensions can do before they do it.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/nahoomg/vetkit/internal/cli"
)

var version, commit, date = "dev", "none", "unknown"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	code := cli.Run(ctx, os.Args[1:], cli.IO{In: os.Stdin, Out: os.Stdout, Err: os.Stderr}, cli.BuildInfo{Version: version, Commit: commit, Date: date})
	stop()
	os.Exit(code)
}
