package sandbox

import (
	"os"
	"testing"
)

// TestMain lets the test binary act as `vetkit __sandbox-init` inside the
// sandbox, so sandbox tests don't need a built vetkit.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "__sandbox-init" {
		os.Exit(Init(os.Args[2:]))
	}
	os.Exit(m.Run())
}
