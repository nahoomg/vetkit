package demo

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/nahoomg/vetkit/internal/analyze"
	"github.com/nahoomg/vetkit/internal/config"
	"github.com/nahoomg/vetkit/internal/discover"
	"github.com/nahoomg/vetkit/internal/discover/common"
	"github.com/nahoomg/vetkit/internal/testutil"
)

func TestAC5_1_DemoFindings(t *testing.T) {
	home := testutil.TempHome(t)
	dir := testutil.Dir(t)
	start := time.Now()
	if err := Write(dir); err != nil {
		t.Fatal(err)
	}
	inv, _, err := discover.Discover(context.Background(), discover.Options{Home: home, Paths: []string{filepath.Join(dir, "plugin"), filepath.Join(dir, "project")}})
	if err != nil {
		t.Fatal(err)
	}
	res := analyze.RunWith(context.Background(), inv, config.Config{}, analyze.Options{LookPath: func(string) (string, error) { return "", errors.New("no") }})
	seen := map[string]bool{}
	for _, f := range res.Findings {
		seen[f.Rule] = true
	}
	var got []string
	for r := range seen {
		got = append(got, r)
	}
	sort.Strings(got)
	if strings.Join(got, " ") != "VK101 VK201 VK202 VK205 VK206 VK401 VK402 VK504 VK601" {
		t.Fatalf("rules = %v", got)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatalf("took %s", time.Since(start))
	}
}

var hostRe = regexp.MustCompile(`https?://([^/\s"']+)`)

func TestAC5_3_FixtureIsInert(t *testing.T) {
	dir := testutil.Dir(t)
	if err := Write(dir); err != nil {
		t.Fatal(err)
	}
	if err := AddHook(dir); err != nil {
		t.Fatal(err)
	}
	files, _ := common.Walk(dir, common.DefaultLimits())
	scripts := 0
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if common.ScriptLang(f, data) != "" {
			scripts++
			lines := strings.Split(string(data), "\n")
			if len(lines) < 2 || lines[1] != `[ "${VETKIT_DEMO:-}" = 1 ] || exit 0` {
				t.Errorf("%s has no VETKIT_DEMO guard on line 2", f)
			}
		}
		for _, m := range hostRe.FindAllStringSubmatch(string(data), -1) {
			if !strings.HasSuffix(m[1], ".invalid") {
				t.Errorf("%s names host %s", f, m[1])
			}
		}
	}
	if scripts != 2 {
		t.Errorf("found %d scripts, want 2", scripts)
	}
}
