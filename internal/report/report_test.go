package report_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nahoomg/vetkit/internal/analyze"
	"github.com/nahoomg/vetkit/internal/config"
	"github.com/nahoomg/vetkit/internal/demo"
	"github.com/nahoomg/vetkit/internal/discover"
	"github.com/nahoomg/vetkit/internal/model"
	"github.com/nahoomg/vetkit/internal/report"
	"github.com/nahoomg/vetkit/internal/testutil"
)

var update = flag.Bool("update", false, "rewrite golden files")

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/report -update)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from golden file:\n--- got\n%s\n--- want\n%s", name, got, want)
	}
}

func demoAudit(t *testing.T) report.Audit {
	t.Helper()
	home := testutil.TempHome(t)
	dir := testutil.Dir(t)
	if err := demo.Write(dir); err != nil {
		t.Fatal(err)
	}
	inv, warns, err := discover.Discover(context.Background(), discover.Options{
		Home: home, Paths: []string{filepath.Join(dir, "plugin"), filepath.Join(dir, "project")},
	})
	if err != nil {
		t.Fatal(err)
	}
	res := analyze.RunWith(context.Background(), inv, config.Config{}, analyze.Options{LookPath: func(string) (string, error) { return "", errors.New("no") }})
	return report.Audit{Version: "1.0.0", Result: res, Skipped: warns, Home: home, FailOn: model.High}
}

func TestReportGoldenText(t *testing.T) {
	var buf bytes.Buffer
	report.WriteText(&buf, demoAudit(t))
	golden(t, "audit.txt", buf.Bytes())
}

func TestReportGoldenJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := report.WriteJSON(&buf, demoAudit(t)); err != nil {
		t.Fatal(err)
	}
	golden(t, "audit.json", buf.Bytes())
}

func TestReportGoldenSARIF(t *testing.T) {
	a := demoAudit(t)
	var buf bytes.Buffer
	if err := report.WriteSARIF(&buf, "1.0.0", a.Result.Components, a.Result.Findings, a.Home); err != nil {
		t.Fatal(err)
	}
	golden(t, "audit.sarif", buf.Bytes())
}

func TestAC3_3_SARIFStructure(t *testing.T) {
	a := demoAudit(t)
	var buf bytes.Buffer
	if err := report.WriteSARIF(&buf, "1.0.0", a.Result.Components, a.Result.Findings, a.Home); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string `json:"id"`
						Properties map[string]any
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI       string `json:"uri"`
							URIBaseID string `json:"uriBaseId"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "2.1.0" || doc.Schema != "https://json.schemastore.org/sarif-2.1.0.json" {
		t.Fatalf("header = %q %q", doc.Version, doc.Schema)
	}
	run := doc.Runs[0]
	rules := map[string]bool{}
	for _, r := range run.Tool.Driver.Rules {
		rules[r.ID] = true
		if r.Properties["security-severity"] == nil {
			t.Errorf("%s has no security-severity", r.ID)
		}
	}
	for _, res := range run.Results {
		if !rules[res.RuleID] {
			t.Errorf("no rule for %s", res.RuleID)
		}
		loc := res.Locations[0].PhysicalLocation.ArtifactLocation
		if strings.HasPrefix(loc.URI, "/") || loc.URIBaseID != "%SRCROOT%" {
			t.Errorf("location %+v isn't relative", loc)
		}
		if res.PartialFingerprints["vetkit/v1"] == "" {
			t.Error("missing fingerprint")
		}
	}
}

func TestAC2_9_SanitizeEscapesControlAndInvisible(t *testing.T) {
	in := "red \x1b[31mtext\x1b[0m " + testutil.Tags("A") + " bell\x07 bidi" + string(rune(0x202E))
	got := report.Sanitize(in)
	want := `red \x1b[31mtext\x1b[0m <U+E0041> bell\x07 bidi<U+202E>`
	if got != want {
		t.Fatalf("Sanitize = %q, want %q", got, want)
	}
	// The text report never prints raw escapes from evidence.
	f := model.Finding{Rule: "VK204", Severity: model.High, Component: "c", Title: "t", Evidence: []model.Evidence{{Location: model.Location{File: "/x/f", Line: 1}, Snippet: in}}}
	c := model.Component{ID: "c", Kind: "hook", Scope: "project", Name: "Stop/*/12345678", Base: "/x"}
	var buf bytes.Buffer
	report.WriteText(&buf, report.Audit{Result: analyze.Result{Components: []model.Component{c}, Findings: []model.Finding{f}, Summary: map[string]analyze.Summary{"c": {MaxSeverity: model.High, HasFindings: true}}}, FailOn: model.High})
	if strings.ContainsAny(buf.String(), "\x1b\x07") || strings.ContainsRune(buf.String(), 0xE0041) {
		t.Fatalf("raw bytes in output: %q", buf.String())
	}
	if !strings.Contains(buf.String(), `\x1b[31m`) || !strings.Contains(buf.String(), "<U+E0041>") {
		t.Fatalf("escapes missing: %s", buf.String())
	}
}
