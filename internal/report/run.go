package report

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/nahoomg/vetkit/internal/sandbox"
)

// WriteRun renders a run report (SPEC §4.10).
func WriteRun(w io.Writer, r sandbox.Report) {
	label := r.Label
	if label == "" {
		label = strings.Join(r.Argv, " ")
	}
	_, _ = fmt.Fprintf(w, "vetkit run · %s\n", Sanitize(label))
	netDesc := "no network (logging proxy, DNS log)"
	if !r.Sandbox.DNSLogging {
		netDesc = "no network (logging proxy; DNS logging unavailable)"
	}
	_, _ = fmt.Fprintf(w, "sandbox: bubblewrap %s · %s · fake home with canary credentials · %s limit\n", r.Sandbox.Bwrap, netDesc, shortDuration(r.Timeout))
	dur := float64(r.DurationMS) / 1000
	if r.TimedOut {
		_, _ = fmt.Fprintf(w, "timed out after %s; the sandbox was killed\n", shortDuration(r.Timeout))
	} else {
		_, _ = fmt.Fprintf(w, "exit %d after %.1fs\n", r.ExitCode, dur)
	}
	if !r.Sandbox.CapabilitiesDropped {
		_, _ = fmt.Fprintln(w, "warning: vetkit could not drop capabilities inside the sandbox; the target kept CAP_NET_BIND_SERVICE in an empty network namespace")
	}
	_, _ = fmt.Fprintln(w)

	if len(r.CanaryReads) > 0 {
		_, _ = fmt.Fprintf(w, "READ canary files (%d)\n", len(r.CanaryReads))
		for _, c := range r.CanaryReads {
			_, _ = fmt.Fprintf(w, "  %s\n", Sanitize(c.Path))
		}
	}
	if len(r.Network) > 0 || len(r.DNS) > 0 {
		_, _ = fmt.Fprintln(w, "NETWORK (all blocked)")
		seen := map[string]bool{}
		for _, n := range r.Network {
			var line string
			if n.Type == "connect" {
				line = fmt.Sprintf("  CONNECT  %s:%d", n.Host, n.Port)
			} else {
				line = fmt.Sprintf("  %-8s %s", n.Method, n.URL)
			}
			if !seen[line] {
				seen[line] = true
				_, _ = fmt.Fprintln(w, Sanitize(line))
			}
		}
		for _, d := range r.DNS {
			line := fmt.Sprintf("  DNS      %s (%s)", d.Name, d.QType)
			if !seen[line] {
				seen[line] = true
				_, _ = fmt.Fprintln(w, Sanitize(line))
			}
		}
	}
	if len(r.CanaryLeaks) > 0 {
		_, _ = fmt.Fprintf(w, "CANARY LEAKS (%d)\n", len(r.CanaryLeaks))
		for _, l := range r.CanaryLeaks {
			_, _ = fmt.Fprintf(w, "  %s  %s (%s)\n", strings.ToUpper(l.Where), Sanitize(truncate(l.Detail, 120)), l.Encoding)
		}
	}
	if len(r.Writes) > 0 {
		_, _ = fmt.Fprintf(w, "WROTE (%d)\n", len(r.Writes))
		for _, wr := range r.Writes {
			suffix := ""
			if wr.Change != "modified" {
				suffix = " (" + wr.Change + ")"
			}
			_, _ = fmt.Fprintf(w, "  %s%s\n", Sanitize(wr.Path), suffix)
			if wr.Diff != "" {
				for _, l := range strings.Split(wr.Diff, "\n") {
					if len(l) > 0 && (l[0] == '+' || l[0] == '-') {
						l = l[:1] + " " + l[1:]
					}
					_, _ = fmt.Fprintf(w, "    %s\n", truncate(Sanitize(l), 160))
				}
			}
		}
	}
	if len(r.CanaryReads)+len(r.Network)+len(r.DNS)+len(r.Writes) > 0 {
		_, _ = fmt.Fprintln(w)
	}
	for _, t := range []struct{ name, text string }{{"stdout", r.StdoutTail}, {"stderr", r.StderrTail}} {
		text := strings.TrimRight(t.text, "\n")
		if text == "" {
			continue
		}
		lines := strings.Split(text, "\n")
		if len(lines) > 5 {
			lines = lines[len(lines)-5:]
		}
		_, _ = fmt.Fprintf(w, "%s (last lines)\n", t.name)
		for _, l := range lines {
			_, _ = fmt.Fprintf(w, "  %s\n", truncate(Sanitize(l), 160))
		}
		_, _ = fmt.Fprintln(w)
	}
	if r.RunDir != "" {
		_, _ = fmt.Fprintf(w, "kept run directory: %s\n\n", Sanitize(r.RunDir))
	}
	_, _ = fmt.Fprintln(w, r.Conclusion())
}

func shortDuration(s string) string {
	d, err := time.ParseDuration(s)
	if err != nil {
		return s
	}
	if d%time.Second == 0 {
		return fmt.Sprintf("%ds", int(d/time.Second))
	}
	return d.String()
}

// WriteRunJSON renders a run report as JSON.
func WriteRunJSON(w io.Writer, r sandbox.Report) error {
	r.StdoutTail = SanitizeLines(r.StdoutTail)
	r.StderrTail = SanitizeLines(r.StderrTail)
	if r.Writes == nil {
		r.Writes = []sandbox.Write{}
	}
	return encode(w, r)
}
