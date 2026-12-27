package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perisgate/msrecon/pkg/monitor"
	"github.com/perisgate/msrecon/pkg/scraping"
	"github.com/perisgate/msrecon/pkg/scraping/backlock"
)

func TestReportFormats(t *testing.T) {
	r := Result{Report: scraping.Report{Partial: true, Alerts: 1}, Issues: "incomplete\n\033[31munsafe"}
	for i := 0; i < 12; i++ {
		entry := &backlock.Entry{ID: backlock.ID{Name: "example", Version: "1.0.0"}, Locks: []string{"dir\n# injected"}}
		r.Packages = append(r.Packages, scraping.Package{Entry: entry, CacheOnly: true})
	}
	r.Packages[11].Rule = "test rule"
	var cli, md bytes.Buffer
	if err := r.Write(&cli, false); err != nil {
		t.Fatal(err)
	}
	if err := r.Markdown(&md); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{cli.String(), md.String()} {
		if strings.ContainsAny(s, "\x1b") || strings.Contains(s, "\n# injected") || !strings.Contains(s, "INCOMPLETE") || !strings.Contains(s, "test rule") {
			t.Fatal(s)
		}
	}
	if !strings.Contains(cli.String(), "3 more") || strings.Count(md.String(), "example@") != 12 {
		t.Fatal(cli.String(), md.String())
	}
	for _, markdown := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "output")
		if err := r.Save(path, markdown); err != nil {
			t.Fatal(err)
		}
		if err := r.Save(path, !markdown); !errors.Is(err, os.ErrExist) {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil || (markdown && !bytes.Equal(b, md.Bytes())) || (!markdown && !json.Valid(b)) {
			t.Fatal(err, string(b))
		}
	}
}

func TestSummaryStatus(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	var r Result
	if s := r.Summary(nil); !strings.Contains(s, "✔ COMPLETE") {
		t.Fatal(s)
	}
	r.Partial = true
	r.Alerts = 2
	r.Issues = "missing lockfile"
	for range 2 {
		r.Runtime = append(r.Runtime, monitor.Report{Resources: map[string]monitor.Resource{"process/7/1": {Process: &monitor.Process{PID: 7, Name: "example"}, Domains: []string{"cpu"}}}})
	}
	s := r.Summary(nil)
	for _, want := range []string{"? INCOMPLETE", "✘ REVIEW", "2 alerts", "Seen in 2 samples", "missing lockfile"} {
		if !strings.Contains(s, want) {
			t.Error(want, s)
		}
	}
	if strings.Contains(s, "✔") || strings.Count(s, "example (PID 7)") != 1 {
		t.Fatal(s)
	}
}
