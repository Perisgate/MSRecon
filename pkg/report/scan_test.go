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
	"github.com/perisgate/msrecon/pkg/scraping/det-cache"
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
	for _, want := range []string{"? INCOMPLETE", "! REVIEW", "2 alerts", "Seen in 2 samples", "missing lockfile"} {
		if !strings.Contains(s, want) {
			t.Error(want, s)
		}
	}
	if strings.Contains(s, "✔") || strings.Count(s, "example (PID 7)") != 1 {
		t.Fatal(s)
	}
}

func TestRuntimeIsContextAndMatchesOnlyExactPath(t *testing.T) {
	const folder = "/app/node_modules/mod"
	r := Result{Report: scraping.Report{Packages: []scraping.Package{{
		Entry:    &backlock.Entry{ID: backlock.ID{Name: "mod", Version: "1.2.3"}},
		Evidence: []detcache.Evidence{{Kind: "project_package", Path: folder}},
	}}}}
	for range 3 {
		r.Runtime = append(r.Runtime, monitor.Report{
			Resources: map[string]monitor.Resource{
				"process/21/100": {Process: &monitor.Process{ModuleRoot: folder}},
				"process/22/100": {Process: &monitor.Process{ModuleRoot: folder + "-other"}},
				"cpu":            {Domains: []string{"cpu"}, Findings: []monitor.Finding{{Metric: "cpu_pct", Value: 95}}},
			},
			Warnings: []string{"limited sample"},
		})
	}
	r.SummarizeRuntime()
	b, err := json.Marshal(r)
	if err != nil || strings.Contains(string(b), "-other") || r.Alerts != 0 || r.RuntimeResources != 2 || !r.Partial || strings.Count(r.Issues, "limited sample") != 1 || strings.Join(r.Packages[0].RuntimeProcesses, ",") != "process/21/100" {
		t.Fatal(string(b), err)
	}
}

func TestPrioritySurvivesPartialScanAndExports(t *testing.T) {
	root := t.TempDir()
	logs := filepath.Join(root, ".npm", "_logs")
	if err := os.MkdirAll(logs, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(logs, "test-debug-0.log"), []byte("1 verbose argv SECRET\n2 info run axios@1.14.1 postinstall { code: 0, signal: null }"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "package.json"), []byte(`{"scripts":{"install":"node missing.js"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	scan, err := scraping.Scan(t.Context(), scraping.Options{Root: root})
	if err != nil || !scan.Partial || scan.Priority != 1 || scan.Alerts != 1 || scan.LimitedCandidates != 1 {
		t.Fatal(scan, err)
	}
	r := Result{Report: scan}
	var md bytes.Buffer
	if err := r.Markdown(&md); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{r.Summary(nil), md.String()} {
		for _, part := range []string{"PRIORITY", "INCOMPLETE", "axios@1.14.1", "postinstall result · line 2", "GHSA-fw8c-xr5c-95f9"} {
			if !strings.Contains(out, part) || strings.Contains(out, "SECRET") {
				t.Fatal(out)
			}
		}
	}
}
