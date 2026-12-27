package report

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/perisgate/msrecon/pkg/monitor"
	"github.com/perisgate/msrecon/pkg/scraping"
)

type Result struct {
	scraping.Report
	Runtime []monitor.Report `json:"runtime,omitempty"`
	Issues  string           `json:"issues,omitempty"`
}

// Write preserves the JSON interface used by scripts.
func (r Result) Write(w io.Writer, jsonMode bool) error {
	if jsonMode {
		return json.NewEncoder(w).Encode(r)
	}
	_, err := io.WriteString(w, r.Summary(w))
	return err
}

// Save creates a private report and refuses to replace any existing path.
func (r Result) Save(path string, markdown bool) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if markdown {
		err = r.Markdown(file)
	} else {
		err = r.Write(file, true)
	}
	return errors.Join(err, file.Close())
}

// Quote untrusted strings before rendering them in terminal or indented
// Markdown code blocks. In particular paths and advisories may contain ANSI.
func safe(s string) string {
	if strings.IndexFunc(s, func(r rune) bool { return !strconv.IsPrint(r) }) < 0 {
		return s
	}
	quoted := strconv.Quote(s)
	return quoted[1 : len(quoted)-1]
}

type document struct{ *bufio.Writer }

func (d document) heading(name string) { fmt.Fprintf(d, "\n## %s\n\n", name) }
func (d document) line(format string, args ...any) {
	fmt.Fprintln(d, "    "+safe(fmt.Sprintf(format, args...)))
}

func (r Result) Markdown(w io.Writer) error {
	d := document{bufio.NewWriter(w)}
	status := "COMPLETE"
	if r.Alerts > 0 {
		status = "REVIEW"
	}
	if r.Partial {
		status = "INCOMPLETE"
	}
	fmt.Fprintf(d, "# MSRecon scan  ·  %s\n\n", status)
	osv := "off"
	checked, cacheOnly := 0, 0
	for _, p := range r.Packages {
		if p.Checked {
			checked++
		}
		if p.CacheOnly {
			cacheOnly++
		}
	}
	if r.OSVEnabled {
		osv = fmt.Sprintf("%d/%d checked", checked, len(r.Packages))
	}
	d.line("Alerts  %d    Package versions  %d    Cache only  %d", r.Alerts, len(r.Packages), cacheOnly)
	d.line("Review candidates  %d    OSV  %s    Runtime samples  %d", len(r.Persistence), osv, len(r.Runtime))
	if r.Partial {
		d.heading("Incomplete checks")
		for _, issue := range strings.Split(r.Issues, "\n") {
			if issue != "" {
				d.line("%s", issue)
			}
		}
	} else if r.Alerts == 0 {
		d.line("No rule matches. This does not guarantee safety.")
	}
	// Alerting packages and persistence indicators precede routine evidence.
	for _, priority := range []bool{true, false} {
		title := "Package alerts"
		if !priority {
			title = "Other package versions"
		}
		shown := 0
		for _, p := range r.Packages {
			alert := p.Rule != "" || len(p.Advisories) > 0
			if alert != priority {
				continue
			}
			if shown == 0 {
				d.heading(title)
			}
			shown++
			tag := ""
			if p.CacheOnly {
				tag = "  [cache only]"
			}
			d.line("%s@%s%s", p.Name, p.Version, tag)
			if p.Rule != "" {
				d.line("  Rule  %s", p.Rule)
			}
			for _, v := range p.Advisories {
				d.line("  OSV   %s  %s", v.ID, v.Summary)
			}
			for _, lock := range p.Locks {
				d.line("  Lock  %s", lock)
			}
			for _, e := range p.Evidence {
				d.line("  %s  %s", e.Kind, e.Path)
			}
		}
		shown = 0
		for _, f := range r.Persistence {
			if (len(f.Indicators) > 0) != priority {
				continue
			}
			if shown == 0 {
				if priority {
					d.heading("Persistence indicators")
				} else {
					d.heading("Other locations to review")
				}
			}
			shown++
			d.line("%-16s  %s", f.Kind, f.Path)
			if priority {
				d.line("  %s", strings.Join(f.Indicators, ", "))
			}
		}
	}
	artifacts := false
	for _, f := range r.Artifacts {
		if !artifacts {
			d.heading("Filesystem artifacts")
			artifacts = true
		}
		d.line("%-16s  %s", f.Kind, f.Path)
		if f.Reason != "" {
			d.line("  %s", f.Reason)
		}
		if f.Error != "" {
			d.line("  %s", f.Error)
		}
	}
	if len(r.Runtime) > 0 {
		d.heading("Runtime observations")
		warnings := map[string]bool{}
		observations := 0
		for _, sample := range r.Runtime {
			for _, key := range slices.Sorted(maps.Keys(sample.Resources)) {
				res := sample.Resources[key]
				observations++
				name := key
				if res.Process != nil {
					name += "  " + res.Process.Name
				}
				d.line("Sample %d  %s  [%s]", sample.Sample, name, strings.Join(res.Domains, ", "))
				if len(res.Events) > 0 {
					d.line("  %s", strings.Join(res.Events, ", "))
				}
				for _, f := range res.Findings {
					d.line("  %s %.3f  threshold %.3f  %s", f.Metric, f.Value, f.Threshold, f.Reason)
				}
			}
			for _, warning := range sample.Warnings {
				if !warnings[warning] {
					d.line("Warning  %s", warning)
					warnings[warning] = true
				}
			}
		}
		if observations == 0 {
			d.line("No runtime alerts in this sample window.")
		}
	}
	return d.Flush()
}
