// Package report renders scan evidence for people and for automation.
package report

import (
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/term"
	"github.com/perisgate/msrecon/pkg/scraping/nodecheck"
)

func status(color, symbol, target, detail string) string {
	label := symbol + " " + safe(target)
	if _, plain := os.LookupEnv("NO_COLOR"); !plain && os.Getenv("TERM") != "dumb" {
		label = "\033[1;" + color + "m" + label + "\033[0m"
	}
	return label + "  " + safe(detail)
}

// Clean indicates that the enabled checks found no matches.
func Clean(target, detail string) string { return status("32", "✔", target, detail) }

// Anomaly marks evidence requiring review.
func Anomaly(target, detail string) string { return status("31", "✘", target, detail) }

// Inconclusive marks missing coverage independently from rule matches.
func Inconclusive(target, detail string) string { return status("97", "?", target, detail) }

type section struct {
	title string
	rows  []string
	total int
}

func (s *section) add(row string) {
	s.total++
	if len(s.rows) < 8 {
		s.rows = append(s.rows, row)
	}
}
func (s section) write(w io.Writer) {
	if s.total == 0 {
		return
	}
	fmt.Fprintf(w, "\n  %s (%d)\n", s.title, s.total)
	for _, row := range s.rows {
		fmt.Fprintln(w, "    "+row)
	}
	if n := s.total - len(s.rows); n > 0 {
		fmt.Fprintf(w, "    … %d more in JSON or Markdown\n", n)
	}
}

func label(s string) string { return safe(strings.ReplaceAll(s, "_", " ")) }

// Summary uses the actual terminal destination even when Bubble Tea buffers the text.
func (r Result) Summary(destination io.Writer) string {
	packages := section{title: "Package alerts"}
	persistence := section{title: "Startup and script indicators"}
	files := section{title: "Filesystem alerts"}
	gaps := section{title: "Incomplete checks"}
	cache := section{title: "Cache only · no rule match"}
	other := section{title: "Other locations · no indicators"}
	checked := 0
	for _, p := range r.Packages {
		if p.Checked {
			checked++
		}
		id := safe(p.Name + "@" + p.Version)
		if p.Rule == "" && len(p.Advisories) == 0 {
			if p.CacheOnly {
				cache.add(id)
			}
			continue
		}
		if p.CacheOnly {
			id += "  [cache only]"
		}
		lines := []string{id}
		if p.Rule != "" {
			lines = append(lines, "Rule      "+safe(p.Rule))
		}
		for _, v := range p.Advisories {
			lines = append(lines, "OSV       "+safe(strings.TrimSpace(v.ID+" "+v.Summary)))
		}
		var paths []string
		for _, lock := range p.Locks {
			paths = append(paths, "Lockfile  "+safe(lock))
		}
		for _, e := range p.Evidence {
			paths = append(paths, label(e.Kind)+"  "+safe(e.Path))
		}
		lines = append(lines, paths[:min(len(paths), 3)]...)
		if len(paths) > 3 {
			lines = append(lines, fmt.Sprintf("+ %d more paths in the export", len(paths)-3))
		}
		packages.add(strings.Join(lines, "\n      "))
	}
	for _, f := range r.Persistence {
		row := label(f.Kind) + "  " + safe(f.Path)
		if len(f.Indicators) > 0 {
			persistence.add(row + "\n      " + label(strings.Join(f.Indicators, ", ")))
		} else {
			other.add(row)
		}
	}
	for _, f := range r.Artifacts {
		if f.Suspicious || f.Kind == nodecheck.KindBrokenSymlink || f.Kind == nodecheck.KindNodeModulesHidden {
			row := label(string(f.Kind)) + "  " + safe(f.Path)
			if f.Reason != "" {
				row += "\n      " + safe(f.Reason)
			}
			if f.Error != "" {
				row += "\n      " + safe(f.Error)
			}
			files.add(row)
		} else if f.Error != "" {
			gaps.add(safe(f.Path + "  " + f.Error))
		}
	}
	for _, issue := range strings.Split(r.Issues, "\n") {
		if issue != "" {
			gaps.add(safe(issue))
		}
	}
	runtime := r.runtimeSummary(&gaps)
	var b strings.Builder
	fmt.Fprintln(&b, "\nMSRecon  /  Scan results")
	fmt.Fprintln(&b, "──────────────────────────────────────────────────")
	if r.Partial || gaps.total > 0 {
		fmt.Fprintln(&b, Inconclusive("INCOMPLETE", "Some checks had limited coverage."))
	}
	if r.Alerts > 0 {
		detail := fmt.Sprintf("%d alerts", r.Alerts)
		if r.Alerts == 1 {
			detail = "1 alert"
		}
		fmt.Fprintln(&b, Anomaly("REVIEW", detail+" · inspect the evidence below"))
	} else if !r.Partial && gaps.total == 0 {
		fmt.Fprintln(&b, Clean("COMPLETE", "No rule matches. Safety is not guaranteed."))
	}
	osv := "off"
	if r.OSVEnabled {
		osv = fmt.Sprintf("%d/%d checked", checked, len(r.Packages))
	}
	samples := "off"
	if len(r.Runtime) > 0 {
		samples = fmt.Sprintf("%d samples", len(r.Runtime))
	}
	fmt.Fprintf(&b, "\n  Package versions  %d\n  OSV               %s\n  Runtime           %s\n", len(r.Packages), osv, samples)
	for _, s := range []section{packages, persistence, files, runtime, gaps, cache, other} {
		s.write(&b)
	}
	f, ok := destination.(*os.File)
	if !ok || !term.IsTerminal(f.Fd()) {
		return ansi.Strip(b.String())
	}
	return b.String()
}

// Group repeated samples by resource and keep an example of the signal.
func (r Result) runtimeSummary(gaps *section) section {
	runtime := section{title: "Runtime alerts by resource"}
	counts := map[string]int{}
	rows := map[string]string{}
	warnings := map[string]bool{}
	for _, sample := range r.Runtime {
		for _, w := range sample.Warnings {
			if !warnings[w] {
				gaps.add("Monitor  " + safe(w))
				warnings[w] = true
			}
		}
		for key, res := range sample.Resources {
			counts[key]++
			if counts[key] > 1 {
				continue
			}
			name := safe(key)
			if p := res.Process; p != nil {
				name = fmt.Sprintf("%s (PID %d)", safe(p.Name), p.PID)
			}
			row := name + "  ·  " + safe(strings.Join(res.Domains, ", "))
			for _, f := range res.Findings {
				row += fmt.Sprintf("\n      %s  %.3g  (threshold %.3g)", label(f.Metric), f.Value, f.Threshold)
			}
			if len(res.Events) > 0 {
				row += "\n      " + label(strings.Join(res.Events, ", "))
			}
			rows[key] = row
		}
	}
	for _, key := range slices.Sorted(maps.Keys(rows)) {
		row := rows[key]
		if counts[key] > 1 {
			row += fmt.Sprintf("\n      Seen in %d samples · first observation shown", counts[key])
		}
		runtime.add(row)
	}
	return runtime
}
