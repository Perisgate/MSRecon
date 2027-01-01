package report

import (
	"fmt"
	"slices"
	"strings"

	"github.com/perisgate/msrecon/pkg/scraping"
	"github.com/perisgate/msrecon/pkg/scraping/det-cache"
)

// Runtime counters and interpreter heuristics are context. A busy host or a
// long-lived process must not create an incident for each observation.
func (r *Result) SummarizeRuntime() {
	byPath := map[string]*scraping.Package{}
	for i := range r.Packages {
		pkg := &r.Packages[i]
		for _, e := range pkg.Evidence {
			switch e.Kind {
			case "project_package", "global_package", "virtual_store", "extracted_cache":
				byPath[e.Path] = pkg
			}
		}
	}
	resources := map[string]bool{}
	issues := strings.Split(r.Issues, "\n")
	for _, sample := range r.Runtime {
		for key, res := range sample.Resources {
			// Only exact directory matches can link a process to a package.
			// Drop unrelated module paths before saving the scan.
			if proc := res.Process; proc != nil && proc.ModuleRoot != "" {
				if pkg := byPath[proc.ModuleRoot]; pkg != nil {
					if !slices.Contains(pkg.RuntimeProcesses, key) {
						pkg.RuntimeProcesses = append(pkg.RuntimeProcesses, key)
					}
				} else {
					proc.ModuleRoot = ""
				}
			}
			if len(res.Domains) == 0 && (res.Process == nil || res.Process.ModuleRoot == "") {
				delete(sample.Resources, key)
				continue
			}
			resources[key] = true
		}
		for _, w := range sample.Warnings {
			message := "Monitor  " + w
			if !slices.Contains(issues, message) {
				issues = append(issues, message)
			}
			r.Partial = true
		}
	}
	for i := range r.Packages {
		slices.Sort(r.Packages[i].RuntimeProcesses)
	}
	r.RuntimeResources = len(resources)
	r.Issues = strings.TrimSpace(strings.Join(issues, "\n"))
}

func packageLabel(p scraping.Package) string {
	var parts []string
	for _, s := range []string{p.Basis, p.Exposure, p.Scope} {
		if s != "" {
			parts = append(parts, label(s))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	if len(p.RuntimeProcesses) > 0 {
		parts = append(parts, "observed paths "+safe(strings.Join(p.RuntimeProcesses, ", ")))
	}
	return fmt.Sprintf("  [%s]", strings.Join(parts, " · "))
}

func response(p scraping.Package) string {
	switch {
	case p.Level == scraping.Priority:
		return "Investigate now. If installed or run here, isolate the host or runner and rotate exposed credentials from a trusted device."
	case p.Scope == "browser":
		return "Check deployed browser bundles and rebuild affected releases from verified dependencies."
	case p.Basis == "watch":
		return "User watch match. Verify package origin and use."
	case p.Basis == "known_release" || p.Basis == "malware_report":
		return "Verify installation and execution in package logs and CI history. This reference alone cannot establish compromise."
	}
	return ""
}

func evidenceLabel(e detcache.Evidence) string {
	if e.LogLine > 0 {
		return fmt.Sprintf("npm %s result · line %d", e.Phase, e.LogLine)
	}
	return e.Kind
}
