package nodecheck

import "strings"

// Report is the result of a scan. It is JSON-serializable for integration with
// other modules or command-line tools.
type Report struct {
	Findings []Finding    `json:"findings"`
	Counts   map[Kind]int `json:"counts"`
}

// NewReport builds a Report and its per-kind counts.
func NewReport(findings []Finding) Report {
	counts := make(map[Kind]int, len(findings))
	for _, f := range findings {
		counts[f.Kind]++
	}
	return Report{Findings: findings, Counts: counts}
}

// Hidden returns only findings whose path contains a hidden segment.
func (r Report) Hidden() []Finding {
	out := make([]Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if f.Hidden {
			out = append(out, f)
		}
	}
	return out
}

// Suspicious returns only findings classified as suspicious.
func (r Report) Suspicious() []Finding {
	out := make([]Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if f.Suspicious {
			out = append(out, f)
		}
	}
	return out
}

// BySource returns findings whose Source starts with prefix, for example
// "npm:" or "pnpm:".
func (r Report) BySource(prefix string) []Finding {
	out := make([]Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if strings.HasPrefix(f.Source, prefix) {
			out = append(out, f)
		}
	}
	return out
}
