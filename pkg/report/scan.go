package report

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strconv"

	"github.com/perisgate/msrecon/pkg/monitor"
	"github.com/perisgate/msrecon/pkg/scraping"
	"github.com/perisgate/msrecon/pkg/scraping/nodecheck"
)

type Result struct {
	scraping.Report
	Runtime []monitor.Report `json:"runtime,omitempty"`
	Issues  string           `json:"issues,omitempty"`
}

func (result Result) Write(w io.Writer, jsonMode bool) error {

	if jsonMode {
		return json.NewEncoder(w).Encode(result)
	}
	out := bufio.NewWriter(w)
	for _, p := range result.Packages {
		id := p.Name + "@" + p.Version
		if p.Rule != "" {
			fmt.Fprintln(out, Anomaly(id, strconv.Quote(p.Rule)))
		}
		for _, v := range p.Advisories {
			fmt.Fprintln(out, Anomaly(id, strconv.Quote(v.ID+" "+v.Summary)))
		}
		if p.CacheOnly {
			fmt.Fprintf(out, "Cache only  %s\n", id)
		}
		if p.CacheOnly || p.Rule != "" || len(p.Advisories) > 0 {
			for _, lock := range p.Locks {
				fmt.Fprintf(out, "  lock %q\n", lock)
			}
			for _, e := range p.Evidence {
				fmt.Fprintf(out, "  %s %q\n", e.Kind, e.Path)
			}
		}
	}
	for _, f := range result.Artifacts {
		if f.Suspicious || f.Error != "" || f.Kind == nodecheck.KindNodeModulesHidden || f.Kind == nodecheck.KindBrokenSymlink {
			fmt.Fprintf(out, "Review %s %q %q\n", f.Kind, f.Path, f.Reason)
		}
	}
	for _, f := range result.Persistence {
		fmt.Fprintf(out, "Review %s %q %v\n", f.Kind, f.Path, f.Indicators)
	}
	for _, sample := range result.Runtime {
		for key, r := range sample.Resources {
			fmt.Fprintf(out, "Sample %d %q %v %v\n", sample.Sample, key, r.Domains, r.Events)
			for _, f := range r.Findings {
				fmt.Fprintf(out, "  %s %.3f (threshold %.3f) %s\n", f.Metric, f.Value, f.Threshold, f.Reason)
			}
		}
		for _, warning := range sample.Warnings {
			fmt.Fprintln(out, "Monitor:", warning)
		}
	}
	fmt.Fprintf(out, "%d package versions, %d review candidates, %d alerts, OSV enabled=%t\n", len(result.Packages), len(result.Persistence), result.Alerts, result.OSVEnabled)
	if result.Partial {
		fmt.Fprintln(out, Inconclusive("Scan", "Incomplete results"))
	} else if result.Alerts == 0 {
		fmt.Fprintln(out, Clean("Scan", "No rule matches. Review candidates separately. Safety is not guaranteed."))
	}
	return out.Flush()
}
