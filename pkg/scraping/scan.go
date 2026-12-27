// Package scraping combines project, cache, lockfile and persistence evidence.
package scraping

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/perisgate/msrecon/pkg/hunting"
	"github.com/perisgate/msrecon/pkg/scraping/backlock"
	"github.com/perisgate/msrecon/pkg/scraping/det-cache"
	"github.com/perisgate/msrecon/pkg/scraping/nodecheck"
)

type Options struct {
	Root               string
	UserCache          bool
	System             bool
	OSV                backlock.Queryer
	SuspiciousPackages []string
}

type Package struct {
	*backlock.Entry
	Evidence  []detcache.Evidence `json:"evidence,omitempty"`
	Rule      string              `json:"rule,omitempty"`
	CacheOnly bool                `json:"cache_only,omitempty"`
}

type Report struct {
	Packages    []Package           `json:"packages"`
	Artifacts   []nodecheck.Finding `json:"artifacts,omitempty"`
	Persistence []hunting.Finding   `json:"candidates,omitempty"`
	Alerts      int                 `json:"alerts"`
	OSVEnabled  bool                `json:"osv_enabled"`
	Partial     bool                `json:"partial"`
}

// Scan is local unless an OSV client is supplied. Keep the report even on errors.
func Scan(ctx context.Context, opts Options) (Report, error) {
	r := Report{Partial: true, OSVEnabled: opts.OSV != nil, Packages: []Package{}}
	if opts.Root == "" {
		opts.Root = "."
	}
	root, err := filepath.Abs(opts.Root)
	if err != nil {
		return r, err
	}
	fi, err := os.Lstat(root)
	if err != nil {
		return r, err
	}
	if !fi.IsDir() {
		return r, errors.New("scan root must be a directory, not a symbolic link")
	}
	config := nodecheck.DefaultOptions()
	config.SuspiciousPackages = opts.SuspiciousPackages
	scanner := nodecheck.NewScanner(config)
	nodes, nodeErr := detcache.Project(ctx, root, opts.UserCache, config)
	inv, lockErr := backlock.Scan(ctx, root)
	evidence := map[backlock.ID][]detcache.Evidence{}
	for _, f := range nodes.Findings {
		if ctx.Err() != nil {
			return r, ctx.Err()
		}
		id := backlock.ID{Name: f.Package, Version: f.Version}
		if !id.Valid() {
			r.Artifacts = append(r.Artifacts, f)
			if f.Suspicious || f.Kind == nodecheck.KindBrokenSymlink || f.Kind == nodecheck.KindNodeModulesHidden {
				r.Alerts++
			}
			continue
		}
		inv.Include(id)
		evidence[id] = append(evidence[id], detcache.Describe(f))
	}
	var huntErr, queryErr error
	r.Persistence, huntErr = hunting.Scan(ctx, root, opts.System)
	for _, f := range r.Persistence {
		if len(f.Indicators) > 0 {
			r.Alerts++
		}
		if f.Kind == "lifecycle" {
			id := backlock.ID{Name: f.Package, Version: f.Version}
			if id.Valid() {
				inv.Include(id)
				evidence[id] = append(evidence[id], detcache.Evidence{Path: f.Path, Kind: f.Kind, Source: "hunting", Reason: strings.Join(f.Indicators, ",")})
			}
		}
	}
	if opts.OSV != nil {
		queryErr = inv.Check(ctx, opts.OSV)
	}
	for _, entry := range inv.Sorted() {
		p := Package{Entry: entry, Evidence: evidence[entry.ID], Rule: scanner.Match(entry.Name, entry.Version)}
		hasCache, hasLocal := false, len(p.Locks) > 0
		for _, e := range p.Evidence {
			if detcache.IsCache(e) {
				hasCache = true
			} else if e.Kind != "lifecycle" {
				hasLocal = true
			}
			if e.Reason != "" && p.Rule == "" && e.Kind != "lifecycle" {
				p.Rule = e.Reason
			}
		}
		p.CacheOnly = hasCache && !hasLocal
		if len(p.Advisories) > 0 || p.Rule != "" {
			r.Alerts++
		}
		r.Packages = append(r.Packages, p)
	}
	err = errors.Join(nodeErr, lockErr, huntErr, queryErr, ctx.Err())
	r.Partial = err != nil
	return r, err
}
