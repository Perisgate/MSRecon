// Package detcache distinguishes cached files from historical references.
package detcache

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/perisgate/msrecon/pkg/scraping/nodecheck"
)

// Evidence describes where a version was observed. An index alone does not
// establish that the corresponding archive still exists.
type Evidence struct {
	Path    string `json:"path"`
	Source  string `json:"source"`
	Kind    string `json:"kind"`
	LogLine int    `json:"log_line,omitempty"`
	Phase   string `json:"phase,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

func Describe(f nodecheck.Finding) Evidence {
	e := Evidence{Path: f.Path, Source: f.Source, Kind: string(f.Kind), Reason: f.Reason, LogLine: f.LogLine, Phase: f.Phase}
	if f.Kind == nodecheck.KindPackage {
		switch {
		case f.Source == "project":
			e.Kind = "project_package"
		case strings.HasSuffix(f.Source, ":global") || f.Source == "node:node-path":
			e.Kind = "global_package"
		case f.Source == "pnpm:virtual-store":
			e.Kind = "virtual_store"
		default:
			e.Kind = "extracted_cache"
		}
	}
	return e
}

func IsCache(e Evidence) bool {
	return e.Kind == "extracted_cache" || e.Kind == string(nodecheck.KindCacheIndex) || e.Kind == string(nodecheck.KindCacheArchive)
}

// Scan is the standalone cache-only entry point. A nil roots slice enables user caches.
func Scan(ctx context.Context, roots []nodecheck.CacheRoot, opts nodecheck.Options) (nodecheck.Report, error) {
	opts.InspectPackages = true
	opts.IncludeAllPackages = true
	list, err := nodecheck.NewScanner(opts).ScanCaches(ctx, roots)
	var issues []error
	for i := range list {
		f := &list[i]
		if (f.Kind == nodecheck.KindCacheIndex || f.Kind == nodecheck.KindCacheArchive) && f.Error == "" && (f.Package == "" || f.Version == "") {
			f.Error = "missing cache package name or version"
			issues = append(issues, fmt.Errorf("%s: %s", f.Path, f.Error))
		}
	}
	return nodecheck.NewReport(list), errors.Join(append(issues, err)...)
}

// Project discovers nested workspaces while scanning node_modules, then
// inspects their cache roots. Hidden npm locks are handled by backlock.
func Project(ctx context.Context, root string, userCache bool, opts nodecheck.Options) (nodecheck.Report, error) {
	opts.InspectPackages = true
	opts.IncludeAllPackages = true
	opts.Matcher = nodecheck.DefaultMatcher()
	opts.Matcher.NamePatterns = append(opts.Matcher.NamePatterns, ".pnpm-store", ".npm")
	files, projectErr := nodecheck.NewScanner(opts).ScanProject(ctx, root)
	roots := []nodecheck.CacheRoot{}
	seen := map[string]bool{}
	add := func(r nodecheck.CacheRoot) {
		if r.Kind == "hidden-lockfile" {
			return
		}
		key := r.Manager + ":" + r.Kind + ":" + r.Path
		if !seen[key] {
			seen[key] = true
			roots = append(roots, r)
		}
	}
	if userCache {
		for _, r := range nodecheck.DiscoverCaches() {
			add(r)
		}
	}
	for _, f := range files {
		switch filepath.Base(f.Path) {
		case "_cacache":
			if filepath.Base(filepath.Dir(f.Path)) != ".npm" || filepath.Dir(f.Path) == root {
				add(nodecheck.CacheRoot{Manager: "npm", Kind: "cache", Path: f.Path})
			}
		case ".npm":
			add(nodecheck.CacheRoot{Manager: "npm", Kind: "cache", Path: f.Path})
		case ".pnpm-store":
			add(nodecheck.CacheRoot{Manager: "pnpm", Kind: "store", Path: f.Path})
		case ".pnpm":
			add(nodecheck.CacheRoot{Manager: "pnpm", Kind: "virtual-store", Path: f.Path, Patterns: []string{"*/node_modules"}})
		case ".yarn":
			for _, r := range nodecheck.ProjectCacheRoots(filepath.Dir(f.Path)) {
				if r.Manager == "yarn" {
					add(r)
				}
			}
		}
	}
	cache, cacheErr := Scan(ctx, roots, opts)
	return nodecheck.Merge(append(files, cache.Findings...)), errors.Join(projectErr, cacheErr)
}
