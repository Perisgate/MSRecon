package scraping

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/perisgate/msrecon/pkg/scraping/det-cache"
	"github.com/perisgate/msrecon/pkg/scraping/nodecheck"
)

const (
	Priority = "priority"
	Review   = "review"
	Advisory = "advisory"
)

var malID = regexp.MustCompile(`^MAL-[0-9]{4}-[0-9]+$`)

// Match structured report identifiers, never keywords in vulnerability text.
func (p Package) malwareReport() string {
	for _, v := range p.Advisories {
		if malID.MatchString(v.ID) {
			return v.ID
		}
		for _, id := range v.Aliases {
			if malID.MatchString(id) {
				return id
			}
		}
		if strings.HasPrefix(v.ID, "GHSA-") && (v.Summary == "Malware in "+p.Name || v.Summary == "Malicious code in "+p.Name+" (npm)") {
			return v.ID
		}
	}
	return ""
}

func (p Package) Alert() bool {
	return p.Level == Priority || p.Level == Review || (p.Level == "" && p.Rule != "")
}

// One decision per exact version, even when a lock, a cache and several
// advisories all describe it. A user cache can span unrelated projects.
func (p *Package) assess() {
	var scripts []string
	cache, tree, installed, ran := false, false, false, false
	for _, e := range p.Evidence {
		if e.Kind == "lifecycle" && e.Reason != "" {
			scripts = append(scripts, strings.Split(e.Reason, ",")...)
		} else if e.Reason != "" && p.Rule == "" {
			p.Rule = e.Reason
		}
		switch {
		case e.Kind == string(nodecheck.KindNpmRun):
			ran = true
		case detcache.IsCache(e):
			cache = true
		case e.Kind == "global_package":
			installed = true
		case e.Kind == "project_package":
			parent := filepath.Dir(e.Path)
			if strings.HasPrefix(filepath.Base(parent), "@") {
				parent = filepath.Dir(parent)
			}
			// Backups, fixtures and stores may contain package trees as data.
			path := "/" + filepath.ToSlash(parent) + "/"
			if filepath.Base(parent) == "node_modules" && !strings.Contains(path, "/.pnpm/") && !strings.Contains(path, "/.yarn/") && !strings.Contains(path, "/.npm/") && !strings.Contains(path, "/.cache/") {
				installed = true
			}
			tree = true
		case e.Kind == "virtual_store":
			tree = true
		}
	}
	switch {
	case ran:
		p.Exposure = "npm_lifecycle_result"
	case installed:
		p.Exposure = "package_files"
	case tree:
		p.Exposure = "stored_tree"
	case len(p.Locks) > 0:
		p.Exposure = "lock_reference"
	case cache:
		p.Exposure = "cache_only"
		p.CacheOnly = true
	default:
		p.Exposure = "manifest"
	}
	known, scope := nodecheck.KnownRelease(p.Name, p.Version)
	report := p.malwareReport()
	switch {
	case known != "":
		p.Level, p.Basis, p.Scope = Review, "known_release", scope
		if scope == "host" && (ran || installed) {
			p.Level = Priority
		}
	case report != "":
		p.Level, p.Basis = Review, "malware_report"
		if ran {
			p.Level = Priority
		}
		p.Rule = report
	case len(scripts) > 0:
		slices.Sort(scripts)
		p.Level, p.Basis, p.Rule = Review, "lifecycle", strings.Join(slices.Compact(scripts), ", ")
	case p.Rule != "":
		p.Level, p.Basis = Review, "watch"
	case len(p.Advisories) > 0:
		p.Level, p.Basis = Advisory, "osv"
	}
	// Prioritize paths that explain the decision, especially after removal.
	slices.SortStableFunc(p.Evidence, func(a, b detcache.Evidence) int {
		rank := func(e detcache.Evidence) int {
			switch {
			case e.Kind == string(nodecheck.KindNpmRun) || (e.Kind == "lifecycle" && e.Reason != ""):
				return 0
			case detcache.IsCache(e):
				return 2
			default:
				return 1
			}
		}
		return rank(a) - rank(b)
	})
}
