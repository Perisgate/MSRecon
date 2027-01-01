package nodecheck

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bmatcuk/doublestar/v4"
)

// ScanCaches reads local artifacts without invoking a package manager.
func (s *Scanner) ScanCaches(ctx context.Context, caches []CacheRoot) ([]Finding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if caches == nil {
		caches = DiscoverCaches()
	}
	var out []Finding
	var issues []error
	for _, c := range caches {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		if c.Path == "" {
			continue
		}
		root := filepath.Clean(c.Path)
		// Project roots can include a symlinked .yarn or node_modules.
		parent := filepath.Dir(root)
		if filepath.Base(parent) == ".yarn" || filepath.Base(parent) == "node_modules" {
			if fi, e := os.Lstat(parent); e == nil && fi.Mode()&os.ModeSymlink != 0 {
				continue
			}
		}
		info, err := os.Lstat(root)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			issues = append(issues, err)
			continue
		}
		if !info.IsDir() {
			continue
		}
		source := c.Manager + ":" + c.Kind
		packages := func(p string) {
			if !s.opts.InspectPackages {
				return
			}
			list, e := s.ScanNodeModulesPackages(ctx, p)
			if e != nil {
				issues = append(issues, e)
			}
			for i := range list {
				list[i].Source = source
			}
			out = append(out, list...)
		}
		defaultPatterns := len(c.Patterns) == 0
		if defaultPatterns {
			out = append(out, Finding{Path: root, Kind: KindCacheDir, Source: source, Hidden: isHiddenRel(filepath.ToSlash(root)), FoundAt: time.Now()})
			switch {
			case source == "pnpm:store":
				c.Patterns = []string{"v*/files/*/*-index.json", "files/*/*-index.json", "v*/index/*/*.json", "index/*/*.json"}
			case source == "npm:cache":
				c.Patterns = []string{"_logs/*-debug*.log", "**/content-v2/*/*/*/*", "**/index-v5/*/*/*", "**/node_modules"}
			case c.Manager == "yarn":
				c.Patterns = []string{"**/*.zip", "**/node_modules"}
			default:
				if c.Kind == "global" || c.Kind == "node-path" || filepath.Base(root) == "node_modules" {
					packages(root)
				}
				continue
			}
		}
		// Walk once so even literal pattern prefixes cannot traverse links.
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if walkErr != nil {
				issues = append(issues, walkErr)
				return nil
			}
			if p == root || d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if c.Kind == "hidden-lockfile" && d.IsDir() {
				return fs.SkipDir
			}
			rel, e := filepath.Rel(root, p)
			if e != nil {
				return e
			}
			rel = filepath.ToSlash(rel)
			if source == "pnpm:store" && defaultPatterns && d.IsDir() && rel == "v10/files" {
				return fs.SkipDir
			}
			var pattern string
			for _, pat := range c.Patterns {
				ok, e := doublestar.Match(pat, rel)
				if e != nil {
					return e
				}
				if ok {
					pattern = pat
					break
				}
			}
			if pattern == "" {
				return nil
			}
			f := Finding{Path: p, Source: source, Hidden: isHiddenRel(filepath.ToSlash(p)), Pattern: pattern, FoundAt: time.Now()}
			if d.IsDir() {
				f.Kind = KindCacheDir
				if d.Name() == "node_modules" {
					f.Kind = KindNodeModules
					packages(p)
				}
				out = append(out, f)
				if f.Kind == KindNodeModules {
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			fi, e := d.Info()
			if e != nil {
				issues = append(issues, e)
				return nil
			}
			f.Size = fi.Size()
			var m metadata
			switch {
			case source == "npm:cache" && strings.HasPrefix(rel, "_logs/"):
				runs, err := s.npmRuns(ctx, f)
				out = append(out, runs...)
				if err != nil {
					issues = append(issues, fmt.Errorf("%s: %w", p, err))
				}
				return nil
			case strings.HasSuffix(rel, ".zip"):
				f.Kind = KindCacheArchive
				m, e = yarnZip(ctx, p)
			case d.Name() == ".package-lock.json" || c.Manager == "npm" && strings.Contains("/"+rel, "/index-v5/"):
				f.Kind = KindCacheIndex
				if d.Name() == ".package-lock.json" {
					f.Kind = KindLockfile
				}
				refs, err := s.references(ctx, f)
				out = append(out, refs...)
				if err != nil {
					issues = append(issues, fmt.Errorf("%s: %w", p, err))
				}
				if f.Kind == KindCacheIndex {
					return nil
				}
			case c.Manager == "pnpm" && strings.HasSuffix(rel, ".json"):
				f.Kind = KindCacheIndex
				m, e = manifest(p)
			case c.Manager == "npm":
				f.Kind = KindCacheArchive
				m, e = npmBlob(ctx, p)
				if e == nil && m.Name == "" {
					return nil
				}
			default:
				return nil
			}
			if e != nil {
				f.Error = e.Error()
				issues = append(issues, fmt.Errorf("%s: %w", p, e))
			}
			s.classify(&f, m)
			out = append(out, f)
			return nil
		})
		if err != nil {
			issues = append(issues, err)
		}
	}
	return dedupFindings(out), errors.Join(issues...)
}
