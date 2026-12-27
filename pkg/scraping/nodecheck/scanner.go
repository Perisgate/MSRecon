package nodecheck

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Scanner scans projects and package manager caches.
type Scanner struct {
	opts   Options
	denied map[string]bool
}

// NewScanner returns a Scanner with defaults applied.
func NewScanner(opts Options) *Scanner {
	s := &Scanner{opts: opts.withDefaults(), denied: map[string]bool{}}
	for _, id := range opts.SuspiciousPackages {
		s.denied[id] = true
	}
	return s
}

// Options returns a copy of the scanner options.
func (s *Scanner) Options() Options {
	return s.opts
}

// Scan runs a project scan and a cache scan concurrently.
func (s *Scanner) Scan(ctx context.Context) (Report, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		findings []Finding
		errs     []error
	)

	add := func(fs []Finding, err error) {
		mu.Lock()
		defer mu.Unlock()
		findings = append(findings, fs...)
		if err != nil {
			errs = append(errs, err)
		}
	}

	for _, root := range s.opts.Roots {
		wg.Add(1)
		go func(root string) {
			defer wg.Done()
			f, err := s.ScanProject(ctx, root)
			add(f, err)
		}(root)
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		caches := s.opts.Caches
		if caches == nil {
			caches = DiscoverCaches()
			for _, root := range s.opts.Roots {
				caches = append(caches, ProjectCacheRoots(root)...)
			}
		}
		f, err := s.ScanCaches(ctx, caches)
		add(f, err)
	}()

	wg.Wait()

	return Merge(findings), errors.Join(errs...)
}

// Merge deduplicates project and cache results, preferring manager-specific sources.
func Merge(findings []Finding) Report {
	findings = dedupFindings(findings)
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Path == findings[j].Path {
			if findings[i].Kind == findings[j].Kind {
				if findings[i].Package == findings[j].Package {
					return findings[i].Version < findings[j].Version
				}
				return findings[i].Package < findings[j].Package
			}
			return findings[i].Kind < findings[j].Kind
		}
		return findings[i].Path < findings[j].Path
	})

	return NewReport(findings)
}

// ScanProject scans one project root for node_modules and hidden variants.
func (s *Scanner) ScanProject(ctx context.Context, root string) ([]Finding, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	root = filepath.Clean(root)
	info, err := os.Lstat(root)
	if err != nil {
		return nil, fmt.Errorf("nodecheck: stat root %q: %w", root, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("nodecheck: root %q is not a directory", root)
	}

	m := s.opts.Matcher
	if m.IsZero() {
		m = DefaultMatcher()
	}
	skip := make(map[string]struct{}, len(s.opts.SkipDirNames))
	for _, n := range s.opts.SkipDirNames {
		skip[n] = struct{}{}
	}

	var out []Finding
	var issues []error

	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			issues = append(issues, walkErr)
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if p == root && !isNodeModulesKind(classifyDir(d.Name())) {
			return nil
		}

		rel, relErr := filepath.Rel(root, p)
		if relErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		depth := strings.Count(rel, "/") + 1
		if p == root {
			depth = 0
		}
		if s.opts.MaxDepth > 0 && depth > s.opts.MaxDepth {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}

		name := d.Name()
		hidden := isHiddenRel(filepath.ToSlash(p))

		// Broken symlinks inside node_modules are a common residue of a
		// deleted package.
		if d.Type()&os.ModeSymlink != 0 {
			if _, statErr := os.Stat(p); errors.Is(statErr, fs.ErrNotExist) && insideNodeModules(filepath.ToSlash(p)) {
				out = append(out, Finding{
					Path:    p,
					Kind:    KindBrokenSymlink,
					Source:  "project",
					Hidden:  hidden,
					Depth:   depth,
					Error:   statErr.Error(),
					FoundAt: time.Now(),
				})
			}
			return nil
		}

		if !d.IsDir() {
			if name == ".package-lock.json" {
				out = append(out, Finding{
					Path:    p,
					Kind:    KindLockfile,
					Source:  "project",
					Hidden:  hidden,
					Depth:   depth,
					FoundAt: time.Now(),
				})
			}
			return nil
		}

		// Prune well-known metadata directories unless they are themselves a
		// matching target (for example if the user adds .cache to the matcher).
		if _, ok := skip[name]; ok {
			if okName, _, _ := m.MatchName(name); !okName {
				return fs.SkipDir
			}
		}

		matched, pat, matchErr := m.MatchName(name)
		if matchErr != nil {
			return matchErr
		}
		if !matched {
			matched, pat, matchErr = m.MatchPath(rel)
			if matchErr != nil {
				return matchErr
			}
		}
		if !matched {
			return nil
		}

		kind := classifyDir(name)
		if hidden && kind == KindNodeModules {
			kind = KindNodeModulesHidden
		}

		out = append(out, Finding{
			Path:    p,
			Kind:    kind,
			Source:  "project",
			Hidden:  hidden,
			Depth:   depth,
			Pattern: pat,
			FoundAt: time.Now(),
		})

		if s.opts.InspectPackages && isNodeModulesKind(kind) {
			pkgs, e := s.ScanNodeModulesPackages(ctx, p)
			if e != nil {
				issues = append(issues, e)
			}
			out = append(out, pkgs...)
		}

		if s.opts.PruneNodeModules && isNodeModulesKind(kind) {
			return fs.SkipDir
		}
		return nil
	})
	return out, errors.Join(append(issues, err)...)
}

func isNodeModulesKind(k Kind) bool {
	return k == KindNodeModules || k == KindNodeModulesHidden
}

func classifyDir(name string) Kind {
	lower := strings.ToLower(name)
	switch {
	case lower == "node_modules":
		return KindNodeModules
	case lower == ".node_modules" ||
		strings.HasPrefix(lower, "node_modules.") ||
		strings.HasPrefix(lower, "node_modules-") ||
		strings.HasPrefix(lower, "node_modules_"):
		return KindNodeModulesHidden
	case lower == ".pnpm":
		return KindPnpmVirtualStore
	case lower == ".yarn":
		return KindYarnDir
	case lower == "_cacache":
		return KindNpmCache
	case lower == ".cache":
		return KindHiddenCache
	default:
		return KindCacheDir
	}
}

func isHiddenRel(rel string) bool {
	for _, seg := range strings.Split(rel, "/") {
		if len(seg) > 1 && strings.HasPrefix(seg, ".") {
			return true
		}
	}
	return false
}

func insideNodeModules(rel string) bool {
	return strings.Contains("/"+rel+"/", "/node_modules/")
}

func dedupFindings(in []Finding) []Finding {
	seen := make(map[string]int, len(in))
	out := make([]Finding, 0, len(in))
	for _, f := range in {
		key := f.Path + "\x00" + string(f.Kind) + "\x00" + f.Package + "\x00" + f.Version
		if i, ok := seen[key]; ok {
			if f.Source != "project" && (out[i].Source == "project" || f.Source < out[i].Source) {
				out[i] = f
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, f)
	}
	return out
}
