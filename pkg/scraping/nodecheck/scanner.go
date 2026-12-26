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

	"github.com/bmatcuk/doublestar/v4"
)

// Scanner scans projects and package manager caches.
type Scanner struct {
	opts Options
}

// NewScanner returns a Scanner with defaults applied.
func NewScanner(opts Options) *Scanner {
	return &Scanner{opts: opts.withDefaults()}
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

	findings = dedupFindings(findings)
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Path == findings[j].Path {
			return findings[i].Kind < findings[j].Kind
		}
		return findings[i].Path < findings[j].Path
	})

	rep := NewReport(findings)
	if len(errs) > 0 {
		return rep, joinErrors(errs)
	}
	return rep, nil
}

// ScanProject scans one project root for node_modules and hidden variants.
func (s *Scanner) ScanProject(ctx context.Context, root string) ([]Finding, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	root = filepath.Clean(root)
	info, err := os.Stat(root)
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

	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			// Skip unreadable entries; the caller still gets partial results.
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		if p == root {
			return nil
		}

		rel, relErr := filepath.Rel(root, p)
		if relErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		depth := strings.Count(rel, "/") + 1
		if s.opts.MaxDepth > 0 && depth > s.opts.MaxDepth {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}

		name := d.Name()
		hidden := isHiddenRel(rel)

		// Broken symlinks inside node_modules are a common residue of a
		// deleted package.
		if d.Type()&os.ModeSymlink != 0 {
			if _, statErr := os.Stat(p); statErr != nil && insideNodeModules(rel) {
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
			return nil
		}
		if !matched {
			matched, pat, matchErr = m.MatchPath(rel)
			if matchErr != nil {
				return nil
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
			pkgs, _ := s.ScanNodeModulesPackages(ctx, p)
			out = append(out, pkgs...)
		}

		if s.opts.PruneNodeModules && isNodeModulesKind(kind) {
			return fs.SkipDir
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	return out, nil
}

// ScanCaches scans package manager cache/store locations with doublestar
// patterns.
func (s *Scanner) ScanCaches(ctx context.Context, caches []CacheRoot) ([]Finding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if caches == nil {
		caches = DiscoverCaches()
	}

	var (
		out  []Finding
		errs []error
	)

	for _, c := range caches {
		select {
		case <-ctx.Done():
			return out, ctx.Err()
		default:
		}
		if c.Path == "" {
			continue
		}

		info, err := os.Stat(c.Path)
		if err != nil || !info.IsDir() {
			continue
		}

		source := c.Manager + ":" + c.Kind

		if len(c.Patterns) == 0 {
			out = append(out, Finding{
				Path:    c.Path,
				Kind:    KindCacheDir,
				Source:  source,
				Hidden:  true,
				FoundAt: time.Now(),
			})
			continue
		}

		fsys := os.DirFS(c.Path)
		for _, pat := range c.Patterns {
			select {
			case <-ctx.Done():
				return out, ctx.Err()
			default:
			}
			matches, globErr := doublestar.Glob(fsys, pat, doublestar.WithNoFollow())
			if globErr != nil {
				errs = append(errs, fmt.Errorf("nodecheck: glob %q in %q: %w", pat, c.Path, globErr))
				continue
			}

			for _, rel := range matches {
				full := filepath.Join(c.Path, filepath.FromSlash(rel))
				fi, statErr := os.Stat(full)
				if statErr != nil {
					continue
				}

				kind := KindCacheDir
				pkg := ""
				lowerRel := strings.ToLower(rel)
				if strings.HasSuffix(lowerRel, ".zip") {
					kind = KindCacheArchive
					pkg = packageFromArchiveName(filepath.Base(rel))
				}
				if strings.EqualFold(filepath.Base(rel), "node_modules") {
					kind = KindNodeModules
				}

				f := Finding{
					Path:    full,
					Kind:    kind,
					Source:  source,
					Package: pkg,
					Hidden:  true,
					Pattern: pat,
					Size:    fi.Size(),
					FoundAt: time.Now(),
				}
				if pkg != "" && s.isSuspicious(pkg) {
					f.Suspicious = true
				}
				out = append(out, f)

				if s.opts.InspectPackages && kind == KindNodeModules {
					pkgs, _ := s.ScanNodeModulesPackages(ctx, full)
					out = append(out, pkgs...)
				}
			}
		}
	}

	if len(errs) > 0 {
		return out, joinErrors(errs)
	}
	return out, nil
}

// ScanNodeModulesPackages enumerates the immediate packages inside a
// node_modules directory. It is safe to call on any directory.
func (s *Scanner) ScanNodeModulesPackages(ctx context.Context, dir string) ([]Finding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil // unreadable node_modules is not fatal
	}

	record := func(pkg, p string) {
		suspicious := s.isSuspicious(pkg)
		if !s.opts.IncludeAllPackages && !suspicious {
			return
		}
		// Use a local slice via closure capture is not possible without a
		// variable; the caller appends from the returned slice instead.
		_ = suspicious
		_ = p
	}
	_ = record

	var out []Finding
	addPkg := func(pkg, p string) {
		suspicious := s.isSuspicious(pkg)
		if !s.opts.IncludeAllPackages && !suspicious {
			return
		}
		out = append(out, Finding{
			Path:       p,
			Kind:       KindPackage,
			Source:     "project",
			Package:    pkg,
			Suspicious: suspicious,
			FoundAt:    time.Now(),
		})
	}

	for _, e := range entries {
		select {
		case <-ctx.Done():
			return out, ctx.Err()
		default:
		}
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue // .bin, .cache, .package-lock.json, .pnpm, ...
		}

		if strings.HasPrefix(name, "@") {
			scoped, err := os.ReadDir(filepath.Join(dir, name))
			if err != nil {
				continue
			}
			for _, se := range scoped {
				if strings.HasPrefix(se.Name(), ".") {
					continue
				}
				pkg := name + "/" + se.Name()
				addPkg(pkg, filepath.Join(dir, name, se.Name()))
			}
			continue
		}

		addPkg(name, filepath.Join(dir, name))
	}

	return out, nil
}

func (s *Scanner) isSuspicious(pkg string) bool {
	if s.opts.IsSuspicious != nil && s.opts.IsSuspicious(pkg) {
		return true
	}
	for _, p := range s.opts.SuspiciousPackages {
		if p == pkg {
			return true
		}
	}
	return false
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
	seen := make(map[string]struct{}, len(in))
	out := make([]Finding, 0, len(in))
	for _, f := range in {
		key := f.Path + "\x00" + string(f.Kind) + "\x00" + f.Pattern
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, f)
	}
	return out
}

func joinErrors(errs []error) error {
	var b strings.Builder
	for i, err := range errs {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(err.Error())
	}
	return errors.New(b.String())
}
