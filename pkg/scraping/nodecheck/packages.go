package nodecheck

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ScanNodeModulesPackages checks package manifests and directory names.
func (s *Scanner) ScanNodeModulesPackages(ctx context.Context, dir string) ([]Finding, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var out []Finding
	var issues []error
	var scan func(string, string)
	scan = func(base, scope string) {
		info, err := os.Lstat(base)
		if err != nil {
			issues = append(issues, err)
			return
		}
		if !info.IsDir() {
			return
		}
		entries, err := os.ReadDir(base)
		if err != nil {
			issues = append(issues, err)
			return
		}
		for _, e := range entries {
			if ctx.Err() != nil {
				return
			}
			name := e.Name()
			p := filepath.Join(base, name)
			if scope == "" && strings.HasPrefix(name, "@") {
				if e.IsDir() {
					scan(p, name+"/")
				}
				continue
			}
			if !e.IsDir() && e.Type()&os.ModeSymlink == 0 {
				continue
			}
			m := metadata{}
			if e.IsDir() {
				m, err = manifest(filepath.Join(p, "package.json"))
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					issues = append(issues, fmt.Errorf("%s: %w", p, err))
				}
			}
			if m.Name == "" && strings.HasPrefix(name, ".") {
				continue
			}
			alias := scope + name
			if m.Name == "" {
				m.Name = alias
			}
			f := Finding{Kind: KindPackage, Path: p, Source: "project", Hidden: isHiddenRel(filepath.ToSlash(p)), FoundAt: time.Now()}
			s.classify(&f, m)
			if !f.Suspicious && alias != m.Name {
				if s.denied[alias] || s.denied[alias+"@"+m.Version] || s.opts.IsSuspicious != nil && s.opts.IsSuspicious(alias) {
					f.Suspicious = true
					f.Reason = "package alias match " + alias
				}
			}
			if f.Suspicious || s.opts.IncludeAllPackages {
				out = append(out, f)
			}
		}
	}
	scan(dir, "")
	return out, errors.Join(append(issues, ctx.Err())...)
}
