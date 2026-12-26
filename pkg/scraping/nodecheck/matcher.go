package nodecheck

import (
	"path"
	"path/filepath"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
)

// Matcher is a compiled set of name and path patterns.
//
// NamePatterns are matched against a single file/folder base name.
// PathPatterns are matched against a slash-separated relative path and are
// only meaningful when UseDoublestar is true.
type Matcher struct {
	NamePatterns    []string
	PathPatterns    []string
	UseDoublestar   bool
	CaseInsensitive bool
}

// IsZero reports whether the matcher has no patterns.
func (m Matcher) IsZero() bool {
	return len(m.NamePatterns) == 0 && len(m.PathPatterns) == 0
}

// MatchName matches a single base name. It returns the pattern that matched.
func (m Matcher) MatchName(name string) (matched bool, pattern string, err error) {
	name = filepath.ToSlash(name)
	for _, p := range m.NamePatterns {
		ok, e := matchOne(p, name, m.UseDoublestar, m.CaseInsensitive)
		if e != nil {
			return false, p, e
		}
		if ok {
			return true, p, nil
		}
	}
	return false, "", nil
}

// MatchPath matches a slash-separated relative path. It returns the pattern
// that matched.
func (m Matcher) MatchPath(rel string) (matched bool, pattern string, err error) {
	rel = filepath.ToSlash(rel)
	for _, p := range m.PathPatterns {
		ok, e := matchOne(p, rel, m.UseDoublestar, m.CaseInsensitive)
		if e != nil {
			return false, p, e
		}
		if ok {
			return true, p, nil
		}
	}
	return false, "", nil
}

func matchOne(pattern, name string, doubleStar, caseInsensitive bool) (bool, error) {
	if caseInsensitive {
		pattern = strings.ToLower(pattern)
		name = strings.ToLower(name)
	}
	if doubleStar {
		return doublestar.Match(pattern, name)
	}
	return path.Match(pattern, name)
}

// NormalMatcher returns a matcher that uses only base-name patterns and
// path.Match semantics. It does not support **.
func NormalMatcher() Matcher {
	return Matcher{
		NamePatterns: []string{
			"node_modules",
			".node_modules",
			"node_modules.*",
			"node_modules-*",
			"node_modules_*",
			".pnpm",
			".yarn",
			"_cacache",
			".cache",
			".package-lock.json",
		},
		UseDoublestar: false,
	}
}

// DoublestarMatcher returns a matcher that supports ** via
// github.com/bmatcuk/doublestar/v4.
func DoublestarMatcher() Matcher {
	m := NormalMatcher()
	m.UseDoublestar = true
	m.PathPatterns = []string{
		"**/node_modules",
		"**/.node_modules",
		"**/node_modules.*",
		"**/node_modules-*",
		"**/node_modules_*",
		"**/.pnpm",
		"**/.yarn",
		"**/_cacache",
		"**/.cache",
		"**/.package-lock.json",
		"**/.yarn/unplugged/**/node_modules",
		"**/.pnpm/**/node_modules",
	}
	return m
}

// DefaultMatcher is DoublestarMatcher.
func DefaultMatcher() Matcher {
	return DoublestarMatcher()
}

// MatchNameNormal matches a single name with path.Match semantics.
func MatchNameNormal(pattern, name string) (bool, error) {
	return path.Match(pattern, filepath.ToSlash(name))
}

// MatchNameDoublestar matches a single name with doublestar semantics.
func MatchNameDoublestar(pattern, name string) (bool, error) {
	return doublestar.Match(pattern, filepath.ToSlash(name))
}

// MatchPathDoublestar matches a slash-separated relative path with ** support.
func MatchPathDoublestar(pattern, relPath string) (bool, error) {
	return doublestar.Match(pattern, filepath.ToSlash(relPath))
}

// MatchOSPathDoublestar matches an OS path with ** support.
func MatchOSPathDoublestar(pattern, osPath string) (bool, error) {
	return doublestar.PathMatch(filepath.FromSlash(pattern), osPath)
}
