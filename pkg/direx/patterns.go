package direx

import (
	"fmt"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
)

type patterns struct {
	names, paths, suffixes []string
}

// Split once so name-only searches don't need a relative path per file.
func compile(list []string, fold bool) (patterns, error) {
	var p patterns
	for _, s := range list {
		if s == "" || !doublestar.ValidatePattern(s) {
			return p, fmt.Errorf("direx: invalid pattern %q: %w", s, doublestar.ErrBadPattern)
		}
		if fold {
			s = strings.ToLower(s)
		}
		if strings.HasPrefix(s, "*.") && !strings.ContainsAny(s[2:], `/*?[{\`) {
			p.suffixes = append(p.suffixes, s[1:])
		} else if strings.Contains(s, "/") {
			p.paths = append(p.paths, s)
		} else {
			p.names = append(p.names, s)
		}
	}
	return p, nil
}

func (p patterns) matches(name, rel string) bool {
	for _, suffix := range p.suffixes {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	for _, pat := range p.names {
		if doublestar.MatchUnvalidated(pat, name) {
			return true
		}
	}
	for _, pat := range p.paths {
		if doublestar.MatchUnvalidated(pat, rel) {
			return true
		}
	}
	return false
}
