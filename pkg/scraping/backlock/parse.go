// Package backlock discovers exact npm package versions in project lockfiles.
package backlock

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

type ID struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

var packageName = regexp.MustCompile(`^(@[a-zA-Z0-9._~-]+/)?[a-zA-Z0-9._~-]+$`)
var exact = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)

func (id ID) Valid() bool {
	return len(id.Name) <= 214 && len(id.Version) <= 256 && packageName.MatchString(id.Name) && exact.MatchString(id.Version)
}

type dependency struct {
	Name         string
	Version      string
	Link         bool
	Dependencies map[string]dependency
}

func npm(data []byte, add func(ID)) error {
	var lock struct {
		Packages map[string]struct {
			Name, Version string
			Link          bool
		}
		Dependencies    json.RawMessage
		LockfileVersion int
	}
	if err := json.Unmarshal(data, &lock); err != nil {
		return err
	}
	if lock.Packages != nil {
		for path, p := range lock.Packages {
			s := "/" + path
			i := strings.LastIndex(s, "/node_modules/")
			if i < 0 || p.Link {
				continue
			}
			if p.Name == "" {
				p.Name = s[i+len("/node_modules/"):]
			}
			add(ID{p.Name, p.Version})
		}
		return nil
	}
	if lock.Dependencies == nil && lock.LockfileVersion == 0 {
		return errors.New("missing npm lockfile fields")
	}
	var deps map[string]dependency
	if lock.Dependencies != nil {
		if err := json.Unmarshal(lock.Dependencies, &deps); err != nil {
			return err
		}
	}
	var visit func(map[string]dependency)
	visit = func(ds map[string]dependency) {
		for name, p := range ds {
			if p.Link {
				continue
			}
			if p.Name != "" {
				name = p.Name
			}
			if target, ok := strings.CutPrefix(p.Version, "npm:"); ok {
				add(locator(target))
			} else {
				add(ID{name, p.Version})
			}
			visit(p.Dependencies)
		}
	}
	visit(deps)
	return nil
}

// Strip pnpm peer suffixes and split scoped locators at the last separator.
var peerSuffix = regexp.MustCompile(`([@/][0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9.+-]*)_.*$`)

func locator(s string) ID {
	s = strings.TrimPrefix(s, "/")
	s, _, _ = strings.Cut(s, "(")
	s = peerSuffix.ReplaceAllString(s, "$1")
	i := strings.LastIndex(s, "@")
	if i <= 0 {
		i = strings.LastIndex(s, "/")
	}
	if i <= 0 {
		return ID{}
	}
	v := s[i+1:]
	return ID{s[:i], strings.TrimPrefix(v, "npm:")}
}

func pnpm(data []byte, add func(ID)) error {
	var lock struct {
		Version   string `yaml:"lockfileVersion"`
		Packages  map[string]yaml.Node
		Snapshots map[string]yaml.Node
	}
	if err := yaml.Unmarshal(data, &lock); err != nil {
		return err
	}
	if lock.Version == "" && lock.Packages == nil && lock.Snapshots == nil {
		return errors.New("missing pnpm lockfile fields")
	}
	for _, entries := range []map[string]yaml.Node{lock.Packages, lock.Snapshots} {
		for key := range entries {
			add(locator(key))
		}
	}
	return nil
}

func yarn(data []byte, add func(ID)) error {
	if bytes.Contains(data, []byte("__metadata:")) {
		var lock map[string]struct{ Resolution string }
		if err := yaml.Unmarshal(data, &lock); err != nil {
			return err
		}
		for key, p := range lock {
			if key == "__metadata" || strings.Contains(p.Resolution, "@workspace:") {
				continue
			}
			add(locator(p.Resolution))
		}
		return nil
	}
	// Yarn classic uses its own syntax, including comma-separated selectors.
	scan := bufio.NewScanner(bytes.NewReader(data))
	scan.Buffer(nil, 4<<20)
	var name string
	for scan.Scan() {
		line := scan.Text()
		text := strings.TrimSpace(line)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") {
			if name != "" || !strings.HasSuffix(text, ":") {
				return errors.New("invalid Yarn classic entry")
			}
			selector, _, _ := strings.Cut(text, ",")
			selector = strings.Trim(selector, "\":")
			if _, target, ok := strings.Cut(selector, "@npm:"); ok {
				selector = target
			}
			if len(selector) < 2 {
				return errors.New("invalid Yarn selector")
			}
			i := strings.Index(selector[1:], "@")
			if i < 0 {
				return errors.New("missing Yarn package selector")
			}
			name = selector[:i+1]
		} else if strings.HasPrefix(line, "  version ") {
			if name == "" {
				return errors.New("missing Yarn entry")
			}
			add(ID{name, strings.Trim(strings.TrimSpace(strings.TrimPrefix(text, "version ")), "\"'")})
			name = ""
		}
	}
	if err := scan.Err(); err != nil {
		return err
	}
	if name != "" {
		return errors.New("missing Yarn version")
	}
	return nil
}

func parse(path string, add func(ID)) error {
	const limit = 32 << 20
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return err
	}
	if len(b) > limit {
		return fmt.Errorf("lockfile exceeds %d bytes", limit)
	}
	switch filepath.Base(path) {
	case "pnpm-lock.yaml":
		return pnpm(b, add)
	case "yarn.lock":
		return yarn(b, add)
	default:
		return npm(b, add)
	}
}
