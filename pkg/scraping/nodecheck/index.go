package nodecheck

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"strings"
)

// Index entries are historical references. They do not establish that
// a tarball still exists, or that the package was ever installed.
func (s *Scanner) references(ctx context.Context, base Finding) ([]Finding, error) {
	file, err := regularFile(base.Path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var out []Finding
	add := func(m metadata) {
		f := base
		f.Kind = KindCacheIndex
		s.classify(&f, m)
		if f.Suspicious || s.opts.IncludeAllPackages {
			out = append(out, f)
		}
	}
	if base.Kind == KindLockfile {
		var lock struct{ Packages map[string]metadata }
		r := &io.LimitedReader{R: contextReader{ctx, file}, N: 32 << 20}
		if err := json.NewDecoder(r).Decode(&lock); err != nil {
			return nil, err
		}
		for key, m := range lock.Packages {
			if ctx.Err() != nil {
				return out, ctx.Err()
			}
			i := strings.LastIndex("/"+key, "/node_modules/")
			if i < 0 {
				continue
			}
			if m.Name == "" {
				m.Name = ("/" + key)[i+len("/node_modules/"):]
			}
			if m.Name != "" {
				add(m)
			}
		}
		return out, nil
	}
	scan := bufio.NewScanner(contextReader{ctx, file})
	scan.Buffer(nil, 4<<20)
	var issue error
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if line == "" {
			continue
		}
		_, raw, ok := strings.Cut(line, "\t")
		var record struct{ Key string }
		if !ok || json.Unmarshal([]byte(raw), &record) != nil {
			issue = errors.New("invalid npm cache index record")
			continue
		}
		_, link, ok := strings.Cut(record.Key, "https://")
		if !ok {
			_, link, ok = strings.Cut(record.Key, "http://")
		}
		if !ok {
			continue
		}
		u, err := url.Parse("https://" + link)
		if err != nil {
			continue
		}
		dir, filename, ok := strings.Cut(u.Path, "/-/")
		if !ok || !strings.HasSuffix(filename, ".tgz") {
			continue
		}
		name := path.Base(dir)
		version, ok := strings.CutPrefix(strings.TrimSuffix(filename, ".tgz"), name+"-")
		if !ok || version == "" {
			continue
		}
		if scope := path.Base(path.Dir(dir)); strings.HasPrefix(scope, "@") {
			name = scope + "/" + name
		}
		add(metadata{name, version})
	}
	if err := scan.Err(); err != nil {
		return out, fmt.Errorf("read index: %w", err)
	}
	return out, issue
}
