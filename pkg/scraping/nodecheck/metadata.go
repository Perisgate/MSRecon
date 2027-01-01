package nodecheck

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
)

type metadata struct {
	Name    string
	Version string
}

// KnownRelease maps exact releases to reviewed reports. The scope describes
// where the payload was reported to act, independent of where we found a name.
func KnownRelease(name, version string) (advisory, scope string) {
	switch name + "@" + version {
	case "chalk@5.6.1":
		return "GHSA-2v46-p5h4-248w", "browser"
	case "debug@4.4.2":
		return "GHSA-4x49-vf9v-38px", "browser"
	case "axios@1.14.1", "axios@0.30.4":
		return "GHSA-fw8c-xr5c-95f9", "host"
	case "ua-parser-js@0.7.29", "ua-parser-js@0.8.0", "ua-parser-js@1.0.0":
		return "GHSA-pjwm-rvh2-c87w", "host"
	}
	return "", ""
}

func (s *Scanner) classify(f *Finding, m metadata) {
	f.Package, f.Version = m.Name, m.Version
	if m.Name == "" {
		return
	}
	id := m.Name + "@" + m.Version
	if !s.opts.DisableBuiltins {
		f.Reason, _ = KnownRelease(m.Name, m.Version)
	}
	if f.Reason == "" && s.opts.CheckPackage != nil {
		f.Reason = s.opts.CheckPackage(m.Name, m.Version)
	}
	if f.Reason == "" && (s.denied[m.Name] || s.opts.IsSuspicious != nil && s.opts.IsSuspicious(m.Name)) {
		f.Reason = "package name match"
	}
	if f.Reason == "" && m.Version != "" && s.denied[id] {
		f.Reason = "package version match"
	}
	f.Suspicious = f.Reason != ""
}

func readMetadata(r io.Reader) (metadata, error) {
	const limit = 4 << 20
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return metadata{}, err
	}
	if len(b) > limit {
		return metadata{}, errors.New("metadata exceeds 4 MiB")
	}
	var m metadata
	if err = json.Unmarshal(b, &m); err != nil {
		return metadata{}, err
	}
	return m, nil
}

func regularFile(p string) (*os.File, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", p)
	}
	return os.Open(p)
}

func manifest(p string) (metadata, error) {
	file, err := regularFile(p)
	if err != nil {
		return metadata{}, err
	}
	defer file.Close()
	return readMetadata(file)
}

func yarnZip(ctx context.Context, p string) (metadata, error) {
	z, err := zip.OpenReader(p)
	if err != nil {
		return metadata{}, err
	}
	defer z.Close()
	for _, entry := range z.File {
		if err := ctx.Err(); err != nil {
			return metadata{}, err
		}
		parts := strings.Split(entry.Name, "/")
		if len(parts) < 3 || parts[0] != "node_modules" || parts[len(parts)-1] != "package.json" || !fs.ValidPath(entry.Name) {
			continue
		}
		if (len(parts) == 4 && strings.HasPrefix(parts[1], "@")) || len(parts) == 3 {
			r, err := entry.Open()
			if err != nil {
				return metadata{}, err
			}
			defer r.Close()
			return readMetadata(r)
		}
	}
	return metadata{}, errors.New("missing Yarn package manifest")
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(b)
}

// npm content blobs have no extension. Most are registry responses.
func npmBlob(ctx context.Context, p string) (metadata, error) {
	file, err := regularFile(p)
	if err != nil {
		return metadata{}, err
	}
	defer file.Close()
	var magic [2]byte
	if _, err = file.ReadAt(magic[:], 0); err == io.EOF {
		return metadata{}, nil
	} else if err != nil {
		return metadata{}, err
	}
	if magic != [2]byte{0x1f, 0x8b} {
		return metadata{}, nil
	}
	gz, err := gzip.NewReader(file)
	if err != nil {
		return metadata{}, err
	}
	defer gz.Close()
	limit := &io.LimitedReader{R: contextReader{ctx, gz}, N: 128 << 20}
	tr := tar.NewReader(limit)
	for i := 0; i < 100000; i++ {
		h, err := tr.Next()
		if limit.N == 0 {
			return metadata{}, errors.New("npm archive exceeds scan limit")
		}
		if i == 0 && errors.Is(err, tar.ErrHeader) {
			return metadata{}, nil
		}
		if err == io.EOF {
			return metadata{}, errors.New("missing npm package manifest")
		}
		if err != nil {
			return metadata{}, err
		}
		if h.Typeflag == tar.TypeReg && strings.TrimPrefix(h.Name, "./") == "package/package.json" {
			return readMetadata(tr)
		}
	}
	return metadata{}, errors.New("too many npm archive entries")
}

// Match applies the same local package rules to evidence from other scanners.
func (s *Scanner) Match(name, version string) string {
	var f Finding
	s.classify(&f, metadata{Name: name, Version: version})
	return f.Reason
}
