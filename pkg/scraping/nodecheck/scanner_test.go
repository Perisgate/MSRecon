package nodecheck_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	nc "github.com/perisgate/msrecon/pkg/scraping/nodecheck"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func put(t *testing.T, root, rel, data string) {
	t.Helper()
	p := filepath.Join(root, rel)
	check(t, os.MkdirAll(filepath.Dir(p), 0755))
	check(t, os.WriteFile(p, []byte(data), 0600))
}

const bad = `{"name":"chalk","version":"5.6.1"}`

func TestCaches(t *testing.T) {
	root := t.TempDir()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	check(t, tw.WriteHeader(&tar.Header{Name: "package/package.json", Size: int64(len(bad)), Mode: 0644}))
	_, err := tw.Write([]byte(bad))
	check(t, err)
	check(t, tw.Close())
	check(t, gz.Close())
	put(t, root, "npm/_cacache/content-v2/sha512/ab/cd/hash", b.String())
	put(t, root, "npm/_cacache/content-v2/sha512/ab/cd/json", bad)
	put(t, root, "npm/_cacache/index-v5/aa/bb/key", "\nabc\t"+`{"key":"make-fetch-happen:request-cache:https://registry.npmjs.org/@test%2fmissing/-/missing-1.0.1.tgz"}`)
	b.Reset()
	z := zip.NewWriter(&b)
	w, err := z.Create("node_modules/@my-scope/my-lib/package.json")
	check(t, err)
	_, err = w.Write([]byte(`{"name":"@my-scope/my-lib","version":"2.0.0"}`))
	check(t, err)
	check(t, z.Close())
	put(t, root, "yarn/random.zip", b.String())
	put(t, root, "yarn/v6/npm-test/node_modules/chalk/package.json", bad)
	put(t, root, "pnpm/v3/files/ab/hash-index.json", bad)
	put(t, root, "pnpm/v10/index/ab/hash.json", bad)
	put(t, root, "pnpm/v10/index/ab/clean.json", `{"name":"chalk","version":"5.6.2"}`)
	t.Setenv("npm_config_cache", filepath.Join(root, "npm"))
	t.Setenv("YARN_CACHE_FOLDER", filepath.Join(root, "yarn"))
	t.Setenv("pnpm_config_store_dir", filepath.Join(root, "pnpm"))
	o := nc.DefaultOptions()
	o.SuspiciousPackages = []string{"@test/missing@1.0.1"}
	o.CheckPackage = func(n, v string) string {
		if n == "@my-scope/my-lib" && v == "2.0.0" {
			return "local rule"
		}
		return ""
	}
	var caches []nc.CacheRoot
	for _, c := range nc.DiscoverCaches() {
		if filepath.Dir(c.Path) == root {
			caches = append(caches, c)
		}
	}
	list, err := nc.NewScanner(o).ScanCaches(t.Context(), caches)
	check(t, err)
	hits := nc.NewReport(list).Suspicious()
	counts := map[nc.Kind]int{}
	for _, f := range hits {
		counts[f.Kind]++
		if f.Reason == "" || f.Version == "" || f.Source == "project" {
			t.Errorf("invalid result %+v", f)
		}
	}
	if len(hits) != 6 || counts[nc.KindCacheArchive] != 2 || counts[nc.KindCacheIndex] != 3 || counts[nc.KindPackage] != 1 {
		t.Fatalf("%+v", list)
	}
}

func TestProject(t *testing.T) {
	root := t.TempDir()
	put(t, root, ".old/node_modules.bak/.renamed/package.json", bad)
	put(t, root, "node_modules/@scope/alias/package.json", bad)
	put(t, root, "node_modules/.package-lock.json", `{"packages":{"node_modules/axios":{"version":"1.14.1"}}}`)
	put(t, root, "node_modules/chalk/package.json", `{"name":"chalk","version":"5.6.2"}`)
	put(t, root, ".yarn/cache/broken.zip", "corrupt")
	o := nc.DefaultOptions()
	o.Roots = []string{root}
	o.Caches = nc.ProjectCacheRoots(root)
	s := nc.NewScanner(o)
	r, err := s.Scan(t.Context())
	if err == nil || len(r.Suspicious()) != 3 || len(nc.NewReport(r.Suspicious()).Hidden()) != 2 {
		t.Fatalf("%+v %v", r, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = s.Scan(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestLinks(t *testing.T) {
	root, external := t.TempDir(), t.TempDir()
	put(t, external, "pkg/package.json", bad)
	if err := os.Symlink(external, filepath.Join(root, "@scope")); err != nil {
		t.Skip(err)
	}
	list, err := nc.NewScanner(nc.DefaultOptions()).ScanNodeModulesPackages(t.Context(), root)
	check(t, err)
	if len(list) != 0 {
		t.Fatal(list)
	}
}

func TestProjectCacheLink(t *testing.T) {
	root, external := t.TempDir(), t.TempDir()
	put(t, external, "cache/broken.zip", "corrupt")
	if err := os.Symlink(external, filepath.Join(root, ".yarn")); err != nil {
		t.Skip(err)
	}
	list, err := nc.NewScanner(nc.DefaultOptions()).ScanCaches(t.Context(), nc.ProjectCacheRoots(root))
	check(t, err)
	if len(list) != 0 {
		t.Fatal(list)
	}
}

func TestCustomOnly(t *testing.T) {
	root := t.TempDir()
	put(t, root, "node_modules/chalk/package.json", bad)
	put(t, root, "node_modules/@scope/pkg/package.json", `{"name":"@scope/pkg","version":"1.2.3"}`)
	o := nc.DefaultOptions()
	o.Roots = []string{root}
	o.Caches = []nc.CacheRoot{}
	o.DisableBuiltins = true
	o.SuspiciousPackages = []string{"@scope/pkg@1.2.3"}
	r, err := nc.NewScanner(o).Scan(t.Context())
	check(t, err)
	if hits := r.Suspicious(); len(hits) != 1 || hits[0].Package != "@scope/pkg" {
		t.Fatal(hits)
	}
}
