package scraping_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perisgate/msrecon/pkg/osv"
	"github.com/perisgate/msrecon/pkg/scraping"
)

func fixture(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for path, body := range files {
		p := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

type fakeOSV struct {
	calls []string
	err   error
}

func (f *fakeOSV) Query(_ context.Context, ecosystem, name, version string) ([]osv.Vulnerability, error) {
	f.calls = append(f.calls, ecosystem+":"+name+"@"+version)
	return []osv.Vulnerability{{ID: "TEST-1"}}, f.err
}

func TestCorrelation(t *testing.T) {
	root := fixture(t, map[string]string{
		"node_modules/@demo/mod/package.json": `{"name":"@demo/mod","version":"1.2.3","scripts":{"postinstall":"node -e SECRET"}}`,
		"package-lock.json":                   `{"packages":{"":{"name":"root","version":"2.1.0"},"node_modules/@demo/mod":{"version":"1.2.3"}}}`,
		"node_modules/.package-lock.json":     `{"packages":{"node_modules/@demo/mod":{"version":"1.2.3"}}}`,
		".npm/_cacache/index-v5/ab/cd/12":     "hash\t{\"key\":\"request:https://registry.example/@demo/mod/-/mod-1.2.3.tgz\"}\n",
	})
	q := &fakeOSV{}
	r, err := scraping.Scan(t.Context(), scraping.Options{Root: root, OSV: q})
	if err != nil || len(q.calls) != 1 || q.calls[0] != "npm:@demo/mod@1.2.3" || len(r.Packages) != 1 {
		t.Fatalf("%+v %v %v", r, err, q.calls)
	}
	p := r.Packages[0]
	if len(p.Locks) != 2 || !p.Checked || len(p.Advisories) != 1 || len(p.Evidence) != 3 || p.CacheOnly || r.Alerts != 0 || r.AdvisoryPackages != 1 || p.Level != scraping.Advisory {
		t.Fatalf("%+v %+v", p, r)
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "SECRET") {
		t.Fatal("leaked command")
	}
}

func TestCacheOnlyAndOffline(t *testing.T) {
	root := fixture(t, map[string]string{
		"workspace/.pnpm-store/v10/index/ab/cache.json": `{"name":"example","version":"1.0.0"}`,
		"package-lock.json":                             `{"dependencies":{"example":{"version":"2.0.0"}}}`,
	})
	r, err := scraping.Scan(t.Context(), scraping.Options{Root: root, SuspiciousPackages: []string{"example@1.0.0"}})
	if err != nil || len(r.Packages) != 2 || !r.Packages[0].CacheOnly || r.Packages[1].CacheOnly || r.Alerts != 1 || r.OSVEnabled {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestPartial(t *testing.T) {
	root := fixture(t, map[string]string{"package-lock.json": "{", "yarn.lock": "mod@^1:\n  version \"1.2.3\"\n"})
	q := &fakeOSV{err: errors.New("partial OSV")}
	r, err := scraping.Scan(t.Context(), scraping.Options{Root: root, OSV: q})
	if !errors.Is(err, q.err) || !r.Partial || len(r.Packages) != 1 || len(r.Packages[0].Advisories) != 1 || r.Packages[0].Checked || !strings.Contains(err.Error(), "package-lock.json") {
		t.Fatalf("%+v %v", r, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = scraping.Scan(ctx, scraping.Options{Root: root}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestPersistence(t *testing.T) {
	root := fixture(t, map[string]string{
		"home/test/.config/systemd/user/x.service": "ExecStart=/tmp/example",
		".git/hooks/pre-commit":                    "curl example", "home/.ssh/authorized_keys": "SECRET",
		".git/hooks/pre-commit.sample": "ignore", "Library/LaunchAgents/example.plist": "sample",
		"AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/x.lnk": "sample",
		"AppData/Local/WindowsUpdate/x.exe":                                   "sample",
		"etc/cron.d/x":                                                        "test", "etc/ld.so.preload": "test", ".profile": "echo hi", "dev/shm/.sysd": "test",
	})
	r, err := scraping.Scan(t.Context(), scraping.Options{Root: root})
	if err != nil || len(r.Persistence) != 10 || r.Alerts != 1 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestNoLinkTraversal(t *testing.T) {
	other := fixture(t, map[string]string{"package-lock.json": "invalid"})
	root := t.TempDir()
	if os.Symlink(other, filepath.Join(root, "child")) != nil {
		t.Skip("symlinks unavailable")
	}
	if err := os.Symlink(filepath.Join(other, "package-lock.json"), filepath.Join(root, "package-lock.json")); err != nil {
		t.Fatal(err)
	}
	r, err := scraping.Scan(t.Context(), scraping.Options{Root: root})
	if err != nil || len(r.Packages) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
}
