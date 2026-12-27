package detcache

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/perisgate/msrecon/pkg/scraping/nodecheck"
)

func TestIncompleteMetadata(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.json"), []byte(`{"name":"demo"}`), 0600); err != nil {
		t.Fatal(err)
	}
	cache := nodecheck.CacheRoot{Path: root, Manager: "pnpm", Kind: "store", Patterns: []string{"*.json"}}
	r, err := Scan(t.Context(), []nodecheck.CacheRoot{cache}, nodecheck.DefaultOptions())
	if err == nil || len(r.Findings) != 1 || r.Findings[0].Error == "" {
		t.Fatalf("%+v %v", r, err)
	}
}
