package banner

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestScanJSON(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(`{"packages":{"node_modules/debug":{"version":"4.4.2"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	RootCmd.SetArgs([]string{"scan", root, "--json"})
	RootCmd.SetOut(&out)
	defer RootCmd.SetArgs(nil)
	defer RootCmd.SetOut(nil)
	if err := RootCmd.ExecuteContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	var r struct {
		Alerts  int
		Partial bool
	}
	if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Alerts != 1 || r.Partial {
		t.Fatalf("%s %v", out.String(), err)
	}
}

func TestAutoScope(t *testing.T) {
	for _, tt := range []struct {
		scope         string
		cache, system bool
	}{
		{"project", false, false}, {"cache", true, false}, {"system", false, true}, {"full", true, true},
	} {
		a := autoOptions{scope: tt.scope, root: "test", binary: "monitor", watch: "demo, @scope/pkg@1.2.3"}
		opts, binary := a.config()
		if opts.UserCache != tt.cache || opts.System != tt.system || opts.Root != "test" || opts.OSV != nil || binary != "" || len(opts.SuspiciousPackages) != 0 {
			t.Fatal(opts, binary)
		}
		a.extra = []string{"watch", "online", "runtime"}
		opts, binary = a.config()
		if opts.OSV == nil || binary != "monitor" || len(opts.SuspiciousPackages) != 2 || opts.SuspiciousPackages[1] != "@scope/pkg@1.2.3" {
			t.Fatal(opts, binary)
		}
	}
}
