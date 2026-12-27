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
