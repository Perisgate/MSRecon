package banner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func manualInput(t *testing.T, lines ...string) (string, string) {
	t.Helper()
	var out, errs bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	cmd.SetIn(strings.NewReader(strings.Join(lines, "\n")))
	cmd.SetOut(&out)
	cmd.SetErr(&errs)
	if err := runManual(cmd); err != nil {
		t.Fatal(err)
	}
	return out.String(), errs.String()
}

func TestManualCommands(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "test project")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "package-lock.json"), []byte(`{"packages":{"node_modules/demo":{"version":"1.2.3"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	files := func(base string) string { return filepath.Join(dir, "my "+base) }
	out, errs := manualInput(t, "-h", "scan -h", "show -h", "export -h",
		fmt.Sprintf(`scan "%s" --watch demo -o "%s" -o "%s"`, root, files("first.json"), files("first.md")),
		"show --json", "show --markdown",
		fmt.Sprintf(`export "%s" "%s"`, files("saved.json"), files("saved.md")),
		fmt.Sprintf(`msrecon scan "%s" --json`, root),
		"quit", "invalid-after-quit")
	if errs != "" {
		t.Fatal(errs)
	}
	for _, s := range []string{"--user-cache", "--system", "--monitor", "--osv", "--watch", "export", "show", "# MSRecon", `"alerts":1`, `"alerts":0`} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %q in %s", s, out)
		}
	}
	for _, ext := range []string{".md", ".json"} {
		first, err := os.ReadFile(files("first" + ext))
		if err != nil {
			t.Fatal(err)
		}
		saved, err := os.ReadFile(files("saved" + ext))
		if err != nil || !bytes.Equal(first, saved) || !bytes.Contains(first, []byte("demo")) {
			t.Fatal(err, string(saved))
		}
		if ext == ".json" && !json.Valid(first) {
			t.Fatal(string(first))
		}
	}
}

func TestManualErrorsAndEOF(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.md")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	out, errs := manualInput(t, "show", "bad-command", `scan "unterminated`,
		fmt.Sprintf(`scan "%s"`, dir), fmt.Sprintf(`export "%s"`, path), "show")
	for _, msg := range []string{"no report yet", "unknown command", "closing quote", "cannot save"} {
		if !strings.Contains(errs, msg) {
			t.Fatal(errs)
		}
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "original" || strings.Count(out, "Scan results") != 2 {
		t.Fatal(err, out)
	}
}

func TestManualWindowsPaths(t *testing.T) {
	args, err := splitCommand(`scan "C:\Test Project" --watch '@demo/mod@1.2.3'`)
	if err != nil || !slices.Equal(args, []string{"scan", `C:\Test Project`, "--watch", "@demo/mod@1.2.3"}) {
		t.Fatal(err, args)
	}
}
