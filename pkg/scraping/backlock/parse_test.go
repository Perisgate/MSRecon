package backlock

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLockFormats(t *testing.T) {
	for _, test := range []struct{ file, data string }{
		{"npm-shrinkwrap.json", `{"dependencies":{"alias":{"version":"npm:@demo/mod@1.2.3"}}}`},
		{"package-lock.json", `{"dependencies":{"x":{"version":"1.0.0","dependencies":{"@demo/mod":{"version":"1.2.3"}}}}}`},
		{"package-lock.json", `{"packages":{"node_modules/other/node_modules/@demo/mod":{"version":"1.2.3"}}}`},
		{"pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  '@demo/mod@1.2.3': {}\nsnapshots:\n  '@demo/mod@1.2.3(peer@2.0.0)': {}"},
		{"pnpm-lock.yaml", "packages:\n  /@demo/mod/1.2.3_peer@2.0.0: {}"},
		{"yarn.lock", "\"@demo/mod@^1.0\", \"@demo/mod@^1.2\":\n  version \"1.2.3\"\n"},
		{"yarn.lock", "__metadata:\n  version: 8\n\"@demo/mod@npm:1.2.3\":\n  resolution: \"@demo/mod@npm:1.2.3\"\n"},
	} {
		t.Run(test.file, func(t *testing.T) {
			root := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, test.file), []byte(test.data), 0600); err != nil {
				t.Fatal(err)
			}
			inv, err := Scan(t.Context(), root)
			entry := inv[ID{"@demo/mod", "1.2.3"}]
			if err != nil || entry == nil || len(entry.Locks) != 1 {
				t.Fatalf("%+v %v", inv, err)
			}
		})
	}
}
