package direx_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/perisgate/msrecon/pkg/direx"
)

func put(t testing.TB, root, name string) {
	t.Helper()
	p := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestFilters(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a.txt", "lib/a.TXT", "lib/ไทย/ok.txt", "lib/ไทย/.hidden", "lib/skip/x.txt", "other/b.txt"} {
		put(t, root, name)
	}
	for _, tc := range []struct {
		opts direx.Options
		want []string
	}{
		{direx.Options{Include: []string{"lib/**/*.txt"}, IgnoreCase: true, Exclude: []string{"skip"}}, []string{"lib/a.TXT", "lib/ไทย/ok.txt"}},
		{direx.Options{Kinds: direx.Directory, MaxDepth: 1}, []string{"lib", "other"}},
		{direx.Options{Kinds: direx.File, Exclude: []string{"lib/skip/**", "other"}, MaxDepth: 2}, []string{"a.txt", "lib/a.TXT"}},
		{direx.Options{Include: []string{".hidden"}}, []string{"lib/ไทย/.hidden"}},
	} {
		for _, n := range []int{0, 1, 4} {
			tc.opts.Workers = n
			var got []string
			err := direx.Scan(t.Context(), root, tc.opts, func(e direx.Entry) error {
				rel, err := filepath.Rel(root, e.Path)
				got = append(got, filepath.ToSlash(rel))
				return err
			})
			slices.Sort(got)
			if err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("workers=%d got %v want %v err %v", n, got, tc.want, err)
			}
		}
	}
}

func TestStop(t *testing.T) {
	root := t.TempDir()
	for i := range 60 {
		put(t, root, fmt.Sprintf("%d/a/b/c", i))
	}
	sentinel := errors.New("consumer stopped")
	for _, tc := range []struct{ stop, want error }{{fs.SkipAll, nil}, {sentinel, sentinel}, {nil, context.Canceled}} {
		ctx, cancel := context.WithCancel(t.Context())
		count := 0
		err := direx.Scan(ctx, root, direx.Options{Workers: 8, Kinds: direx.File}, func(e direx.Entry) error {
			count++
			if tc.stop == nil {
				cancel()
			}
			return tc.stop
		})
		cancel()
		if count != 1 || !errors.Is(err, tc.want) {
			t.Fatalf("count %d err %v", count, err)
		}
	}
}

func TestWideAndDeep(t *testing.T) {
	root := t.TempDir()
	for i := range 64 {
		for j := range 32 {
			put(t, root, fmt.Sprintf("%d/a/b/c/%d.dat", i, j))
		}
	}
	count := 0
	err := direx.Scan(t.Context(), root, direx.Options{Workers: 6, Kinds: direx.File}, func(e direx.Entry) error {
		if e.Depth != 5 {
			return errors.New("incorrect depth")
		}
		count++
		return nil
	})
	if err != nil || count != 2048 {
		t.Fatalf("got %d files, %v", count, err)
	}
}

func TestSymlink(t *testing.T) {
	root := t.TempDir()
	put(t, root, "dir/file")
	if err := os.Symlink(root, filepath.Join(root, "dir", "loop")); err != nil {
		t.Skip(err)
	}
	count := 0
	err := direx.Scan(t.Context(), root, direx.Options{Kinds: direx.Symlink, MaxDepth: 5}, func(e direx.Entry) error { count++; return nil })
	if err != nil || count != 1 {
		t.Fatalf("count %d err %v", count, err)
	}
}

func TestRoot(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "large.bin")
	calls := 0
	visit := func(e direx.Entry) error {
		calls++
		if e.Depth != 0 || e.Path != p {
			return errors.New("unexpected entry")
		}
		return nil
	}
	if err := direx.Scan(t.Context(), p, direx.Options{}, visit); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	skipped := false
	if err := direx.Scan(t.Context(), p, direx.Options{OnError: func(path string, err error) error { skipped = true; return nil }}, visit); err != nil || !skipped {
		t.Fatal(err)
	}
	put(t, root, "large.bin")
	if err := direx.Scan(t.Context(), p, direx.Options{Include: []string{"["}}, visit); err == nil {
		t.Fatal("bad pattern accepted")
	}
	if err := direx.Scan(t.Context(), p, direx.Options{}, visit); err != nil || calls != 1 {
		t.Fatalf("count %d err %v", calls, err)
	}
}

func BenchmarkScan(b *testing.B) {
	root := b.TempDir()
	for i := range 64 {
		for j := range 128 {
			put(b, root, fmt.Sprintf("%d/item-%d.log", i, j))
		}
	}
	for _, workers := range []int{1, 4} {
		for _, pattern := range []string{"*.json", "*.log"} {
			b.Run(fmt.Sprintf("%d/%s", workers, pattern), func(b *testing.B) {
				opts := direx.Options{Workers: workers, Kinds: direx.File, Include: []string{pattern}}
				b.ReportAllocs()
				for b.Loop() {
					if err := direx.Scan(b.Context(), root, opts, func(direx.Entry) error { return nil }); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func TestWideDirectory(t *testing.T) {
	root := t.TempDir()
	for i := range 2048 {
		put(t, root, fmt.Sprintf("item-%04d.log", i))
	}
	count := 0
	err := direx.Scan(t.Context(), root, direx.Options{Include: []string{"*.log"}, Exclude: []string{"item-00??.log"}}, func(e direx.Entry) error { count++; return nil })
	if err != nil || count != 1948 {
		t.Fatalf("count %d err %v", count, err)
	}
}
