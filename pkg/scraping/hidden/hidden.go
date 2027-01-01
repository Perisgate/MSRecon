// Package hidden locates persistence and staging candidates without executing them.
package hidden

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/perisgate/msrecon/pkg/direx"
)

type Candidate struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
	Link bool   `json:"link,omitempty"`
}

func systemPaths() ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	var paths []string
	add := func(base string, names ...string) {
		if base == "" {
			return
		}
		for _, name := range names {
			paths = append(paths, filepath.Join(base, filepath.FromSlash(name)))
		}
	}
	if runtime.GOOS == "windows" {
		add(home, "AppData/Local", "AppData/Roaming", ".nuget/packages")
		add(os.Getenv("LOCALAPPDATA"), ".")
		add(os.Getenv("APPDATA"), ".")
		add(os.Getenv("PROGRAMDATA"), "Microsoft/Windows/Start Menu/Programs/Startup")
	} else {
		add(home, ".config/systemd/user", ".config/autostart", ".ssh/authorized_keys", ".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".cache", ".local/share", ".local/lib")
		add("/", "tmp", "var/tmp", "dev/shm", "etc/systemd/system", "etc/cron.d", "etc/cron.hourly", "etc/cron.daily", "etc/cron.weekly", "etc/cron.monthly", "etc/crontab", "var/spool/cron", "etc/profile", "etc/profile.d", "etc/ld.so.preload", "usr/lib/node_modules", "usr/local/lib/node_modules")
		if runtime.GOOS == "darwin" {
			add(home, "Library/LaunchAgents", "Library/Caches")
			add("/Library", "LaunchAgents", "LaunchDaemons")
		}
	}
	paths = append(paths, os.TempDir())
	return paths, nil
}

func classify(path string, executable bool) string {
	p := "/" + strings.ToLower(filepath.ToSlash(path))
	name := filepath.Base(p)
	ext := filepath.Ext(name)
	has := func(parts ...string) bool {
		for _, part := range parts {
			if strings.Contains(p, part) {
				return true
			}
		}
		return false
	}
	script := slices.Contains([]string{".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".mjs", ".cjs", ".sh", ".py", ".so", ".dylib", ".scr", ".hta", ".lnk"}, ext)
	switch {
	case has("/.git/hooks/", "/.husky/") && !strings.HasSuffix(name, ".sample"):
		return "git_hook"
	case has("/systemd/system/", "/systemd/user/") && (ext == ".service" || ext == ".timer" || ext == ".socket" || ext == ".conf"):
		return "systemd"
	case has("/launchagents/", "/launchdaemons/") && ext == ".plist":
		return "launchd"
	case has("/programs/startup/") && name != "desktop.ini":
		return "windows_startup"
	case has("/autostart/") && ext == ".desktop":
		return "autostart"
	case has("/etc/cron.", "/var/spool/cron/") || name == "crontab":
		return "cron"
	case has("/etc/profile.d/") || strings.HasSuffix(p, "/etc/profile") || slices.Contains([]string{".bashrc", ".profile", ".zshrc", ".zprofile", ".bash_profile"}, name):
		return "shell_profile"
	case name == "ld.so.preload":
		return "preload"
	case strings.HasSuffix(p, "/.ssh/authorized_keys"):
		return "ssh_keys"
	case name == "package.json" && isDependencyManifest(p):
		return "lifecycle"
	case has("/site-packages/") && (ext == ".pth" || name == "sitecustomize.py" || name == "usercustomize.py"):
		return "python_startup"
	case has("/.nuget/packages/") && (ext == ".ps1" || ext == ".targets" || ext == ".props"):
		return "nuget_build"
	case has("/appdata/") && script && has("/windowsupdate/", "/edgeupdate/", "/temp/", "/roaming/"):
		return "appdata"
	case has("/tmp/", "/temp/", "/dev/shm/", "/.cache/", "/library/caches/", "/.local/share/") && (script || executable || strings.HasPrefix(name, ".")):
		return "staging"
	}
	return ""
}

// Nested fixtures and generated subdirectories inside a dependency often have
// their own package.json. Only the package root defines its install hooks.
func isDependencyManifest(p string) bool {
	dir := filepath.Dir(p)
	parent := filepath.Dir(dir)
	if strings.HasPrefix(filepath.Base(parent), "@") {
		parent = filepath.Dir(parent)
	}
	name := filepath.Base(parent)
	return name == "node_modules" || name == ".node_modules"
}

// Scan uses paths relative to root for project scans. System adds known OS paths.
func Scan(ctx context.Context, root string, system bool) ([]Candidate, error) {
	var out []Candidate
	var issues []error
	seen := map[string]bool{}
	walk := func(base string, host bool) {
		err := direx.Scan(ctx, base, direx.Options{Kinds: direx.File | direx.Symlink, Exclude: []string{"**/.git/objects", "**/.git/logs", "**/.git/refs"},
			OnError: func(_ string, err error) error { issues = append(issues, err); return nil },
		}, func(e direx.Entry) error {
			path := e.Path
			var kind string
			if host {
				kind = classify(path, false)
			} else {
				rel, err := filepath.Rel(root, path)
				if err != nil {
					return err
				}
				path = filepath.Join(filepath.Base(root), rel)
				switch {
				case rel == "package.json":
					kind = "project_lifecycle"
				case filepath.ToSlash(filepath.Dir(rel)) == ".github/workflows" && (filepath.Ext(rel) == ".yaml" || filepath.Ext(rel) == ".yml"):
					kind = "ci_workflow"
				default:
					kind = classify(path, false)
				}
			}
			if kind == "" && e.Kind == direx.File && classify(path, true) != "" {
				fi, err := os.Lstat(e.Path)
				if err != nil {
					issues = append(issues, err)
					return nil
				}
				if fi.Mode()&0111 != 0 {
					kind = "staging"
				}
			}
			if kind != "" && !seen[e.Path] {
				out = append(out, Candidate{Path: e.Path, Kind: kind, Link: e.Kind == direx.Symlink})
				seen[e.Path] = true
			}
			return nil
		})
		if err != nil {
			issues = append(issues, err)
		}
	}
	walk(root, false)
	if system && ctx.Err() == nil {
		paths, err := systemPaths()
		if err != nil {
			issues = append(issues, err)
		}
		sort.Strings(paths)
		for _, p := range slices.Compact(paths) {
			if ctx.Err() != nil {
				break
			}
			if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
				continue
			}
			walk(p, true)
		}
		keys, err := registryEntries(ctx)
		out = append(out, keys...)
		if err != nil {
			issues = append(issues, err)
		}
	}
	slices.SortFunc(out, func(a, b Candidate) int { return strings.Compare(a.Path, b.Path) })
	return out, errors.Join(append(issues, ctx.Err())...)
}
