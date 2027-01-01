package nodecheck

import (
	"os"
	"path/filepath"
	"runtime"
)

// DiscoverCaches returns candidate cache/store locations for npm, Yarn, pnpm
// and global Node.js module roots. Locations that do not exist are skipped
// later by ScanCaches.
func DiscoverCaches() []CacheRoot {
	home, _ := os.UserHomeDir()

	var out []CacheRoot
	add := func(r CacheRoot) {
		if r.Path == "" {
			return
		}
		r.Path = filepath.Clean(r.Path)
		for _, e := range out {
			if e.Manager == r.Manager && e.Kind == r.Kind && e.Path == r.Path {
				return
			}
		}
		out = append(out, r)
	}

	// npm: ~/.npm/_npx and ~/.npm/_cacache/tmp often contain extracted
	// node_modules that survive uninstall operations.
	npmCache := firstNonEmpty(
		os.Getenv("npm_config_cache"),
		os.Getenv("NPM_CONFIG_CACHE"),
		joinIf(os.Getenv("LOCALAPPDATA"), "npm-cache"),
		joinIf(home, ".npm"),
	)
	add(CacheRoot{
		Manager: "npm",
		Kind:    "cache",
		Path:    npmCache,
		Patterns: []string{
			"_npx/*/node_modules",
			"_logs/*-debug*.log",
			"_cacache/tmp/*/node_modules",
			"_cacache/content-v2/*/*/*/*",
			"_cacache/index-v5/*/*/*",
		},
	})

	// Yarn classic cache: ~/.cache/yarn/v6/<pkg>/node_modules.
	yarnClassic := os.Getenv("YARN_CACHE_FOLDER")
	if yarnClassic == "" {
		switch runtime.GOOS {
		case "darwin":
			yarnClassic = joinIf(home, "Library/Caches/Yarn")
		case "windows":
			yarnClassic = joinIf(os.Getenv("LOCALAPPDATA"), "Yarn/Cache")
		default:
			yarnClassic = joinIf(home, ".cache/yarn")
		}
	}
	add(CacheRoot{
		Manager: "yarn",
		Kind:    "classic-cache",
		Path:    yarnClassic,
		Patterns: []string{
			"v6/*/node_modules",
			"*.zip", "*/node_modules",
		},
	})

	// Yarn Berry global cache: ~/.yarn/berry/cache/*.zip.
	add(CacheRoot{
		Manager:  "yarn",
		Kind:     "berry-cache",
		Path:     joinIf(home, ".yarn/berry/cache"),
		Patterns: []string{"*.zip"},
	})

	// pnpm content-addressable store. The store itself does not normally
	// contain node_modules, so it is reported as a cache root. Project-level
	// virtual stores are added by ProjectCacheRoots.
	pnpmStore := firstNonEmpty(
		os.Getenv("pnpm_config_store_dir"),
		os.Getenv("npm_config_store_dir"),
	)
	if pnpmStore == "" {
		switch runtime.GOOS {
		case "darwin":
			pnpmStore = joinIf(home, "Library/pnpm/store")
		case "windows":
			pnpmStore = joinIf(os.Getenv("LOCALAPPDATA"), "pnpm/store")
		default:
			pnpmStore = joinIf(home, ".local/share/pnpm/store")
		}
	}
	add(CacheRoot{Manager: "pnpm", Kind: "store", Path: pnpmStore})
	add(CacheRoot{Manager: "pnpm", Kind: "store", Path: joinIf(os.Getenv("PNPM_HOME"), "store")})
	add(CacheRoot{Manager: "pnpm", Kind: "store", Path: joinIf(os.Getenv("XDG_DATA_HOME"), "pnpm/store")})

	// pnpm global packages and pnpm's own tool store.
	if pnpmHome := os.Getenv("PNPM_HOME"); pnpmHome != "" {
		add(CacheRoot{
			Manager:  "pnpm",
			Kind:     "global",
			Path:     filepath.Join(pnpmHome, "global"),
			Patterns: []string{"*/node_modules"},
		})
	}
	add(CacheRoot{
		Manager:  "pnpm",
		Kind:     "global",
		Path:     joinIf(home, ".local/share/pnpm/global"),
		Patterns: []string{"*/node_modules"},
	})
	add(CacheRoot{
		Manager:  "pnpm",
		Kind:     "global",
		Path:     joinIf(home, "Library/pnpm/global"),
		Patterns: []string{"*/node_modules"},
	})
	add(CacheRoot{
		Manager:  "pnpm",
		Kind:     "package-manager-store",
		Path:     joinIf(home, ".local/share/pnpm/package-manager-store"),
		Patterns: []string{"**/node_modules"},
	})
	add(CacheRoot{
		Manager:  "pnpm",
		Kind:     "package-manager-store",
		Path:     joinIf(home, "Library/pnpm/package-manager-store"),
		Patterns: []string{"**/node_modules"},
	})

	// Global npm module roots.
	var globalRoots []string
	if runtime.GOOS == "windows" {
		globalRoots = append(globalRoots, joinIf(os.Getenv("APPDATA"), "npm/node_modules"))
	} else {
		globalRoots = append(globalRoots,
			"/usr/local/lib/node_modules",
			"/usr/lib/node_modules",
			joinIf(home, ".npm-global/lib/node_modules"),
		)
	}
	for _, p := range globalRoots {
		add(CacheRoot{
			Manager:  "npm",
			Kind:     "global",
			Path:     p,
			Patterns: nil,
		})
	}

	// NODE_PATH entries are global module lookup paths.
	for _, p := range filepath.SplitList(os.Getenv("NODE_PATH")) {
		add(CacheRoot{
			Manager:  "node",
			Kind:     "node-path",
			Path:     p,
			Patterns: nil,
		})
	}

	return out
}

// ProjectCacheRoots returns cache locations that live inside a project, such
// as Yarn Berry's .yarn/cache and pnpm's virtual store.
func ProjectCacheRoots(root string) []CacheRoot {
	root = filepath.Clean(root)
	return []CacheRoot{
		{Manager: "npm", Kind: "cache", Path: filepath.Join(root, ".npm")},
		{Manager: "npm", Kind: "cache", Path: filepath.Join(root, "_cacache")},
		{Manager: "pnpm", Kind: "store", Path: filepath.Join(root, ".pnpm-store")},
		{
			Manager:  "yarn",
			Kind:     "berry-cache",
			Path:     filepath.Join(root, ".yarn", "cache"),
			Patterns: []string{"*.zip"},
		},
		{
			Manager:  "yarn",
			Kind:     "berry-unplugged",
			Path:     filepath.Join(root, ".yarn", "unplugged"),
			Patterns: []string{"*/node_modules"},
		},
		{
			Manager:  "pnpm",
			Kind:     "virtual-store",
			Path:     filepath.Join(root, "node_modules", ".pnpm"),
			Patterns: []string{"*/node_modules"},
		},
		{
			Manager:  "npm",
			Kind:     "hidden-lockfile",
			Path:     filepath.Join(root, "node_modules"),
			Patterns: []string{".package-lock.json"},
		},
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func joinIf(base, rel string) string {
	if base == "" {
		return ""
	}
	return filepath.Join(base, filepath.FromSlash(rel))
}
