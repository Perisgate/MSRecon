package nodecheck

import "time"

// Kind describes what a Finding represents.
type Kind string

const (
	// KindNodeModules is a regular node_modules directory.
	KindNodeModules Kind = "node_modules"

	// KindNodeModulesHidden is a hidden or renamed node_modules directory,
	// for example .node_modules, node_modules.bak, node_modules-old, or a
	// node_modules directory located inside a hidden directory.
	KindNodeModulesHidden Kind = "node_modules_hidden"

	// KindPackage is a package directory inside a node_modules directory.
	KindPackage Kind = "package"

	// KindCacheArchive is a package archive left in a package manager cache,
	// for example Yarn Berry's *.zip cache.
	KindCacheArchive Kind = "cache_archive"

	KindCacheIndex Kind = "cache_index"
	KindNpmRun     Kind = "npm_lifecycle_result"

	// KindCacheDir is a generic package manager cache or store directory.
	KindCacheDir Kind = "cache_dir"

	// KindBrokenSymlink is a dangling symbolic link inside node_modules.
	KindBrokenSymlink Kind = "broken_symlink"

	// KindLockfile is npm's hidden lockfile node_modules/.package-lock.json.
	KindLockfile Kind = "hidden_lockfile"

	// KindPnpmVirtualStore is node_modules/.pnpm or a pnpm virtual store.
	KindPnpmVirtualStore Kind = "pnpm_virtual_store"

	// KindYarnDir is a .yarn directory.
	KindYarnDir Kind = "yarn_dir"

	// KindNpmCache is an npm _cacache directory.
	KindNpmCache Kind = "npm_cacache"

	// KindHiddenCache is a generic hidden cache directory, for example .cache.
	KindHiddenCache Kind = "hidden_cache"
)

// Finding describes one suspicious or residual node_modules artifact.
type Finding struct {
	// Path is the absolute or root-relative path of the finding.
	Path string `json:"path"`

	// Kind classifies the finding.
	Kind Kind `json:"kind"`

	// Source identifies where the finding came from:
	// "project", "npm:cache", "yarn:classic-cache", "pnpm:virtual-store", etc.
	Source string `json:"source"`

	// Package is the package name when it can be read from metadata or inferred from the path.
	// Scoped packages are returned as "@scope/name".
	Package string `json:"package,omitempty"`

	Version string `json:"version,omitempty"`
	LogLine int    `json:"log_line,omitempty"`
	Phase   string `json:"phase,omitempty"`
	Reason  string `json:"reason,omitempty"`

	// Hidden is true when the path contains a hidden path segment
	// (a segment starting with a dot).
	Hidden bool `json:"hidden"`

	// Suspicious indicates a rule match.
	Suspicious bool `json:"suspicious"`

	// Depth is the depth relative to the scan root. Zero for cache roots.
	Depth int `json:"depth,omitempty"`

	// Pattern is the pattern that matched this finding, when applicable.
	Pattern string `json:"pattern,omitempty"`

	// Size is the file size for files and archives.
	Size int64 `json:"sizeBytes,omitempty"`

	// Error contains a non-fatal error, for example a broken symlink.
	Error string `json:"error,omitempty"`

	// FoundAt is the time the finding was recorded.
	FoundAt time.Time `json:"foundAt"`
}

// CacheRoot describes one package manager cache or store location.
type CacheRoot struct {
	// Manager is "npm", "yarn", "pnpm", or "node".
	Manager string `json:"manager"`

	// Kind is "cache", "store", "classic-cache", "berry-cache",
	// "virtual-store", "global", etc.
	Kind string `json:"kind"`

	// Path is the cache root directory.
	Path string `json:"path"`

	// Patterns are doublestar patterns relative to Path. With no patterns, report
	// the root and apply manager-specific defaults for known cache kinds.
	Patterns []string `json:"patterns,omitempty"`
}

// Options controls a scan.
type Options struct {
	// Roots are project roots to scan. Defaults to ["."].
	Roots []string

	// Caches overrides package manager cache discovery. A nil slice means
	// DiscoverCaches is used. An empty non-nil slice disables cache scanning.
	Caches []CacheRoot

	// Matcher controls how names and paths are matched. The zero value means
	// DefaultMatcher.
	Matcher Matcher

	// MaxDepth limits directory traversal. Zero means unlimited.
	MaxDepth int

	// SkipDirNames are directory names that are pruned from project walks
	// unless they match the Matcher. Defaults to .git, .hg, .svn.
	SkipDirNames []string

	// InspectPackages enumerates immediate packages inside matched
	// node_modules directories.
	InspectPackages bool

	// IncludeAllPackages records every package when InspectPackages is true.
	// When false, only suspicious packages are recorded.
	IncludeAllPackages bool

	// PruneNodeModules stops descending into a node_modules directory after it
	// has been recorded and inspected. Useful for very large projects that only
	// need the top-level node_modules locations.
	PruneNodeModules bool

	// SuspiciousPackages is a list of names or name@version values to mark as
	// suspicious. Scoped packages use the "@scope/name" form.
	SuspiciousPackages []string

	// IsSuspicious is an optional callback for package-level classification.
	// It is called with the package name read from metadata or inferred from the path.
	IsSuspicious func(pkg string) bool
	// CheckPackage returns a reason for a match or an empty string.
	// Both callbacks can run concurrently.
	CheckPackage func(name, version string) string
	// DisableBuiltins disables the small embedded set of version advisories.
	DisableBuiltins bool
}

// DefaultOptions returns Options suitable for a normal project + cache scan.
func DefaultOptions() Options {
	return Options{
		Roots:           []string{"."},
		Matcher:         DefaultMatcher(),
		InspectPackages: true,
		SkipDirNames:    []string{".git", ".hg", ".svn"},
	}
}

func (o Options) withDefaults() Options {
	out := o
	if len(out.Roots) == 0 {
		out.Roots = []string{"."}
	}
	if out.Matcher.IsZero() {
		out.Matcher = DefaultMatcher()
	}
	if out.SkipDirNames == nil {
		out.SkipDirNames = []string{".git", ".hg", ".svn"}
	}
	return out
}
