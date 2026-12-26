// Package nodecheck provides file and folder name/path matching helpers and a
// scanner for locating residual or hidden node_modules directories left behind
// by npm, Yarn and pnpm.
//
// Two matching engines are available:
//
//   - Normal matching: path.Match / filepath.Match semantics (no **).
//   - Doublestar matching: github.com/bmatcuk/doublestar/v4 semantics (**).
//
// The scanner is safe to import from other modules. It never mutates the
// filesystem and does not follow symbolic links while globbing caches.
//
// # Quick start
//
//	scanner := nodecheck.NewScanner(nodecheck.DefaultOptions())
//	report, err := scanner.Scan(context.Background())
//	if err != nil {
//		log.Fatal(err)
//	}
//	for _, f := range report.Findings {
//		log.Println(f.Path, f.Kind, f.Hidden, f.Package)
//	}
//
// # Security notes
//
// The package reports locations, not verdicts. A Finding marked Hidden is not
// necessarily malicious, but hidden node_modules directories, cache archives
// and broken symlinks are common places for packages that survived an
// uninstall. Use Options.SuspiciousPackages or Options.IsSuspicious to add
// your own package allow/deny logic.
package nodecheck
