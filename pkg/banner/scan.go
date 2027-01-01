package banner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/perisgate/msrecon/pkg/monitor"
	"github.com/perisgate/msrecon/pkg/osv"
	"github.com/perisgate/msrecon/pkg/report"
	"github.com/perisgate/msrecon/pkg/scraping"
	"github.com/spf13/cobra"
)

func init() {
	RootCmd.AddCommand(newScanCommand(nil))
}

// Create fresh flag values for each Manual command, including the OSV opt-in.
func newScanCommand(remember func(report.Result)) *cobra.Command {
	var opts scraping.Options
	var online, jsonMode, markdown bool
	var binary string
	var outputs []string
	cmd := &cobra.Command{
		Use:          "scan [directory]",
		Short:        "Check lockfiles, package caches and persistence artifacts",
		Args:         cobra.MaximumNArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			files, err := reportFiles(outputs, jsonMode, markdown)
			if err != nil {
				return err
			}
			config := opts
			if len(args) > 0 {
				config.Root = args[0]
			}
			if online {
				config.OSV = osv.NewClient()
			}
			result, err := runScan(cmd, config, binary)
			if remember != nil {
				remember(result)
			}
			out := cmd.OutOrStdout()
			if len(files) > 0 {
				if e := result.Write(out, false); e != nil {
					return e
				}
				if e := saveReports(out, &result, files); e != nil {
					return e
				}
			} else if markdown {
				if e := result.Markdown(out); e != nil {
					return e
				}
			} else if e := result.Write(out, jsonMode); e != nil {
				return e
			}
			if err != nil && (len(files) > 0 || (!jsonMode && !markdown)) {
				// The summary already lists scan issues. Keep the nonzero exit status.
				if remember != nil {
					return nil
				}
				cmd.SilenceErrors = true
			}
			return scanError(err)
		},
	}
	flags := cmd.Flags()
	flags.BoolVar(&opts.UserCache, "user-cache", false, "Include discovered user caches and global Node packages")
	flags.BoolVar(&opts.System, "system", false, "Include OS persistence and temporary locations")
	flags.BoolVar(&online, "osv", false, "Send discovered npm names and versions to api.osv.dev")
	flags.BoolVar(&jsonMode, "json", false, "Print the complete JSON report")
	flags.BoolVar(&markdown, "markdown", false, "Write a detailed Markdown report")
	flags.StringArrayVarP(&outputs, "output", "o", nil, "Save a new .json or .md file (repeatable) and show the summary")
	cmd.MarkFlagsMutuallyExclusive("json", "markdown")
	flags.StringArrayVar(&opts.SuspiciousPackages, "watch", nil, "Flag a package name or name@version (repeatable)")
	flags.StringVar(&binary, "monitor", "", "Also sample 12 seconds with this trusted Rust monitor executable")
	return cmd
}

type reportFile struct {
	path     string
	markdown bool
}

func reportFiles(paths []string, jsonMode, markdown bool) ([]reportFile, error) {
	if len(paths) > 1 && (jsonMode || markdown) {
		return nil, errors.New("for multiple outputs, omit --json and --markdown and use .json or .md filenames")
	}
	files := make([]reportFile, 0, len(paths))
	for _, path := range paths {
		md := markdown
		if !markdown && !jsonMode {
			switch strings.ToLower(filepath.Ext(path)) {
			case ".md", ".markdown":
				md = true
			case ".json":
			default:
				return nil, fmt.Errorf("use .json or .md for %q", path)
			}
		}
		files = append(files, reportFile{path, md})
	}
	return files, nil
}

func saveReports(out io.Writer, r *report.Result, files []reportFile) error {
	var issues []error
	for _, file := range files {
		if err := r.Save(file.path, file.markdown); err != nil {
			issues = append(issues, fmt.Errorf("cannot save report: %q", err.Error()))
			continue
		}
		fmt.Fprintf(out, "Saved %q\n", file.path)
	}
	return errors.Join(issues...)
}

func scanError(err error) error {
	if err != nil {
		return fmt.Errorf("incomplete scan: %q", err.Error())
	}
	return nil
}

func runScan(cmd *cobra.Command, opts scraping.Options, binary string) (report.Result, error) {
	ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
	defer cancel()
	loader := startLoading(cmd.ErrOrStderr(), binary != "")
	result, err := inspect(ctx, opts, binary, loader)
	loader.finish()
	return result, err
}

func inspect(ctx context.Context, opts scraping.Options, binary string, loader *loading) (report.Result, error) {
	opts.Progress = loader.stage

	var result report.Result
	var monitorErr error
	done := make(chan struct{})
	if binary != "" {
		go func() {
			defer close(done)
			monitorErr = monitor.Stream(ctx, monitor.Config{Binary: binary, Count: runtimeSamples}, func(r monitor.Report) error {
				for key, resource := range r.Resources {
					if len(resource.Domains) == 0 && (resource.Process == nil || resource.Process.ModuleRoot == "") {
						delete(r.Resources, key)
					}
				}
				r.Exited = nil
				result.Runtime = append(result.Runtime, r)
				loader.sample(len(result.Runtime))
				return nil
			})
		}()
	}
	scan, err := scraping.Scan(ctx, opts)
	if binary != "" {
		loader.waitMonitor()
		<-done
	}
	result.Report = scan
	err = errors.Join(err, monitorErr)
	if err != nil {
		result.Partial = true
		result.Issues = err.Error()
	}

	result.SummarizeRuntime()
	return result, err
}
