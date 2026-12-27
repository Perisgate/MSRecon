package banner

import (
	"context"
	"errors"
	"fmt"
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
	var opts scraping.Options
	var online, jsonMode, markdown bool
	var binary, output string
	cmd := &cobra.Command{
		Use:          "scan [directory]",
		Short:        "Check lockfiles, package caches and persistence artifacts",
		Args:         cobra.MaximumNArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			md := markdown
			if output != "" && !jsonMode && !md {
				switch strings.ToLower(filepath.Ext(output)) {
				case ".md", ".markdown":
					md = true
				case ".json":
				default:
					return errors.New("use a .json or .md filename or select --json or --markdown")
				}
			}
			config := opts
			if len(args) > 0 {
				config.Root = args[0]
			}
			if online {
				config.OSV = osv.NewClient()
			}
			result, err := runScan(cmd, config, binary)
			out := cmd.OutOrStdout()
			if output != "" {
				if e := result.Write(out, false); e != nil {
					return e
				}
				if e := result.Save(output, md); e != nil {
					return fmt.Errorf("cannot save report: %q", e.Error())
				}
				fmt.Fprintf(out, "Saved %q\n", output)
			} else if md {
				if e := result.Markdown(out); e != nil {
					return e
				}
			} else if e := result.Write(out, jsonMode); e != nil {
				return e
			}
			if err != nil && (output != "" || (!jsonMode && !md)) {
				// The summary already lists scan issues. Keep the nonzero exit status.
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
	flags.StringVarP(&output, "output", "o", "", "Save a new .json or .md file and show the CLI summary")
	cmd.MarkFlagsMutuallyExclusive("json", "markdown")
	flags.StringArrayVar(&opts.SuspiciousPackages, "watch", nil, "Flag a package name or name@version (repeatable)")
	flags.StringVar(&binary, "monitor", "", "Also sample 12 seconds with this trusted Rust monitor executable")
	RootCmd.AddCommand(cmd)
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
					if len(resource.Domains) == 0 {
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
	for _, sample := range result.Runtime {
		result.Alerts += len(sample.Resources)
	}
	err = errors.Join(err, monitorErr)
	if err != nil {
		result.Partial = true
		result.Issues = err.Error()
	}

	return result, err
}
