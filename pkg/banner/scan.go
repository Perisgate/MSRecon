package banner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"

	"github.com/perisgate/msrecon/pkg/monitor"
	"github.com/perisgate/msrecon/pkg/osv"
	"github.com/perisgate/msrecon/pkg/report"
	"github.com/perisgate/msrecon/pkg/scraping"
	"github.com/spf13/cobra"
)

func init() {
	var opts scraping.Options
	var online, jsonMode bool
	var binary string
	cmd := &cobra.Command{
		Use:          "scan [directory]",
		Short:        "Check lockfiles, package caches and persistence artifacts",
		Args:         cobra.MaximumNArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer cancel()
			config := opts
			if len(args) > 0 {
				config.Root = args[0]
			}
			if online {
				config.OSV = osv.NewClient()
			}
			result, err := inspect(ctx, config, binary)
			if e := result.Write(cmd.OutOrStdout(), jsonMode); e != nil {
				return e
			}
			if err != nil {
				return fmt.Errorf("incomplete scan: %q", err.Error())
			}
			return nil
		},
	}
	flags := cmd.Flags()
	flags.BoolVar(&opts.UserCache, "user-cache", false, "Include discovered user caches and global Node packages")
	flags.BoolVar(&opts.System, "system", false, "Include OS persistence and temporary locations")
	flags.BoolVar(&online, "osv", false, "Send discovered npm names and versions to api.osv.dev")
	flags.BoolVar(&jsonMode, "json", false, "Print the complete JSON report")
	flags.StringArrayVar(&opts.SuspiciousPackages, "watch", nil, "Flag a package name or name@version (repeatable)")
	flags.StringVar(&binary, "monitor", "", "Also sample 12 seconds with this trusted Rust monitor executable")
	RootCmd.AddCommand(cmd)
}

func inspect(ctx context.Context, opts scraping.Options, binary string) (report.Result, error) {
	var result report.Result
	var monitorErr error
	done := make(chan struct{})
	if binary != "" {
		go func() {
			defer close(done)
			monitorErr = monitor.Stream(ctx, monitor.Config{Binary: binary, Count: 12}, func(r monitor.Report) error {
				for key, resource := range r.Resources {
					if len(resource.Domains) == 0 {
						delete(r.Resources, key)
					}
				}
				r.Exited = nil
				result.Runtime = append(result.Runtime, r)
				return nil
			})
		}()
	}
	scan, err := scraping.Scan(ctx, opts)
	if binary != "" {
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
