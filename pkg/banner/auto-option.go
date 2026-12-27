package banner

import (
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"

	"charm.land/huh/v2"
	"github.com/perisgate/msrecon/pkg/osv"
	"github.com/perisgate/msrecon/pkg/scraping"
)

func scopeField(choice *string) *huh.Select[string] {
	return huh.NewSelect[string]().Title("Auto Scripts · Scan scope").
		Description("Each scan checks lockfiles, local caches, installed packages and project hooks.").
		Options(
			huh.NewOption("Project only", "project"),
			huh.NewOption("Project + user caches and global packages", "cache"),
			huh.NewOption("Project + system persistence and temporary files", "system"),
			huh.NewOption("Full local scan · project, user caches and system", "full"),
		).Value(choice)
}

func Select() (string, error) {
	var choice string
	err := scopeField(&choice).Run()
	return choice, err
}

type autoOptions struct {
	mode                       Mode
	scope, root, watch, binary string
	extra                      []string
}

func (a *autoOptions) form() *huh.Form {
	manual := func() bool { return a.mode == ModeManual }
	a.root = "."
	a.binary = "msrecon-monitor"
	return huh.NewForm(
		huh.NewGroup(modeField(&a.mode)),
		huh.NewGroup(scopeField(&a.scope)).WithHideFunc(manual),
		huh.NewGroup(huh.NewInput().Title("Project directory").Value(&a.root).Validate(func(path string) error {
			fi, err := os.Lstat(path)
			if err != nil || !fi.IsDir() {
				return errors.New("Enter an existing directory without a symlink")
			}
			return nil
		})).WithHideFunc(manual),
		huh.NewGroup(huh.NewMultiSelect[string]().Title("Optional checks").Description("Space toggles a check. Enter continues.").
			Options(
				huh.NewOption("Watch specific packages", "watch"),
				huh.NewOption("Rust monitor · 12 samples", "runtime"),
				huh.NewOption("OSV · send package names and versions to api.osv.dev", "online"),
			).Height(7).Value(&a.extra)).WithHideFunc(manual),
		huh.NewGroup(huh.NewInput().Title("Watch packages").Placeholder("name, @scope/name@1.2.3").Value(&a.watch).Validate(func(s string) error {
			if strings.Trim(s, ", \t") == "" {
				return errors.New("Enter at least one package")
			}
			return nil
		})).WithHideFunc(func() bool { return manual() || !slices.Contains(a.extra, "watch") }),
		huh.NewGroup(huh.NewInput().Title("Trusted Rust monitor executable").Description("Use a command on PATH or enter the path to your own build.").Value(&a.binary).Validate(func(s string) error {
			if _, err := exec.LookPath(s); err != nil {
				return errors.New("Executable not found. Enter a valid path")
			}
			return nil
		})).WithHideFunc(func() bool { return manual() || !slices.Contains(a.extra, "runtime") }),
	)
}

func (a autoOptions) config() (scraping.Options, string) {
	opts := scraping.Options{Root: a.root, UserCache: a.scope == "cache" || a.scope == "full", System: a.scope == "system" || a.scope == "full"}
	if slices.Contains(a.extra, "watch") {
		for _, name := range strings.Split(a.watch, ",") {
			if name = strings.TrimSpace(name); name != "" {
				opts.SuspiciousPackages = append(opts.SuspiciousPackages, name)
			}
		}
	}
	if slices.Contains(a.extra, "online") {
		opts.OSV = osv.NewClient()
	}
	if !slices.Contains(a.extra, "runtime") {
		a.binary = ""
	}
	return opts, a.binary
}
