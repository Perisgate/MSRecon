package hidden

import (
	"context"
	"errors"

	"golang.org/x/sys/windows/registry"
)

func registryEntries(ctx context.Context) ([]Candidate, error) {
	var out []Candidate
	var issues []error
	for label, hive := range map[string]registry.Key{"HKCU": registry.CURRENT_USER, "HKLM": registry.LOCAL_MACHINE} {
		for _, suffix := range []string{"Run", "RunOnce"} {
			if ctx.Err() != nil {
				return out, ctx.Err()
			}
			path := `Software\Microsoft\Windows\CurrentVersion\` + suffix
			k, err := registry.OpenKey(hive, path, registry.QUERY_VALUE)
			if errors.Is(err, registry.ErrNotExist) {
				continue
			}
			if err != nil {
				issues = append(issues, err)
				continue
			}
			names, err := k.ReadValueNames(-1)
			k.Close()
			if err != nil {
				issues = append(issues, err)
			}
			for _, name := range names {
				out = append(out, Candidate{Path: label + "\\" + path + "\\" + name, Kind: "registry_run"})
			}
		}
	}
	return out, errors.Join(issues...)
}
