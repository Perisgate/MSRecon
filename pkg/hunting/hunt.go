// Package hunting evaluates read-only evidence found by hidden.
package hunting

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/perisgate/msrecon/pkg/scraping/hidden"
	"go.yaml.in/yaml/v3"
)

type Finding struct {
	hidden.Candidate
	inspected   map[string]bool
	Limitations []string `json:"limitations,omitempty"`
	Rules       []string `json:"rules,omitempty"`
	Indicators  []string `json:"indicators,omitempty"`
	Package     string   `json:"package,omitempty"`
	Version     string   `json:"version,omitempty"`
}

func inspect(c hidden.Candidate) (Finding, error) {
	f := Finding{Candidate: c}
	if c.Link {
		f.Indicators = []string{"symbolic_link"}
		return f, nil
	}
	switch c.Kind {
	case "registry_run", "ssh_keys", "windows_startup", "appdata", "staging":
		return f, nil
	}
	fi, err := os.Lstat(c.Path)
	if err != nil {
		return f, err
	}
	if !fi.Mode().IsRegular() {
		return f, errors.New("expected regular file")
	}
	file, err := os.Open(c.Path)
	if err != nil {
		return f, err
	}
	defer file.Close()
	const limit = 4 << 20
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return f, err
	}
	if len(data) > limit {
		return f, errors.New("inspection limit exceeded (4 MiB)")
	}
	switch c.Kind {
	case "lifecycle", "project_lifecycle":
		var p struct {
			Name, Version string
			Scripts       map[string]json.RawMessage
		}
		if err = json.Unmarshal(data, &p); err != nil {
			return f, errors.New("invalid package manifest")
		}
		found := false
		for _, name := range []string{"preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare", "prepublish"} {
			raw := p.Scripts[name]
			if len(raw) == 0 {
				continue
			}
			var command string
			if err = json.Unmarshal(raw, &command); err != nil {
				return f, errors.New("invalid lifecycle command")
			}
			if command != "" {
				found = true
				f.shell(command, 0)
			}
		}
		if !found {
			return Finding{}, nil
		}
		if c.Kind == "lifecycle" {
			f.Package, f.Version = p.Name, p.Version
		}
	case "ci_workflow":
		var workflow struct {
			Jobs map[string]struct{ Steps []struct{ Run string } }
		}
		if err := yaml.Unmarshal(data, &workflow); err != nil {
			return f, errors.New("could not parse workflow steps")
		}
		for _, job := range workflow.Jobs {
			for _, step := range job.Steps {
				f.shell(step.Run, 0)
			}
		}
	case "systemd", "autostart", "cron", "preload":
		for line := range strings.SplitSeq(string(data), "\n") {
			f.startup(strings.TrimSpace(line))
		}
	case "shell_profile", "git_hook":
		f.shell(string(data), 0)
	default:
		// Non-shell formats are inventory only unless we can identify a command.
		f.observeText(string(data))
	}
	f.inspected = nil
	slices.Sort(f.Limitations)
	slices.Sort(f.Indicators)
	slices.Sort(f.Rules)
	return f, nil
}

// Scan retains neutral candidates for manual review, without exporting command lines or keys.
func Scan(ctx context.Context, root string, system bool) ([]Finding, error) {
	candidates, err := hidden.Scan(ctx, root, system)
	issues := []error{err}
	var out []Finding
	for _, c := range candidates {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		f, err := inspect(c)
		if err != nil {
			issues = append(issues, fmt.Errorf("%s: %w", c.Path, err))
		}
		if f.Path != "" {
			out = append(out, f)
		}
	}
	return out, errors.Join(issues...)
}
