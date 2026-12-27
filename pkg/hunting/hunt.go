// Package hunting evaluates read-only evidence found by hidden.
package hunting

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/perisgate/msrecon/pkg/scraping/hidden"
)

type Finding struct {
	hidden.Candidate
	Indicators []string `json:"indicators,omitempty"`
	Package    string   `json:"package,omitempty"`
	Version    string   `json:"version,omitempty"`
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
	text := string(data)
	if c.Kind == "lifecycle" {
		var p struct {
			Name, Version string
			Scripts       map[string]json.RawMessage
		}
		if err = json.Unmarshal(data, &p); err != nil {
			return f, err
		}
		text = ""
		for _, name := range []string{"preinstall", "install", "postinstall", "prepare"} {
			var command string
			if raw := p.Scripts[name]; raw != nil {
				if err := json.Unmarshal(raw, &command); err != nil {
					return f, err
				}
				if command != "" {
					text += command + "\n"
				}
			}
		}
		if text == "" {
			return Finding{}, nil
		}
		f.Package, f.Version = p.Name, p.Version
	}
	text = strings.ToLower(text)
	for _, rule := range []struct {
		label  string
		tokens []string
	}{
		{"temporary_path", []string{"/tmp/", "/dev/shm/", "%temp%", "\\appdata\\local\\temp"}},
		{"network_fetch", []string{"curl ", "wget ", "invoke-webrequest", "downloadstring(", "invoke-restmethod"}},
		{"encoded_command", []string{"-encodedcommand ", "base64 -d", "base64 --decode", "frombase64string("}},
		{"inline_execution", []string{"node -e ", "python -c ", "python3 -c ", "bash -c ", "sh -c ", "eval "}},
	} {
		for _, token := range rule.tokens {
			if strings.Contains(text, token) {
				f.Indicators = append(f.Indicators, rule.label)
				break
			}
		}
	}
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
