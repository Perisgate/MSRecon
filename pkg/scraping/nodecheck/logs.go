package nodecheck

import (
	"bufio"
	"context"
	"errors"
	"io"
	"regexp"
)

// Match npm's lifecycle result records, never its argv, fetch or start lines.
// Even an unsuccessful script may have had side effects. Do not keep log text.
var runResult = regexp.MustCompile(`^[0-9]+ info run ((?:@[a-zA-Z0-9._~-]+/)?[a-zA-Z0-9._~-]+)@([0-9]+\.[0-9]+\.[0-9]+[-+.a-zA-Z0-9]*) (preinstall|install|postinstall|prepare) \{ code: (?:[0-9]+|null), signal: (?:null|'SIG[A-Z0-9]+') \}\s*$`)

func (s *Scanner) npmRuns(ctx context.Context, base Finding) ([]Finding, error) {
	file, err := regularFile(base.Path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	const max = 32 << 20
	input := &io.LimitedReader{R: contextReader{ctx, file}, N: max + 1}
	lines := bufio.NewScanner(input)
	lines.Buffer(nil, 1<<20)
	seen := map[metadata]bool{}
	var out []Finding
	for n := 1; lines.Scan(); n++ {
		parts := runResult.FindSubmatch(lines.Bytes())
		if parts == nil {
			continue
		}
		m := metadata{string(parts[1]), string(parts[2])}
		if seen[m] {
			continue
		}
		seen[m] = true
		f := base
		f.Kind = KindNpmRun
		f.LogLine = n
		f.Phase = string(parts[3])
		s.classify(&f, m)
		if f.Suspicious || s.opts.IncludeAllPackages {
			out = append(out, f)
		}
	}
	if input.N == 0 {
		return out, errors.New("npm log exceeds 32 MiB")
	}
	if lines.Err() != nil {
		return out, errors.New("could not read npm log or line exceeds 1 MiB")
	}
	return out, nil
}
