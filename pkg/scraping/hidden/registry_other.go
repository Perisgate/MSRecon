//go:build !windows

package hidden

import "context"

func registryEntries(context.Context) ([]Candidate, error) { return nil, nil }
