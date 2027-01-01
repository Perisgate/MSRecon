package backlock

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/perisgate/msrecon/pkg/direx"
	"github.com/perisgate/msrecon/pkg/osv"
)

type Queryer interface {
	Query(context.Context, string, string, string) ([]osv.Vulnerability, error)
}

type Entry struct {
	ID
	Locks      []string            `json:"locks,omitempty"`
	Advisories []osv.Vulnerability `json:"advisories,omitempty"`
	Checked    bool                `json:"osv_complete"`
}

type Inventory map[ID]*Entry

func (inv Inventory) Include(id ID) *Entry {
	if inv[id] == nil {
		inv[id] = &Entry{ID: id}
	}
	return inv[id]
}

func (inv Inventory) Sorted() []*Entry {
	list := make([]*Entry, 0, len(inv))
	for _, e := range inv {
		list = append(list, e)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Name == list[j].Name {
			return list[i].Version < list[j].Version
		}
		return list[i].Name < list[j].Name
	})
	return list
}

// Check queries each exact version once, retaining partial OSV pages on errors.
func (inv Inventory) Check(ctx context.Context, q Queryer) error {
	var issues []error
	for _, e := range inv.Sorted() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if e.Checked || !e.Valid() {
			continue
		}
		v, err := q.Query(ctx, "npm", e.Name, e.Version)
		seen := map[string]bool{}
		e.Advisories = nil
		for _, item := range v {
			if item.Withdrawn != "" || seen[item.ID] {
				continue
			}
			if item.ID == "" {
				err = errors.Join(err, errors.New("OSV record missing ID"))
				continue
			}
			seen[item.ID] = true
			e.Advisories = append(e.Advisories, item)
		}
		e.Checked = err == nil
		if err != nil {
			issues = append(issues, fmt.Errorf("OSV %s@%s: %w", e.Name, e.Version, err))
		}
	}
	return errors.Join(issues...)
}

// Scan collects locks only. Call Check after adding installed and cached versions.
func Scan(ctx context.Context, root string) (Inventory, error) {
	inv := Inventory{}
	var issues []error
	err := direx.Scan(ctx, root, direx.Options{
		Include: []string{"package-lock.json", ".package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"},
		Exclude: []string{".git", ".hg", ".svn"}, Kinds: direx.File,
		OnError: func(_ string, err error) error { issues = append(issues, err); return nil },
	}, func(f direx.Entry) error {
		skipped := 0
		err := parse(f.Path, func(id ID) {
			if !id.Valid() {
				skipped++
				return
			}
			e := inv.Include(id)
			if len(e.Locks) == 0 || e.Locks[len(e.Locks)-1] != f.Path {
				e.Locks = append(e.Locks, f.Path)
			}
		})
		if err != nil {
			issues = append(issues, fmt.Errorf("%s: %w", f.Path, err))
		}
		if skipped > 0 {
			issues = append(issues, fmt.Errorf("%s: skipped %d unresolved package references", f.Path, skipped))
		}
		return ctx.Err()
	})
	return inv, errors.Join(append(issues, err)...)
}
