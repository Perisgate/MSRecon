// Package direx streams filesystem search results without reading file contents.
package direx

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/karrick/godirwalk"
)

// Kind is a bit mask of entry types.
type Kind uint8

const (
	File Kind = 1 << iota
	Directory
	Symlink
	Other
)

type Entry struct {
	Path  string
	Name  string
	Kind  Kind
	Depth int
}

type Options struct {
	// Patterns containing / match root-relative paths. Others match base names.
	// Empty Include matches everything. Excluded directories are pruned.
	Include, Exclude []string
	IgnoreCase       bool
	// Zero selects regular files and directories. Links are never traversed.
	Kinds Kind
	// Direct children are depth 1. Zero means unlimited.
	MaxDepth int
	// Zero defaults to one worker. More workers may help high-latency storage.
	Workers int
	// OnError handles filesystem errors. Return nil to skip and continue.
	// Without it the first error stops the scan.
	OnError func(path string, err error) error
}

type directory struct {
	path, rel string
	depth     int
}

type scan struct {
	ctx              context.Context
	stop             context.CancelCauseFunc
	opts             Options
	include, exclude patterns
	needPath         bool
	visit            func(Entry) error
	callbacks        sync.Mutex
	jobs             chan directory
	pending          sync.WaitGroup
}

var buffers = sync.Pool{New: func() any {
	var buf []byte
	if godirwalk.MinimumScratchBufferSize > 0 {
		buf = make([]byte, max(8192, godirwalk.MinimumScratchBufferSize))
	}
	return &buf
}}

// Scan visits descendants of a directory, or a single file root at depth 0.
// Results are unsorted. Callbacks are serialized, even with multiple workers.
// Return fs.SkipAll from visit to finish successfully, or any other error to abort.
func Scan(ctx context.Context, root string, opts Options, visit func(Entry) error) error {
	switch {
	case ctx == nil || visit == nil || root == "":
		return errors.New("direx: context, root and visitor are required")
	case opts.Workers < 0 || opts.Workers > 64:
		return errors.New("direx: workers must be between 0 and 64")
	case opts.MaxDepth < 0:
		return errors.New("direx: negative max depth")
	case opts.Kinds & ^(File|Directory|Symlink|Other) != 0:
		return errors.New("direx: invalid entry kind")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	inc, err := compile(opts.Include, opts.IgnoreCase)
	if err != nil {
		return err
	}
	exc, err := compile(opts.Exclude, opts.IgnoreCase)
	if err != nil {
		return err
	}
	if opts.Kinds == 0 {
		opts.Kinds = File | Directory
	}
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	s := scan{ctx: ctx, stop: stop, opts: opts, include: inc, exclude: exc, needPath: len(inc.paths)+len(exc.paths) > 0, visit: visit}
	root = filepath.Clean(root)
	fi, err := os.Lstat(root)
	switch {
	case err != nil:
		s.failure(root, err)
	case !fi.IsDir():
		s.entry(directory{depth: -1}, fi.Name(), fi.Mode(), root)
	case opts.Workers <= 1:
		s.walk(directory{path: root})
	default:
		s.parallel(directory{path: root})
	}
	err = context.Cause(ctx)
	if err == fs.SkipAll {
		return nil
	}
	return err
}

// Only hand off work when another worker can accept it immediately.
// Otherwise continue depth-first, avoiding an unbounded queue or blocking producers.
func (s *scan) parallel(root directory) {
	s.jobs = make(chan directory)
	var workers sync.WaitGroup
	for i := 1; i < s.opts.Workers; i++ {
		workers.Go(func() {
			for dir := range s.jobs {
				s.walk(dir)
				s.pending.Done()
			}
		})
	}
	s.walk(root)
	s.pending.Wait()
	close(s.jobs)
	workers.Wait()
}

func (s *scan) failure(path string, err error) {
	s.callbacks.Lock()
	defer s.callbacks.Unlock()
	if s.ctx.Err() != nil {
		return
	}
	if s.opts.OnError != nil {
		err = s.opts.OnError(path, err)
	}
	if err != nil {
		s.stop(err)
	}
}

func (s *scan) walk(dir directory) {
	if s.ctx.Err() != nil {
		return
	}
	buf := buffers.Get().(*[]byte)
	defer buffers.Put(buf)
	reader, err := godirwalk.NewScannerWithScratchBuffer(dir.path, *buf)
	if err != nil {
		s.failure(dir.path, err)
		return
	}
	defer reader.Close()
	for reader.Scan() {
		if s.ctx.Err() != nil {
			return
		}
		de, err := reader.Dirent()
		if err != nil {
			s.failure(filepath.Join(dir.path, reader.Name()), err)
			continue
		}
		s.entry(dir, de.Name(), de.ModeType(), "")
		if s.ctx.Err() != nil {
			return
		}
	}
	// The Windows scanner forwards Readdir(1)'s terminal EOF.
	if err := reader.Err(); err != nil && !errors.Is(err, io.EOF) {
		s.failure(dir.path, err)
	}
}

func (s *scan) entry(parent directory, name string, mode fs.FileMode, path string) {
	kind := Other
	switch {
	case mode&fs.ModeSymlink != 0:
		kind = Symlink
	case mode.IsDir():
		kind = Directory
	case mode.IsRegular():
		kind = File
	}
	depth := parent.depth + 1
	descend := kind == Directory && (s.opts.MaxDepth == 0 || depth < s.opts.MaxDepth)
	selected := s.opts.Kinds&kind != 0
	if !descend && !selected {
		return
	}
	key := name
	if s.opts.IgnoreCase {
		key = strings.ToLower(name)
	}
	rel := key
	if s.needPath && parent.rel != "" {
		rel = parent.rel + "/" + key
	}
	if s.exclude.matches(key, rel) {
		return
	}
	selected = selected && (len(s.opts.Include) == 0 || s.include.matches(key, rel))
	if !selected && !descend {
		return
	}
	if path == "" {
		// Parent paths are clean and directory entries are single components.
		// Keep filepath.Join for Windows volume and UNC semantics.
		switch {
		case filepath.Separator != '/':
			path = filepath.Join(parent.path, name)
		case parent.path == ".":
			path = name
		case parent.path == "/":
			path = "/" + name
		default:
			path = parent.path + "/" + name
		}
	}
	if selected {
		s.callbacks.Lock()
		if s.ctx.Err() == nil {
			if err := s.visit(Entry{Path: path, Name: name, Kind: kind, Depth: depth}); err != nil {
				s.stop(err)
			}
		}
		s.callbacks.Unlock()
	}
	if !descend || s.ctx.Err() != nil {
		return
	}
	child := directory{path, rel, depth}
	if s.jobs != nil {
		s.pending.Add(1)
		select {
		case s.jobs <- child:
			return
		default:
			s.pending.Done()
		}
	}
	s.walk(child)
}
