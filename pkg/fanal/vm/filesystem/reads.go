package filesystem

import (
	"io"
	"io/fs"
	"sync/atomic"
)

// ReadKind is what a filesystem was reading when the disk was read.
type ReadKind int

const (
	// ReadOther is a read outside the filesystem operations, such as of the
	// partition table or the superblock.
	ReadOther ReadKind = iota
	// ReadMetadata is a read for opening, listing or stating files.
	ReadMetadata
	// ReadBody is a read for the content of a file, including what the
	// filesystem reads to find it.
	ReadBody
	// ReadMixed is a read while both are in progress, which cannot be told
	// apart.
	ReadMixed
)

func (k ReadKind) String() string {
	switch k {
	case ReadMetadata:
		return "metadata"
	case ReadBody:
		return "body"
	case ReadMixed:
		return "mixed"
	default:
		return "other"
	}
}

// ReadTracker tells which filesystem operations are in progress, so that a
// read of the disk below can be put down to one. Its methods are safe for
// concurrent use, and a nil ReadTracker tracks nothing.
type ReadTracker struct {
	metadata atomic.Int64
	body     atomic.Int64
}

func NewReadTracker() *ReadTracker {
	return &ReadTracker{}
}

func (t *ReadTracker) Kind() ReadKind {
	metadata, body := t.metadata.Load() > 0, t.body.Load() > 0
	switch {
	case metadata && body:
		return ReadMixed
	case metadata:
		return ReadMetadata
	case body:
		return ReadBody
	default:
		return ReadOther
	}
}

// Wrap returns fsys with its operations tracked. Its ReadDir, Stat, ReadFile
// and Glob call those of fsys when fsys has them, as the fs helpers do.
func (t *ReadTracker) Wrap(fsys fs.FS) fs.FS {
	if t == nil {
		return fsys
	}
	return &trackedFS{fsys: fsys, t: t}
}

func (t *ReadTracker) beginMetadata() func() {
	t.metadata.Add(1)
	return func() { t.metadata.Add(-1) }
}

func (t *ReadTracker) beginBody() func() {
	t.body.Add(1)
	return func() { t.body.Add(-1) }
}

type trackedFS struct {
	fsys fs.FS
	t    *ReadTracker
}

func (f *trackedFS) Open(name string) (fs.File, error) {
	defer f.t.beginMetadata()()
	file, err := f.fsys.Open(name)
	if err != nil {
		return nil, err
	}
	return f.t.wrapFile(file), nil
}

func (f *trackedFS) ReadDir(name string) ([]fs.DirEntry, error) {
	defer f.t.beginMetadata()()
	entries, err := fs.ReadDir(f.fsys, name)
	return f.t.wrapEntries(entries), err
}

func (f *trackedFS) Stat(name string) (fs.FileInfo, error) {
	defer f.t.beginMetadata()()
	return fs.Stat(f.fsys, name)
}

func (f *trackedFS) ReadFile(name string) ([]byte, error) {
	defer f.t.beginBody()()
	return fs.ReadFile(f.fsys, name)
}

func (f *trackedFS) Glob(pattern string) ([]string, error) {
	defer f.t.beginMetadata()()
	return fs.Glob(f.fsys, pattern)
}

// wrapFile keeps io.ReaderAt and fs.ReadDirFile of file.
func (t *ReadTracker) wrapFile(file fs.File) fs.File {
	tf := &trackedFile{file: file, t: t}
	_, readerAt := file.(io.ReaderAt)
	_, dir := file.(fs.ReadDirFile)
	switch {
	case readerAt && dir:
		return &struct {
			*trackedFile
			trackedReaderAt
			trackedDir
		}{tf, trackedReaderAt{tf}, trackedDir{tf}}
	case readerAt:
		return &struct {
			*trackedFile
			trackedReaderAt
		}{tf, trackedReaderAt{tf}}
	case dir:
		return &struct {
			*trackedFile
			trackedDir
		}{tf, trackedDir{tf}}
	default:
		return tf
	}
}

// wrapEntries copies entries, which a filesystem may keep and return again.
func (t *ReadTracker) wrapEntries(entries []fs.DirEntry) []fs.DirEntry {
	if entries == nil {
		return nil
	}
	wrapped := make([]fs.DirEntry, len(entries))
	for i, e := range entries {
		wrapped[i] = trackedEntry{DirEntry: e, t: t}
	}
	return wrapped
}

type trackedFile struct {
	file fs.File
	t    *ReadTracker
}

func (f *trackedFile) Read(p []byte) (int, error) {
	defer f.t.beginBody()()
	return f.file.Read(p)
}

func (f *trackedFile) Stat() (fs.FileInfo, error) {
	defer f.t.beginMetadata()()
	return f.file.Stat()
}

func (f *trackedFile) Close() error {
	return f.file.Close()
}

type trackedReaderAt struct{ f *trackedFile }

func (r trackedReaderAt) ReadAt(p []byte, off int64) (int, error) {
	defer r.f.t.beginBody()()
	return r.f.file.(io.ReaderAt).ReadAt(p, off)
}

type trackedDir struct{ f *trackedFile }

func (d trackedDir) ReadDir(n int) ([]fs.DirEntry, error) {
	defer d.f.t.beginMetadata()()
	entries, err := d.f.file.(fs.ReadDirFile).ReadDir(n)
	return d.f.t.wrapEntries(entries), err
}

// trackedEntry tracks Info, which some filesystems answer by reading the inode.
type trackedEntry struct {
	fs.DirEntry
	t *ReadTracker
}

func (e trackedEntry) Info() (fs.FileInfo, error) {
	defer e.t.beginMetadata()()
	return e.DirEntry.Info()
}
