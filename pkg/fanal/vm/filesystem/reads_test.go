package filesystem

import (
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// diskSize is the size generate.sh gives the images, which the filesystems
// span, so the readers must not end before it.
const diskSize = 8 << 30

func TestReadTracker_Kind(t *testing.T) {
	tracker := NewReadTracker()
	assert.Equal(t, ReadOther, tracker.Kind())

	endMetadata := tracker.beginMetadata()
	assert.Equal(t, ReadMetadata, tracker.Kind())
	endBody := tracker.beginBody()
	assert.Equal(t, ReadMixed, tracker.Kind())
	endMetadata()
	assert.Equal(t, ReadBody, tracker.Kind())
	endBody()
	assert.Equal(t, ReadOther, tracker.Kind())
}

func TestReadTracker_Wrap(t *testing.T) {
	tracker := NewReadTracker()
	seen := make(map[string]ReadKind)
	fsys := tracker.Wrap(kindFS{MapFS: fstest.MapFS{
		"dir/file": &fstest.MapFile{Data: []byte("data")},
	}, tracker: tracker, seen: seen})

	_, err := fs.Stat(fsys, "dir/file")
	require.NoError(t, err)
	entries, err := fs.ReadDir(fsys, "dir")
	require.NoError(t, err)
	_, err = entries[0].Info()
	require.NoError(t, err)

	f, err := fsys.Open("dir/file")
	require.NoError(t, err)
	_, err = f.Stat()
	require.NoError(t, err)
	_, err = io.ReadAll(f)
	require.NoError(t, err)
	readerAt, ok := f.(io.ReaderAt)
	require.True(t, ok, "io.ReaderAt is kept")
	_, err = readerAt.ReadAt(make([]byte, 1), 0)
	require.NoError(t, err)

	dir, err := fsys.Open("dir")
	require.NoError(t, err)
	dirFile, ok := dir.(fs.ReadDirFile)
	require.True(t, ok, "fs.ReadDirFile is kept")
	entries, err = dirFile.ReadDir(-1)
	require.NoError(t, err)
	_, err = entries[0].Info()
	require.NoError(t, err)

	assert.Equal(t, map[string]ReadKind{
		"Stat":      ReadMetadata,
		"ReadDir":   ReadMetadata,
		"Info":      ReadMetadata,
		"Open":      ReadMetadata,
		"File.Stat": ReadMetadata,
		"Read":      ReadBody,
		"ReadAt":    ReadBody,
		"ReadDirN":  ReadMetadata,
	}, seen)
	assert.Equal(t, ReadOther, tracker.Kind(), "nothing is left in progress")
}

func TestReadTracker_WrapNil(t *testing.T) {
	fsys := fstest.MapFS{}
	var tracker *ReadTracker
	assert.Equal(t, fs.FS(fsys), tracker.Wrap(fsys))
}

// TestReadTracker_disk reads the disks as walker.VM does and checks the kind of
// each read of the disk.
func TestReadTracker_disk(t *testing.T) {
	for _, fsType := range []string{"ext4", "xfs"} {
		t.Run(fsType, func(t *testing.T) {
			disk := loadDisk(t, fsType)

			tracker := NewReadTracker()
			recorder := &kindRecorder{r: disk, tracker: tracker, phase: ReadOther, counts: make(map[ReadKind]int)}
			fsys, clean, err := New(*io.NewSectionReader(recorder, 0, diskSize))
			require.NoError(t, err)
			defer clean()

			recorder.phase = ReadMetadata
			walk(t, tracker.Wrap(fsys), func(f fs.File) {
				recorder.phase = ReadBody
				defer func() { recorder.phase = ReadMetadata }()
				_, err := io.Copy(io.Discard, f)
				require.NoError(t, err)
			})

			assert.Positive(t, recorder.counts[ReadMetadata])
			assert.Positive(t, recorder.counts[ReadBody])
			assert.Zero(t, recorder.counts[ReadMixed])
			assert.Empty(t, recorder.mismatches)
		})
	}
}

// TestReadTracker_sameReads checks that wrapping changes neither what is read
// from the disk nor in what order.
func TestReadTracker_sameReads(t *testing.T) {
	for _, fsType := range []string{"ext4", "xfs"} {
		t.Run(fsType, func(t *testing.T) {
			disk := loadDisk(t, fsType)
			var reads [2][]int64
			for i, wrap := range []bool{false, true} {
				recorder := &offsetRecorder{r: disk}
				fsys, clean, err := New(*io.NewSectionReader(recorder, 0, diskSize))
				require.NoError(t, err)
				if wrap {
					fsys = NewReadTracker().Wrap(fsys)
				}
				walk(t, fsys, func(f fs.File) {
					_, err := io.Copy(io.Discard, f)
					require.NoError(t, err)
				})
				clean()
				reads[i] = recorder.offsets
			}
			assert.NotEmpty(t, reads[0])
			assert.Equal(t, reads[0], reads[1])
		})
	}
}

// walk walks the small directory of a disk and reads the files other than .so,
// as the analyzers read only some of the files.
func walk(t *testing.T, fsys fs.FS, read func(fs.File)) {
	err := fs.WalkDir(fsys, "/", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path != "/" && !strings.HasPrefix(path, "/small") {
			return fs.SkipDir
		}
		fi, err := d.Info()
		if err != nil || !fi.Mode().IsRegular() || strings.HasSuffix(path, ".so") {
			return err
		}
		f, err := fsys.Open(strings.TrimPrefix(path, "/"))
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err = f.Stat(); err != nil {
			return err
		}
		read(f)
		return nil
	})
	require.NoError(t, err)
}

// kindFS records the kind in progress during each operation of the library.
type kindFS struct {
	fstest.MapFS
	tracker *ReadTracker
	seen    map[string]ReadKind
}

func (k kindFS) Open(name string) (fs.File, error) {
	k.seen["Open"] = k.tracker.Kind()
	f, err := k.MapFS.Open(name)
	if err != nil {
		return nil, err
	}
	if dir, ok := f.(fs.ReadDirFile); ok {
		return kindDir{kindFile{f, k}, dir}, nil
	}
	return kindReaderAt{kindFile{f, k}}, nil
}

func (k kindFS) ReadDir(name string) ([]fs.DirEntry, error) {
	k.seen["ReadDir"] = k.tracker.Kind()
	entries, err := k.MapFS.ReadDir(name)
	return k.entries(entries), err
}

func (k kindFS) Stat(name string) (fs.FileInfo, error) {
	k.seen["Stat"] = k.tracker.Kind()
	return k.MapFS.Stat(name)
}

func (k kindFS) entries(entries []fs.DirEntry) []fs.DirEntry {
	for i, e := range entries {
		entries[i] = kindEntry{e, k}
	}
	return entries
}

type kindFile struct {
	fs.File
	k kindFS
}

func (f kindFile) Read(p []byte) (int, error) {
	f.k.seen["Read"] = f.k.tracker.Kind()
	return f.File.Read(p)
}

func (f kindFile) Stat() (fs.FileInfo, error) {
	f.k.seen["File.Stat"] = f.k.tracker.Kind()
	return f.File.Stat()
}

type kindReaderAt struct{ kindFile }

func (f kindReaderAt) ReadAt(p []byte, off int64) (int, error) {
	f.k.seen["ReadAt"] = f.k.tracker.Kind()
	return f.File.(io.ReaderAt).ReadAt(p, off)
}

type kindDir struct {
	kindFile
	dir fs.ReadDirFile
}

func (d kindDir) ReadDir(n int) ([]fs.DirEntry, error) {
	d.k.seen["ReadDirN"] = d.k.tracker.Kind()
	entries, err := d.dir.ReadDir(n)
	return d.k.entries(entries), err
}

type kindEntry struct {
	fs.DirEntry
	k kindFS
}

func (e kindEntry) Info() (fs.FileInfo, error) {
	e.k.seen["Info"] = e.k.tracker.Kind()
	return e.DirEntry.Info()
}

// kindRecorder checks each read of the disk against the phase the test is in.
type kindRecorder struct {
	r          io.ReaderAt
	tracker    *ReadTracker
	phase      ReadKind
	counts     map[ReadKind]int
	mismatches []string
}

func (r *kindRecorder) ReadAt(p []byte, off int64) (int, error) {
	kind := r.tracker.Kind()
	r.counts[kind]++
	if kind != r.phase {
		r.mismatches = append(r.mismatches, fmt.Sprintf("%s at %d while reading %s", kind, off, r.phase))
	}
	return r.r.ReadAt(p, off)
}

type offsetRecorder struct {
	r       io.ReaderAt
	offsets []int64
}

func (r *offsetRecorder) ReadAt(p []byte, off int64) (int, error) {
	r.offsets = append(r.offsets, off, int64(len(p)))
	return r.r.ReadAt(p, off)
}

// sparseDisk holds the 4 KB blocks that are not zero.
type sparseDisk map[int64][]byte

func loadDisk(t *testing.T, fsType string) io.ReaderAt {
	f, err := os.Open(filepath.Join("testdata", fsType+".sparse.gz"))
	require.NoError(t, err)
	defer f.Close()
	r, err := gzip.NewReader(f)
	require.NoError(t, err)

	disk := make(sparseDisk)
	for {
		record := make([]byte, 8+4096)
		if _, err = io.ReadFull(r, record); errors.Is(err, io.EOF) {
			return disk
		}
		require.NoError(t, err)
		disk[int64(binary.BigEndian.Uint64(record))] = record[8:]
	}
}

func (d sparseDisk) ReadAt(p []byte, off int64) (int, error) {
	clear(p)
	for n := 0; n < len(p); {
		pos := off + int64(n)
		if block, ok := d[pos/4096]; ok {
			copy(p[n:], block[pos%4096:])
		}
		n += 4096 - int(pos%4096)
	}
	return len(p), nil
}
