package vm

import (
	"os"
	"runtime"
	"sync"

	"github.com/docker/go-units"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/hashicorp/golang-lru/v2/simplelru"
	ebsfile "github.com/masahiro331/go-ebs-file"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/log"
	xos "github.com/aquasecurity/trivy/pkg/x/os"
)

const ebsBlockSize = 512 << 10

// diskCacheSupported is false on Windows, where an open file cannot be removed
// and the blocks would be left behind if the process ended without closing it.
const diskCacheSupported = runtime.GOOS != "windows"

// Read from the environment instead of a flag, so that the setting needs no
// code outside this package.
const ebsDiskCacheSizeEnv = "TRIVY_EBS_DISK_CACHE_SIZE"

// ebsDiskCacheSizeFromEnv returns 0, which keeps the blocks in memory only,
// unless the variable is set, because the temporary directory of a container
// may have little space.
func ebsDiskCacheSizeFromEnv() (int64, error) {
	value := os.Getenv(ebsDiskCacheSizeEnv)
	if value == "" {
		return 0, nil
	}
	size, err := units.RAMInBytes(value)
	if err != nil {
		return 0, xerrors.Errorf("invalid %s %q: %w", ebsDiskCacheSizeEnv, value, err)
	}
	if size != 0 && size < ebsBlockSize {
		return 0, xerrors.Errorf("%s must be 0 or at least %s, the size of an EBS block: %s", ebsDiskCacheSizeEnv, units.BytesSize(ebsBlockSize), value)
	}
	return size, nil
}

type diskSlot struct {
	index int64
	size  int
}

// ebsDiskCache keeps the EBS blocks in memory and, up to limit bytes, in a
// temporary file, so that a block dropped from memory is read from the file
// instead of calling GetSnapshotBlock again.
type ebsDiskCache struct {
	mu     sync.Mutex
	logger *log.Logger
	mem    *lru.Cache[string, []byte]
	limit  int64

	file     *os.File
	slots    *simplelru.LRU[string, diskSlot]
	maxSlots int64
	next     int64
	disabled bool

	hits      int
	stores    int
	evictions int
}

var _ ebsfile.Cache[string, []byte] = (*ebsDiskCache)(nil)

func newEBSDiskCache(memBlocks int, limit int64, logger *log.Logger) (*ebsDiskCache, error) {
	mem, err := lru.New[string, []byte](memBlocks)
	if err != nil {
		return nil, xerrors.Errorf("lru cache error: %w", err)
	}
	maxSlots := int(limit / ebsBlockSize)
	if maxSlots < 1 {
		return nil, xerrors.Errorf("disk cache size %d is smaller than an EBS block", limit)
	}
	slots, err := simplelru.NewLRU[string, diskSlot](maxSlots, nil)
	if err != nil {
		return nil, xerrors.Errorf("lru cache error: %w", err)
	}
	return &ebsDiskCache{
		logger:   logger,
		mem:      mem,
		limit:    limit,
		slots:    slots,
		maxSlots: int64(maxSlots),
	}, nil
}

func (c *ebsDiskCache) Get(key string) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if buf, ok := c.mem.Get(key); ok {
		return buf, true
	}
	if c.disabled {
		return nil, false
	}
	s, ok := c.slots.Get(key)
	if !ok {
		return nil, false
	}
	buf := make([]byte, s.size)
	if _, err := c.file.ReadAt(buf, s.index*ebsBlockSize); err != nil {
		c.disable(err)
		return nil, false
	}
	c.hits++
	// Back in memory, because a block is usually read many times in a row.
	c.mem.Add(key, buf)
	return buf, true
}

func (c *ebsDiskCache) Add(key string, value []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	evicted := c.mem.Add(key, value)
	c.store(key, value)
	return evicted
}

func (c *ebsDiskCache) store(key string, value []byte) {
	if c.disabled || len(value) > ebsBlockSize || c.slots.Contains(key) {
		return
	}
	if c.file == nil {
		if err := c.open(); err != nil {
			c.disable(err)
			return
		}
	}
	index := c.next
	if c.next < c.maxSlots {
		c.next++
	} else {
		_, s, _ := c.slots.RemoveOldest()
		index = s.index
		c.evictions++
	}
	if _, err := c.file.WriteAt(value, index*ebsBlockSize); err != nil {
		c.disable(err)
		return
	}
	// Indexed only once written, so that Get never returns a partial block.
	c.slots.Add(key, diskSlot{index: index, size: len(value)})
	c.stores++
}

func (c *ebsDiskCache) open() error {
	f, err := xos.CreateTemp("", "ebs-blocks-")
	if err != nil {
		return xerrors.Errorf("failed to create a temporary file: %w", err)
	}
	// Removed at once, so that the file goes with the process however it ends.
	if err := os.Remove(f.Name()); err != nil {
		f.Close()
		return xerrors.Errorf("failed to remove a temporary file: %w", err)
	}
	c.file = f
	return nil
}

// Closing the removed file frees its space, so that a full disk leaves room
// for the other temporary files of the scan.
func (c *ebsDiskCache) disable(err error) {
	c.logger.Warn("The EBS disk cache is disabled, and the blocks are cached in memory only", log.Err(err))
	c.disabled = true
	c.slots.Purge()
	if c.file != nil {
		c.file.Close()
		c.file = nil
	}
}

// The cache keeps working in memory after Close, so that a read still in
// flight does not create another file that nobody closes.
func (c *ebsDiskCache) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.file != nil {
		c.file.Close()
		c.file = nil
	}
	disabled := c.disabled
	c.disabled = true
	c.slots.Purge()
	c.logger.Info("EBS disk cache usage",
		log.Int("disk_cache_hits", c.hits),
		log.Int("disk_cache_stores", c.stores),
		log.Int("disk_cache_evictions", c.evictions),
		log.Int64("disk_cache_bytes", c.next*ebsBlockSize),
		log.Int64("disk_cache_limit", c.limit),
		log.Bool("disk_cache_disabled", disabled))
}
