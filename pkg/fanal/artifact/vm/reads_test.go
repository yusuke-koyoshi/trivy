package vm

import (
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/ratelimit"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/ebs"
	"github.com/aws/smithy-go/middleware"
	lru "github.com/hashicorp/golang-lru/v2"
	ebsfile "github.com/masahiro331/go-ebs-file"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	azurediskfile "github.com/yusuke-koyoshi/go-azure-managed-disks-file"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/vm/filesystem"
	"github.com/aquasecurity/trivy/pkg/fanal/walker"
	"github.com/aquasecurity/trivy/pkg/log"
)

type fakeReadKinds struct{ kind filesystem.ReadKind }

func (f *fakeReadKinds) Kind() filesystem.ReadKind { return f.kind }

func TestAPIStats_readKinds(t *testing.T) {
	var buf bytes.Buffer
	stats := newEBSAPIStats(log.New(log.NewHandler(&buf, nil)))
	kinds := &fakeReadKinds{}
	stats.reads = kinds
	stats.record(opGetSnapshotBlock, 1, false)

	for _, fetch := range []struct {
		kind  filesystem.ReadKind
		block int64
	}{
		{filesystem.ReadMetadata, 0},
		{filesystem.ReadMetadata, 0},
		{filesystem.ReadBody, 1},
		{filesystem.ReadBody, 0},
		{filesystem.ReadMixed, 2},
		{filesystem.ReadOther, 3},
		{filesystem.ReadOther, 3},
	} {
		kinds.kind = fetch.kind
		stats.recordFetch(fetch.block)
	}
	stats.logSummary()

	assert.Contains(t, buf.String(), "get_snapshot_block_fetches=7 get_snapshot_block_distinct_blocks=4"+
		" get_snapshot_block_metadata_fetches=2 get_snapshot_block_body_fetches=2 get_snapshot_block_mixed_fetches=1 get_snapshot_block_other_fetches=2"+
		" get_snapshot_block_metadata_refetches=1 get_snapshot_block_body_refetches=1 get_snapshot_block_mixed_refetches=0 get_snapshot_block_other_refetches=1")
	assertKindTotals(t, stats.apiStats)
}

func TestAPIStats_withoutReads(t *testing.T) {
	var buf bytes.Buffer
	stats := newEBSAPIStats(log.New(log.NewHandler(&buf, nil)))
	stats.trackReads(nil)
	stats.record(opGetSnapshotBlock, 1, false)
	stats.recordFetch(0)
	stats.logSummary()

	assert.Contains(t, buf.String(), "get_snapshot_block_fetches=1 get_snapshot_block_distinct_blocks=1\n")
}

// TestReadKinds_EBS walks the test disks through ebsfile, as an EBS scan does.
func TestReadKinds_EBS(t *testing.T) {
	const blockSize = 512 << 10
	for _, fsType := range []string{"ext4", "xfs"} {
		t.Run(fsType, func(t *testing.T) {
			disk := loadPartitionedDisk(t, fsType)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "/blocks") {
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{
						"BlockSize":  blockSize,
						"VolumeSize": (disk.size + 1<<30 - 1) >> 30,
						"Blocks":     disk.ebsBlocks(blockSize),
					})
					return
				}
				index, err := strconv.ParseInt(path.Base(r.URL.Path), 10, 64)
				if err != nil {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				body := make([]byte, blockSize)
				_, _ = disk.ReadAt(body, index*blockSize)
				sum := sha256.Sum256(body)
				w.Header().Set("x-amz-Checksum", base64.StdEncoding.EncodeToString(sum[:]))
				w.Header().Set("x-amz-Checksum-Algorithm", "SHA256")
				w.Header().Set("x-amz-Data-Length", strconv.Itoa(len(body)))
				_, _ = w.Write(body)
			}))
			defer server.Close()

			var buf bytes.Buffer
			stats := newEBSAPIStats(log.New(log.NewHandler(&buf, nil)))
			reads := filesystem.NewReadTracker()
			stats.trackReads(reads)
			client := ebs.New(ebs.Options{
				Region:       "us-east-1",
				BaseEndpoint: aws.String(server.URL),
				Credentials:  aws.AnonymousCredentials{},
				Retryer: retry.NewStandard(func(o *retry.StandardOptions) {
					o.RateLimiter = ratelimit.None
				}),
				APIOptions: []func(*middleware.Stack) error{stats.apiOption},
			})
			cache, err := lru.New[string, []byte](storageEBSCacheSize)
			require.NoError(t, err)
			sr, err := ebsfile.OpenWithOptions("snap-012345", t.Context(), cache, ebsfile.EBS{Client: client}, ebsfile.OpenOptions{
				MaxConcurrentBlocks: maxConcurrentEBSBlocks,
			})
			require.NoError(t, err)

			walkDisk(t, sr, reads)

			assertReadKinds(t, stats.apiStats, &buf, "get_snapshot_block")
		})
	}
}

// TestReadKinds_Azure walks the test disks through azurediskfile, as an Azure
// scan does.
func TestReadKinds_Azure(t *testing.T) {
	for _, fsType := range []string{"ext4", "xfs"} {
		t.Run(fsType, func(t *testing.T) {
			disk := loadPartitionedDisk(t, fsType)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodHead:
					w.Header().Set("Content-Length", strconv.FormatInt(disk.size, 10))
					w.Header().Set("x-ms-blob-type", "PageBlob")
				case r.URL.Query().Get("comp") == "pagelist":
					w.Header().Set("Content-Type", "application/xml")
					fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?><PageList><PageRange><Start>0</Start><End>%d</End></PageRange></PageList>`, disk.size-1)
				default:
					var start, end int64
					if _, err := fmt.Sscanf(r.Header.Get("x-ms-range"), "bytes=%d-%d", &start, &end); err != nil {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					body := make([]byte, end-start+1)
					_, _ = disk.ReadAt(body, start)
					sum := md5.Sum(body)
					w.Header().Set("Content-MD5", base64.StdEncoding.EncodeToString(sum[:]))
					w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, disk.size))
					w.Header().Set("Content-Length", strconv.Itoa(len(body)))
					w.WriteHeader(http.StatusPartialContent)
					_, _ = w.Write(body)
				}
			}))
			defer server.Close()

			var buf bytes.Buffer
			stats := newAzureAPIStats(log.New(log.NewHandler(&buf, nil)), 0)
			reads := filesystem.NewReadTracker()
			stats.trackReads(reads)
			api := azurediskfile.NewSASBlobAPI(server.URL+"/container/disk?sig=x",
				azurediskfile.WithRetryOptions(policy.RetryOptions{RetryDelay: time.Nanosecond, MaxRetryDelay: time.Nanosecond}),
				azurediskfile.WithPerRetryPolicies(stats),
			)
			cache, err := lru.New[string, []byte](storageAzureCacheSize)
			require.NoError(t, err)
			sr, err := azurediskfile.OpenWithOptions(t.Context(), api, cache, azurediskfile.OpenOptions{
				MaxConcurrentBlocks: maxConcurrentAzureBlocks,
				Format:              azurediskfile.FormatVHD,
			})
			require.NoError(t, err)

			walkDisk(t, sr, reads)

			assertReadKinds(t, stats.apiStats, &buf, "get_blob")
		})
	}
}

// walkDisk walks the small directory of a test disk and reads the files other
// than .so, as the analyzers read only some of the files.
func walkDisk(t *testing.T, sr *io.SectionReader, reads *filesystem.ReadTracker) {
	var files int
	err := walker.NewVM().Walk(sr, "/", walker.Option{
		SkipDirs: []string{"large", "scattered"},
		Reads:    reads,
	}, func(filePath string, _ os.FileInfo, opener analyzer.Opener) error {
		if strings.HasSuffix(filePath, ".so") {
			return nil
		}
		f, err := opener()
		if err != nil {
			return err
		}
		defer f.Close()
		files++
		_, err = io.Copy(io.Discard, f)
		return err
	})
	require.NoError(t, err)
	// The walker logs a partition it cannot read and goes on.
	require.Equal(t, 930, files)
}

func assertReadKinds(t *testing.T, stats *apiStats, buf *bytes.Buffer, key string) {
	stats.logSummary()
	t.Log(strings.TrimSpace(buf.String()))

	assert.Positive(t, stats.kindFetches[filesystem.ReadMetadata])
	assert.Positive(t, stats.kindFetches[filesystem.ReadBody])
	assert.Positive(t, stats.kindFetches[filesystem.ReadOther], "the partition table and the superblock")
	assert.Zero(t, stats.kindFetches[filesystem.ReadMixed])
	assertKindTotals(t, stats)
	assert.Contains(t, buf.String(), key+"_metadata_fetches=")
}

func assertKindTotals(t *testing.T, stats *apiStats) {
	var fetches, refetches int64
	for kind := range readKindCount {
		fetches += stats.kindFetches[kind]
		refetches += stats.kindRefetches[kind]
	}
	assert.Equal(t, stats.fetches, fetches)
	assert.Equal(t, stats.fetches-stats.blocks.n, refetches)
}

// partitionOffset is where the filesystem starts, after an MBR.
const partitionOffset = 1 << 20

// partitionedDisk puts a filesystem of pkg/fanal/vm/filesystem/testdata in
// the first partition of an MBR disk, as the walker reads disks.
type partitionedDisk struct {
	mbr    []byte
	blocks map[int64][]byte // the 4 KB blocks of the filesystem that are not zero
	size   int64
}

func loadPartitionedDisk(t *testing.T, fsType string) *partitionedDisk {
	// The size in testdata/generate.sh.
	const fsSize = 8 << 30

	f, err := os.Open(filepath.Join("..", "..", "vm", "filesystem", "testdata", fsType+".sparse.gz"))
	require.NoError(t, err)
	defer f.Close()
	r, err := gzip.NewReader(f)
	require.NoError(t, err)

	mbr := make([]byte, 512)
	binary.LittleEndian.PutUint32(mbr[440:], 0x5452_4956) // disk signature
	entry := mbr[446:462]
	entry[4] = 0x83 // Linux
	binary.LittleEndian.PutUint32(entry[8:], partitionOffset/512)
	binary.LittleEndian.PutUint32(entry[12:], fsSize/512)
	mbr[510], mbr[511] = 0x55, 0xAA

	disk := &partitionedDisk{mbr: mbr, blocks: make(map[int64][]byte), size: partitionOffset + fsSize}
	for {
		record := make([]byte, 8+4096)
		if _, err = io.ReadFull(r, record); errors.Is(err, io.EOF) {
			return disk
		}
		require.NoError(t, err)
		disk.blocks[int64(binary.BigEndian.Uint64(record))] = record[8:]
	}
}

func (d *partitionedDisk) ReadAt(p []byte, off int64) (int, error) {
	clear(p)
	for n := 0; n < len(p); {
		pos := off + int64(n)
		switch {
		case pos < int64(len(d.mbr)):
			n += copy(p[n:], d.mbr[pos:])
		case pos < partitionOffset:
			n += int(min(int64(len(p)-n), partitionOffset-pos))
		default:
			fsPos := pos - partitionOffset
			if block, ok := d.blocks[fsPos/4096]; ok {
				copy(p[n:], block[fsPos%4096:])
			}
			n += 4096 - int(fsPos%4096)
		}
	}
	return len(p), nil
}

// ebsBlocks lists the EBS blocks that are not zero, as ListSnapshotBlocks does.
func (d *partitionedDisk) ebsBlocks(blockSize int64) []map[string]any {
	indexes := []int64{0}
	for block := range d.blocks {
		indexes = append(indexes, (partitionOffset+block*4096)/blockSize)
	}
	slices.Sort(indexes)
	var blocks []map[string]any
	for _, index := range slices.Compact(indexes) {
		blocks = append(blocks, map[string]any{"BlockIndex": index, "BlockToken": fmt.Sprintf("t%d", index)})
	}
	return blocks
}
