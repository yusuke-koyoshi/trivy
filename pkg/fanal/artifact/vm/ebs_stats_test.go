package vm

import (
	"bytes"
	"compress/gzip"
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
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/ratelimit"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/ebs"
	"github.com/aws/smithy-go/middleware"
	lru "github.com/hashicorp/golang-lru/v2"
	ebsfile "github.com/masahiro331/go-ebs-file"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/vm/filesystem"
	"github.com/aquasecurity/trivy/pkg/fanal/walker"
	"github.com/aquasecurity/trivy/pkg/log"
)

const throttledWarning = "EBS API request throttled"

func TestEBSAPIStats_apiOption(t *testing.T) {
	tests := []struct {
		name          string
		throttles     int64 // number of leading requests the server throttles
		call          func(t *testing.T, client *ebs.Client) error
		wantOp        string
		wantAttempts  int64
		wantThrottles int64
		wantWarnings  int
		wantErr       bool
	}{
		{
			name:          "no throttle",
			throttles:     0,
			call:          listSnapshotBlocks,
			wantOp:        "ListSnapshotBlocks",
			wantAttempts:  1,
			wantThrottles: 0,
			wantWarnings:  0,
		},
		{
			name:          "throttled and then retried successfully",
			throttles:     2,
			call:          listSnapshotBlocks,
			wantOp:        "ListSnapshotBlocks",
			wantAttempts:  3,
			wantThrottles: 2,
			wantWarnings:  1,
		},
		{
			name:          "throttled on every attempt",
			throttles:     100,
			call:          getSnapshotBlock,
			wantOp:        opGetSnapshotBlock,
			wantAttempts:  3,
			wantThrottles: 3,
			wantWarnings:  1,
			wantErr:       true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if requests.Add(1) <= tt.throttles {
					w.Header().Set("X-Amzn-ErrorType", "RequestThrottledException")
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"message":"Rate exceeded"}`))
					return
				}
				_, _ = w.Write([]byte(`{"BlockSize":524288,"Blocks":[]}`))
			}))
			defer server.Close()

			var buf bytes.Buffer
			stats := newEBSAPIStats(log.New(log.NewHandler(&buf, nil)))
			client := ebs.New(ebs.Options{
				Region:       "us-east-1",
				BaseEndpoint: aws.String(server.URL),
				Credentials:  aws.AnonymousCredentials{},
				Retryer: retry.NewStandard(func(o *retry.StandardOptions) {
					o.MaxAttempts = 3
					o.Backoff = retry.BackoffDelayerFunc(func(int, error) (time.Duration, error) { return 0, nil })
					o.RateLimiter = ratelimit.None
				}),
				APIOptions: []func(*middleware.Stack) error{stats.apiOption},
			})

			err := tt.call(t, client)
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}

			assert.Equal(t, tt.wantAttempts, stats.attempts[tt.wantOp])
			assert.Equal(t, tt.wantThrottles, stats.throttles[tt.wantOp])
			assert.Equal(t, tt.wantWarnings, strings.Count(buf.String(), throttledWarning))
		})
	}
}

func listSnapshotBlocks(t *testing.T, client *ebs.Client) error {
	_, err := client.ListSnapshotBlocks(t.Context(), &ebs.ListSnapshotBlocksInput{
		SnapshotId: aws.String("snap-012345"),
	})
	return err
}

func getSnapshotBlock(t *testing.T, client *ebs.Client) error {
	_, err := client.GetSnapshotBlock(t.Context(), &ebs.GetSnapshotBlockInput{
		SnapshotId: aws.String("snap-012345"),
		BlockIndex: aws.Int32(0),
		BlockToken: aws.String("token"),
	})
	return err
}

func TestEBSAPIStats_fetches(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 1 {
			w.Header().Set("X-Amzn-ErrorType", "RequestThrottledException")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}))
	defer server.Close()

	stats := newEBSAPIStats(log.New(log.NewHandler(&bytes.Buffer{}, nil)))
	client := ebs.New(ebs.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(server.URL),
		Credentials:  aws.AnonymousCredentials{},
		Retryer: retry.NewStandard(func(o *retry.StandardOptions) {
			o.Backoff = retry.BackoffDelayerFunc(func(int, error) (time.Duration, error) { return 0, nil })
			o.RateLimiter = ratelimit.None
		}),
		APIOptions: []func(*middleware.Stack) error{stats.apiOption},
	})

	for _, index := range []int32{0, 0, 1} {
		out, err := client.GetSnapshotBlock(t.Context(), &ebs.GetSnapshotBlockInput{
			SnapshotId: aws.String("snap-012345"),
			BlockIndex: aws.Int32(index),
			BlockToken: aws.String("token"),
		})
		require.NoError(t, err)
		out.BlockData.Close()
	}

	assert.Equal(t, int64(4), stats.attempts[opGetSnapshotBlock], "the throttled attempt is retried")
	assert.Equal(t, int64(3), stats.fetches)
	assert.Equal(t, int64(2), stats.blocks.n)
}

func TestEBSAPIStats_fetchesThroughReader(t *testing.T) {
	const block = 4096
	disk := testDisk(2 * block)
	var blockGets atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/blocks") {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"BlockSize":%d,"VolumeSize":1,"Blocks":[{"BlockIndex":0,"BlockToken":"t0"},{"BlockIndex":1,"BlockToken":"t1"}]}`, block)
			return
		}
		if blockGets.Add(1) == 1 {
			w.Header().Set("X-Amzn-ErrorType", "RequestThrottledException")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		index, err := strconv.Atoi(path.Base(r.URL.Path))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body := disk[index*block : (index+1)*block]
		sum := sha256.Sum256(body)
		w.Header().Set("x-amz-Checksum", base64.StdEncoding.EncodeToString(sum[:]))
		w.Header().Set("x-amz-Checksum-Algorithm", "SHA256")
		w.Header().Set("x-amz-Data-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	}))
	defer server.Close()

	var buf bytes.Buffer
	stats := newEBSAPIStats(log.New(log.NewHandler(&buf, nil)))
	client := ebs.New(ebs.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(server.URL),
		Credentials:  aws.AnonymousCredentials{},
		Retryer: retry.NewStandard(func(o *retry.StandardOptions) {
			o.Backoff = retry.BackoffDelayerFunc(func(int, error) (time.Duration, error) { return 0, nil })
			o.RateLimiter = ratelimit.None
		}),
		APIOptions: []func(*middleware.Stack) error{stats.apiOption},
	})
	cache, err := lru.New[string, []byte](1)
	require.NoError(t, err)
	r, err := ebsfile.OpenWithOptions("snap-012345", t.Context(), cache, ebsfile.EBS{Client: client}, ebsfile.OpenOptions{})
	require.NoError(t, err)

	readBlocks(t, r, disk, block)

	assert.Equal(t, int64(4), stats.attempts[opGetSnapshotBlock], "the throttled attempt is retried")
	stats.logSummary()
	assert.Contains(t, buf.String(), "get_snapshot_block_fetches=3 get_snapshot_block_distinct_blocks=2")
}

func TestEBSAPIStats_record(t *testing.T) {
	var buf bytes.Buffer
	stats := newEBSAPIStats(log.New(log.NewHandler(&buf, nil)))

	// An attempt started in second 10 finishes after attempts started in
	// second 11, which must not reset the count of second 11.
	stats.record(opGetSnapshotBlock, 11, false)
	stats.record(opGetSnapshotBlock, 11, false)
	stats.record(opGetSnapshotBlock, 10, false)
	stats.record(opGetSnapshotBlock, 11, true)
	stats.record(opGetSnapshotBlock, 12, true)
	stats.record("ListSnapshotBlocks", 12, true)

	assert.Equal(t, int64(5), stats.attempts[opGetSnapshotBlock])
	assert.Equal(t, int64(2), stats.throttles[opGetSnapshotBlock])
	assert.Equal(t, int64(3), stats.maxPerSec)
	assert.Equal(t, int64(1), stats.attempts["ListSnapshotBlocks"])
	assert.Equal(t, 2, strings.Count(buf.String(), throttledWarning), "one warning per operation")
}

func TestEBSAPIStats_logSummary(t *testing.T) {
	t.Run("with attempts", func(t *testing.T) {
		var buf bytes.Buffer
		stats := newEBSAPIStats(log.New(log.NewHandler(&buf, nil)))
		stats.record(opGetSnapshotBlock, 1, false)
		stats.record(opGetSnapshotBlock, 1, true)
		stats.record("ListSnapshotBlocks", 1, false)
		stats.recordFetch(7)
		stats.recordFetch(7)
		buf.Reset()

		stats.logSummary()

		got := buf.String()
		assert.Contains(t, got, "EBS API usage")
		assert.Contains(t, got, "get_snapshot_block_attempts=2 get_snapshot_block_throttles=1 get_snapshot_block_max_attempts_per_second=2 list_snapshot_blocks_attempts=1 list_snapshot_blocks_throttles=0 get_snapshot_block_fetches=2 get_snapshot_block_distinct_blocks=1")
	})

	t.Run("attempts without fetches", func(t *testing.T) {
		var buf bytes.Buffer
		stats := newEBSAPIStats(log.New(log.NewHandler(&buf, nil)))
		stats.record(opGetSnapshotBlock, 1, true)

		stats.logSummary()

		assert.Contains(t, buf.String(), "get_snapshot_block_max_attempts_per_second=1 get_snapshot_block_fetches=0 get_snapshot_block_distinct_blocks=0")
	})

	t.Run("without attempts", func(t *testing.T) {
		var buf bytes.Buffer
		stats := newEBSAPIStats(log.New(log.NewHandler(&buf, nil)))

		stats.logSummary()

		assert.Empty(t, buf.String())
	})
}

type fakeReadKinds struct{ kind filesystem.ReadKind }

func (f *fakeReadKinds) Kind() filesystem.ReadKind { return f.kind }

func TestEBSAPIStats_readKinds(t *testing.T) {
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

func TestEBSAPIStats_withoutReads(t *testing.T) {
	var buf bytes.Buffer
	stats := newEBSAPIStats(log.New(log.NewHandler(&buf, nil)))
	stats.trackReads(nil)
	stats.record(opGetSnapshotBlock, 1, false)
	stats.recordFetch(0)
	stats.logSummary()

	assert.Contains(t, buf.String(), "get_snapshot_block_fetches=1 get_snapshot_block_distinct_blocks=1\n")
}

// TestEBSAPIStats_readKindsThroughWalker walks the test disks through
// ebsfile, as an EBS scan does.
func TestEBSAPIStats_readKindsThroughWalker(t *testing.T) {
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

// walkDisk walks the small directory of a test disk and reads the files other
// than .so, as the analyzers read only some of the files.
func walkDisk(t *testing.T, sr *io.SectionReader, reads *filesystem.ReadTracker) {
	if runtime.GOOS == "windows" {
		t.Skip("The VM walker opens guest paths joined with backslashes on Windows")
	}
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
	for _, kind := range readKindOrder {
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
	// The partition covers the whole image, which generate.sh makes 8 GiB.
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
