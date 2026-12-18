package vm

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/ratelimit"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/ebs"
	lru "github.com/hashicorp/golang-lru/v2"
	ebsfile "github.com/masahiro331/go-ebs-file"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/log"
)

func newTestDiskCache(t *testing.T, memBlocks int, limit int64) (*ebsDiskCache, *bytes.Buffer) {
	t.Helper()
	if !diskCacheSupported {
		t.Skip("the EBS disk cache is not supported on " + runtime.GOOS)
	}
	var buf bytes.Buffer
	c, err := newEBSDiskCache(memBlocks, limit, log.New(log.NewHandler(&buf, nil)))
	require.NoError(t, err)
	t.Cleanup(c.Close)
	return c, &buf
}

func block(b byte) []byte {
	return bytes.Repeat([]byte{b}, 4096)
}

func TestEBSDiskCacheSizeFromEnv(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		want    int64
		wantErr string
	}{
		{
			name: "not set",
			want: 0,
		},
		{
			name:  "binary units",
			value: "1GiB",
			want:  1 << 30,
		},
		{
			name:  "off",
			value: "0",
			want:  0,
		},
		{
			name:  "the size of an EBS block",
			value: "512KiB",
			want:  ebsBlockSize,
		},
		{
			name:    "smaller than an EBS block",
			value:   "511KiB",
			wantErr: "TRIVY_EBS_DISK_CACHE_SIZE must be 0 or at least 512KiB",
		},
		{
			name:    "not a size",
			value:   "large",
			wantErr: `invalid TRIVY_EBS_DISK_CACHE_SIZE "large"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(ebsDiskCacheSizeEnv, tt.value)

			got, err := ebsDiskCacheSizeFromEnv()
			if tt.wantErr != "" {
				assert.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestEBSDiskCache_readsDroppedBlocksFromFile(t *testing.T) {
	c, _ := newTestDiskCache(t, 1, 4*ebsBlockSize)

	c.Add("a", block('a'))
	c.Add("b", block('b')) // drops "a" from memory

	got, ok := c.Get("a")
	require.True(t, ok)
	assert.Equal(t, block('a'), got)
	assert.Equal(t, 1, c.hits)
	assert.Equal(t, 2, c.stores)

	_, ok = c.Get("a")
	require.True(t, ok)
	assert.Equal(t, 1, c.hits, "the block read from the file is kept in memory")
}

func TestEBSDiskCache_limit(t *testing.T) {
	c, _ := newTestDiskCache(t, 1, 2*ebsBlockSize)

	for _, key := range []string{"a", "b", "c"} {
		c.Add(key, block(key[0]))
	}

	assert.Equal(t, int64(2), c.next, "the file holds no more blocks than the limit")
	assert.Equal(t, 1, c.evictions)
	_, ok := c.Get("a")
	assert.False(t, ok, "the block used least recently is evicted")
	got, ok := c.Get("b") // drops "c" from memory
	require.True(t, ok)
	assert.Equal(t, block('b'), got)
	got, ok = c.Get("c")
	require.True(t, ok)
	assert.Equal(t, block('c'), got, "the slot of the evicted block holds the new one")
}

func TestEBSDiskCache_fallsBackToMemory(t *testing.T) {
	tests := []struct {
		name      string
		breakFile func(c *ebsDiskCache)
	}{
		{
			name: "write fails",
			breakFile: func(c *ebsDiskCache) {
				c.file.Close()
				c.Add("c", block('c'))
			},
		},
		{
			name: "read fails",
			breakFile: func(c *ebsDiskCache) {
				c.file.Close()
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, buf := newTestDiskCache(t, 1, 4*ebsBlockSize)
			c.Add("a", block('a'))
			c.Add("b", block('b'))

			tt.breakFile(c)

			_, ok := c.Get("a")
			assert.False(t, ok, "a block that cannot be read is fetched again")
			assert.True(t, c.disabled)
			assert.Equal(t, 1, strings.Count(buf.String(), "The EBS disk cache is disabled"))

			c.Add("d", block('d'))
			got, ok := c.Get("d")
			require.True(t, ok)
			assert.Equal(t, block('d'), got)
		})
	}
}

func TestEBSDiskCache_afterClose(t *testing.T) {
	c, buf := newTestDiskCache(t, 1, 4*ebsBlockSize)
	c.Add("a", block('a'))
	c.Add("b", block('b'))

	c.Close()
	c.Add("c", block('c'))

	assert.Nil(t, c.file, "no file is created after Close")
	_, ok := c.Get("a")
	assert.False(t, ok)
	got, ok := c.Get("c")
	require.True(t, ok)
	assert.Equal(t, block('c'), got)
	assert.NotContains(t, buf.String(), "The EBS disk cache is disabled")
}

func TestEBSDiskCache_skipsLargeValues(t *testing.T) {
	c, _ := newTestDiskCache(t, 1, 4*ebsBlockSize)

	c.Add("a", make([]byte, ebsBlockSize+1))

	assert.Equal(t, 0, c.stores)
	assert.False(t, c.disabled)
}

func TestEBSDiskCache_concurrent(t *testing.T) {
	c, _ := newTestDiskCache(t, 2, 8*ebsBlockSize)

	var wg sync.WaitGroup
	for w := range 8 {
		wg.Go(func() {
			for i := range 100 {
				key := strconv.Itoa((w + i) % 16)
				want := block(byte('a' + (w+i)%16))
				if got, ok := c.Get(key); ok {
					assert.Equal(t, want, got)
					continue
				}
				c.Add(key, want)
			}
		})
	}
	wg.Wait()
}

// The reader asks for every block twice with room for one in memory, so
// without the file the second pass fetches them again.
func TestEBSDiskCache_throughReader(t *testing.T) {
	if !diskCacheSupported {
		t.Skip("the EBS disk cache is not supported on " + runtime.GOOS)
	}
	const blockSize = 4096
	disk := testDisk(4 * blockSize)
	var blockGets atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/blocks") {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"BlockSize":%d,"VolumeSize":1,"Blocks":[{"BlockIndex":0,"BlockToken":"t0"},{"BlockIndex":1,"BlockToken":"t1"},{"BlockIndex":2,"BlockToken":"t2"},{"BlockIndex":3,"BlockToken":"t3"}]}`, blockSize)
			return
		}
		blockGets.Add(1)
		index, err := strconv.Atoi(path.Base(r.URL.Path))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body := disk[index*blockSize : (index+1)*blockSize]
		sum := sha256.Sum256(body)
		w.Header().Set("x-amz-Checksum", base64.StdEncoding.EncodeToString(sum[:]))
		w.Header().Set("x-amz-Checksum-Algorithm", "SHA256")
		w.Header().Set("x-amz-Data-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	}))
	defer server.Close()
	client := ebs.New(ebs.Options{
		Region:       "us-east-1",
		BaseEndpoint: aws.String(server.URL),
		Credentials:  aws.AnonymousCredentials{},
		Retryer: retry.NewStandard(func(o *retry.StandardOptions) {
			o.Backoff = retry.BackoffDelayerFunc(func(int, error) (time.Duration, error) { return 0, nil })
			o.RateLimiter = ratelimit.None
		}),
	})

	memOnly, err := lru.New[string, []byte](1)
	require.NoError(t, err)
	withFile, _ := newTestDiskCache(t, 1, 4*ebsBlockSize)
	tests := []struct {
		name     string
		cache    ebsfile.Cache[string, []byte]
		wantGets int64
	}{
		{name: "memory only", cache: memOnly, wantGets: 8},
		{name: "with the file", cache: withFile, wantGets: 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			blockGets.Store(0)
			r, err := ebsfile.OpenWithOptions("snap-012345", t.Context(), tt.cache, ebsfile.EBS{Client: client}, ebsfile.OpenOptions{})
			require.NoError(t, err)

			for range 2 {
				for i := range 4 {
					got := make([]byte, blockSize)
					_, err := r.ReadAt(got, int64(i*blockSize))
					require.NoError(t, err)
					require.Equal(t, disk[i*blockSize:(i+1)*blockSize], got)
				}
			}

			assert.Equal(t, tt.wantGets, blockGets.Load())
		})
	}
}
