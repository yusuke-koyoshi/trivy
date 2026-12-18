package vm

import (
	"context"
	"io"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/smithy-go/middleware"
	lru "github.com/hashicorp/golang-lru/v2"
	ebsfile "github.com/masahiro331/go-ebs-file"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/cache"
	config "github.com/aquasecurity/trivy/pkg/config/aws"
	"github.com/aquasecurity/trivy/pkg/fanal/artifact"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/fanal/vm/filesystem"
	"github.com/aquasecurity/trivy/pkg/log"
)

// default block size 512 KB
// Max cache memory size 64 MB
const storageEBSCacheSize = 128

const ebsArtifactVersion = 0

// maxConcurrentEBSBlocks caps the GetSnapshotBlock requests in flight per scan.
// With about 90 ms per request, 8 allows up to about 90 requests per second.
const maxConcurrentEBSBlocks = 8

// EBS represents an artifact for AWS EBS snapshots
type EBS struct {
	Storage
	logger     *log.Logger
	snapshotID string
	ebs        ebsfile.EBSAPI
	stats      *ebsAPIStats
	reads      *filesystem.ReadTracker

	diskCacheSize int64
}

func newEBS(snapshotID string, vm Storage, region, endpoint string) (*EBS, error) {
	diskCacheSize, err := ebsDiskCacheSizeFromEnv()
	if err != nil {
		return nil, err
	}

	logger := log.WithPrefix("ebs")
	stats := newEBSAPIStats(logger)
	reads := filesystem.NewReadTracker()
	stats.trackReads(reads)
	options := append(config.MakeAWSOptions(region, endpoint),
		awsconfig.WithAPIOptions([]func(*middleware.Stack) error{stats.apiOption}))

	ebs, err := ebsfile.New(context.TODO(), options...)
	if err != nil {
		return nil, xerrors.Errorf("new ebsfile error: %w", err)
	}

	return &EBS{
		Storage:       vm,
		logger:        logger,
		snapshotID:    snapshotID,
		ebs:           ebs,
		stats:         stats,
		reads:         reads,
		diskCacheSize: diskCacheSize,
	}, nil
}

func (a *EBS) Inspect(ctx context.Context) (artifact.Reference, error) {
	// Deferred before openEBS so that a scan served from the cache still
	// reports the ListSnapshotBlocks calls.
	defer a.stats.logSummary()

	sr, closeCache, err := a.openEBS(ctx)
	if err != nil {
		return artifact.Reference{}, xerrors.Errorf("EBS open error: %w", err)
	}
	defer closeCache()

	cacheKey, err := a.calcCacheKey(a.snapshotID)
	if err != nil {
		return artifact.Reference{}, xerrors.Errorf("cache key calculation error: %w", err)
	}

	if a.hasCache(ctx, cacheKey) {
		return artifact.Reference{
			Name:    a.snapshotID,
			Type:    types.TypeVM,
			ID:      cacheKey, // use a cache key as pseudo artifact ID
			BlobIDs: []string{cacheKey},
		}, nil
	}

	blobInfo, err := a.analyze(ctx, sr, 0, a.reads)
	if err != nil {
		return artifact.Reference{}, xerrors.Errorf("inspection error: %w", err)
	}

	if err = a.cache.PutBlob(ctx, cacheKey, blobInfo); err != nil {
		return artifact.Reference{}, xerrors.Errorf("failed to store blob (%s) in cache: %w", cacheKey, err)
	}

	return artifact.Reference{
		Name:    a.snapshotID,
		Type:    types.TypeVM,
		ID:      cacheKey, // use a cache key as pseudo artifact ID
		BlobIDs: []string{cacheKey},
	}, nil
}

func (a *EBS) openEBS(ctx context.Context) (*io.SectionReader, func(), error) {
	c, closeCache, err := a.newCache()
	if err != nil {
		return nil, nil, err
	}

	r, err := ebsfile.OpenWithOptions(a.snapshotID, ctx, c, a.ebs, ebsfile.OpenOptions{
		MaxConcurrentBlocks: maxConcurrentEBSBlocks,
	})
	if err != nil {
		closeCache()
		return nil, nil, xerrors.Errorf("EBS error: %w", err)
	}
	return r, closeCache, nil
}

func (a *EBS) newCache() (ebsfile.Cache[string, []byte], func(), error) {
	if a.diskCacheSize > 0 && diskCacheSupported {
		c, err := newEBSDiskCache(storageEBSCacheSize, a.diskCacheSize, a.logger)
		if err != nil {
			return nil, nil, xerrors.Errorf("EBS disk cache error: %w", err)
		}
		return c, c.Close, nil
	}
	if a.diskCacheSize > 0 {
		a.logger.Warn("The EBS disk cache is not supported on this platform, and the blocks are cached in memory only")
	}
	c, err := lru.New[string, []byte](storageEBSCacheSize)
	if err != nil {
		return nil, nil, xerrors.Errorf("lru cache error: %w", err)
	}
	return c, func() {}, nil
}

func (a *EBS) Clean(_ artifact.Reference) error {
	return nil
}

func (a *EBS) SetEBS(ebs ebsfile.EBSAPI) {
	a.ebs = ebs
}

func (a *EBS) calcCacheKey(key string) (string, error) {
	s, err := cache.CalcKey(key, ebsArtifactVersion, a.analyzer.AnalyzerVersions(), a.handlerManager.Versions(), a.artifactOption)
	if err != nil {
		return "", xerrors.Errorf("failed to calculate cache key: %w", err)
	}
	return s, nil
}

func (a *EBS) hasCache(ctx context.Context, cacheKey string) bool {
	_, missingCacheKeys, err := a.cache.MissingBlobs(ctx, cacheKey, []string{cacheKey})
	if err != nil {
		a.logger.Debug("Unable to query missing cache", log.Err(err))
		return false
	}

	// Cache exists
	if len(missingCacheKeys) == 0 {
		return true
	}

	a.logger.Debug("Missing virtual machine cache", log.String("key", cacheKey))
	return false
}
