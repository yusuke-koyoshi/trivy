package vm

import (
	"maps"
	"slices"
	"sync"

	"github.com/samber/lo"

	"github.com/aquasecurity/trivy/pkg/fanal/vm/filesystem"
	"github.com/aquasecurity/trivy/pkg/log"
)

// apiStats counts every attempt of the cloud API calls a scan makes, including
// the ones the SDK retries. Throttles absorbed by the SDK retries never reach
// Trivy as errors, so this is the only place they become visible.
type apiStats struct {
	logger *log.Logger
	// service names the API in the log messages, such as "EBS".
	service string
	// rateOp is the operation that reads the disk blocks. Its attempts per
	// second are what a throttling limit applies to.
	rateOp string

	mu        sync.Mutex
	attempts  map[string]int64
	throttles map[string]int64
	// reportServerErrors is off for the services that do not count server
	// errors, which keeps their summary unchanged.
	reportServerErrors bool
	serverErrors       map[string]int64
	// rateOp attempts by the Unix second they started in. Attempts finish out
	// of order, so a single running counter would undercount.
	perSec    map[int64]int64
	maxPerSec int64

	// fetches excludes the SDK retries, but includes prefetches and the
	// fetches the readers repeat after a broken body: go-ebs-file fetches the
	// block again and azblob resumes the range. fetches minus distinct blocks,
	// and the refetches, are the blocks read again for any of these reasons.
	fetches int64
	blocks  blockSet

	// reads tells what the filesystem was reading at each fetch. Without it,
	// the fetches are not broken down.
	reads         readKinds
	kindFetches   map[filesystem.ReadKind]int64
	kindRefetches map[filesystem.ReadKind]int64
}

type readKinds interface {
	Kind() filesystem.ReadKind
}

// readKindOrder is the order of the keys in the summary.
var readKindOrder = []filesystem.ReadKind{
	filesystem.ReadMetadata, filesystem.ReadBody, filesystem.ReadMixed, filesystem.ReadOther,
}

// trackReads breaks the fetches down by reads, which may be nil.
func (s *apiStats) trackReads(reads *filesystem.ReadTracker) {
	if reads != nil {
		s.reads = reads
	}
}

func newAPIStats(logger *log.Logger, service, rateOp string) *apiStats {
	return &apiStats{
		logger:        logger,
		service:       service,
		rateOp:        rateOp,
		attempts:      make(map[string]int64),
		throttles:     make(map[string]int64),
		serverErrors:  make(map[string]int64),
		perSec:        make(map[int64]int64),
		kindFetches:   make(map[filesystem.ReadKind]int64),
		kindRefetches: make(map[filesystem.ReadKind]int64),
	}
}

// record counts an attempt and warns on the first throttle of each operation.
// attrs describe the response in that warning.
func (s *apiStats) record(op string, sec int64, throttled bool, attrs ...any) {
	s.mu.Lock()
	s.attempts[op]++
	if op == s.rateOp {
		s.perSec[sec]++
		s.maxPerSec = max(s.maxPerSec, s.perSec[sec])
	}
	var firstThrottle bool
	if throttled {
		s.throttles[op]++
		firstThrottle = s.throttles[op] == 1
	}
	s.mu.Unlock()

	if firstThrottle {
		s.logger.Warn(s.service+" API request throttled", append([]any{log.String("operation", op)}, attrs...)...)
	}
}

// recordServerError counts a server error of an attempt already passed to
// record, and warns on the first one of each operation.
func (s *apiStats) recordServerError(op string, attrs ...any) {
	s.mu.Lock()
	s.serverErrors[op]++
	first := s.serverErrors[op] == 1
	s.mu.Unlock()

	if first {
		s.logger.Warn(s.service+" API server error", append([]any{log.String("operation", op)}, attrs...)...)
	}
}

// logSummary logs the counts once per scan. It logs nothing without attempts.
func (s *apiStats) logSummary() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.attempts) == 0 {
		return
	}

	var attrs []any
	for _, op := range slices.Sorted(maps.Keys(s.attempts)) {
		key := lo.SnakeCase(op)
		attrs = append(attrs,
			log.Int64(key+"_attempts", s.attempts[op]),
			log.Int64(key+"_throttles", s.throttles[op]),
		)
		if s.reportServerErrors {
			attrs = append(attrs, log.Int64(key+"_server_errors", s.serverErrors[op]))
		}
		if op == s.rateOp {
			attrs = append(attrs, log.Int64(key+"_max_attempts_per_second", s.maxPerSec))
		}
	}
	// Appended last, so that the keys already aggregated keep their place.
	// Logged even at zero, so that a read path left uncounted shows up.
	if s.attempts[s.rateOp] > 0 {
		key := lo.SnakeCase(s.rateOp)
		attrs = append(attrs,
			log.Int64(key+"_fetches", s.fetches),
			log.Int64(key+"_distinct_blocks", s.blocks.n),
		)
		if s.reads != nil {
			for _, kind := range readKindOrder {
				attrs = append(attrs, log.Int64(key+"_"+kind.String()+"_fetches", s.kindFetches[kind]))
			}
			for _, kind := range readKindOrder {
				attrs = append(attrs, log.Int64(key+"_"+kind.String()+"_refetches", s.kindRefetches[kind]))
			}
		}
	}
	s.logger.Info(s.service+" API usage", attrs...)
}

func (s *apiStats) recordFetch(block int64) {
	kind := filesystem.ReadOther
	if s.reads != nil {
		kind = s.reads.Kind()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.fetches++
	s.kindFetches[kind]++
	if !s.blocks.add(block) {
		s.kindRefetches[kind]++
	}
}

// blockSet is a bitmap, which takes 256 KiB for the 2 Mi blocks of a 1 TiB
// EBS volume.
type blockSet struct {
	words []uint64
	n     int64
}

// add reports whether block is new. A negative block is not added and is
// reported as new, so that it is not taken for a refetch.
func (b *blockSet) add(block int64) bool {
	if block < 0 {
		return true
	}
	w, bit := block/64, uint64(1)<<(block%64)
	if w >= int64(len(b.words)) {
		b.words = append(b.words, make([]uint64, w+1-int64(len(b.words)))...)
	}
	if b.words[w]&bit != 0 {
		return false
	}
	b.words[w] |= bit
	b.n++
	return true
}
