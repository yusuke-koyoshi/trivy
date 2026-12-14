package vm

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	azurediskfile "github.com/yusuke-koyoshi/go-azure-managed-disks-file"

	"github.com/aquasecurity/trivy/pkg/log"
)

const (
	opGetBlob           = "GetBlob"
	opGetBlobProperties = "GetBlobProperties"
	opGetPageRanges     = "GetPageRanges"
	// opPollOperation is the ARM polling of a grant or a revocation, which
	// carries no API name.
	opPollOperation = "PollOperation"
)

// azureAPIStats counts the attempts of the ARM and blob requests of a scan.
// It is passed as a per-retry policy, so it sees every attempt.
type azureAPIStats struct {
	*apiStats
	blockSize int64
}

// newAzureAPIStats takes the BlockSize given to the reader, which uses
// azurediskfile.DefaultBlockSize when it is not positive.
func newAzureAPIStats(logger *log.Logger, blockSize int64) *azureAPIStats {
	s := newAPIStats(logger, "Azure", opGetBlob)
	s.reportServerErrors = true
	if blockSize <= 0 {
		blockSize = azurediskfile.DefaultBlockSize
	}
	return &azureAPIStats{apiStats: s, blockSize: blockSize}
}

func (s *azureAPIStats) Do(req *policy.Request) (*http.Response, error) {
	sec := time.Now().Unix()
	resp, err := req.Next()
	op := azureOperationName(req.Raw())
	if resp == nil {
		s.record(op, sec, false)
		return resp, err
	}

	code := resp.Header.Get("x-ms-error-code")
	attrs := []any{log.Int("status", resp.StatusCode)}
	if code != "" {
		attrs = append(attrs, log.String("error_code", code))
	}
	// Only the responses that say a limit was hit, so that an outage is not
	// taken for throttling: 429 from ARM and ServerBusy from blob storage.
	throttled := resp.StatusCode == http.StatusTooManyRequests || code == "ServerBusy"
	s.record(op, sec, throttled, attrs...)
	if !throttled && resp.StatusCode >= http.StatusInternalServerError {
		s.recordServerError(op, attrs...)
	}
	// Only the last attempt of a call succeeds, so retries are not counted.
	if op == opGetBlob && resp.StatusCode/100 == 2 {
		if start, ok := rangeStart(blobRange(req.Raw().Header)); ok {
			s.recordFetch(start / s.blockSize)
		}
	}
	return resp, err
}

// blobRange matches the key of x-ms-range ignoring case, because azblob sets
// it in lower case without canonicalizing it, so Header.Get does not find it.
func blobRange(header http.Header) string {
	for key, values := range header {
		if strings.EqualFold(key, "x-ms-range") && len(values) > 0 {
			return values[0]
		}
	}
	return header.Get("Range")
}

func rangeStart(header string) (int64, bool) {
	spec, ok := strings.CutPrefix(header, "bytes=")
	if !ok {
		return 0, false
	}
	start, _, _ := strings.Cut(spec, "-")
	n, err := strconv.ParseInt(start, 10, 64)
	return n, err == nil
}

// azureOperationName falls back to the method and query for the blob
// requests, which carry no API name.
func azureOperationName(req *http.Request) string {
	if name, ok := req.Context().Value(runtime.CtxAPINameKey{}).(string); ok {
		// For example, "SnapshotsClient.BeginGrantAccess" becomes "GrantAccess".
		name = strings.TrimPrefix(name[strings.LastIndex(name, ".")+1:], "Begin")
		if name == "Get" {
			return "GetSnapshot"
		}
		return name
	}
	query := req.URL.Query()
	switch {
	case query.Has("api-version"):
		return opPollOperation
	case req.Method == http.MethodHead:
		return opGetBlobProperties
	case query.Get("comp") == "pagelist":
		return opGetPageRanges
	default:
		return opGetBlob
	}
}
