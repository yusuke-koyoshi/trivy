package vm

import (
	"context"
	"errors"
	"time"

	awsmiddleware "github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/ebs"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/middleware"

	"github.com/aquasecurity/trivy/pkg/log"
)

const opGetSnapshotBlock = "GetSnapshotBlock"

type ebsAPIStats struct {
	*apiStats
}

func newEBSAPIStats(logger *log.Logger) *ebsAPIStats {
	return &ebsAPIStats{newAPIStats(logger, "EBS", opGetSnapshotBlock)}
}

// apiOption counts the fetched blocks before the Retry middleware, once per
// call, and the attempts after it, which sees every attempt.
func (s *ebsAPIStats) apiOption(stack *middleware.Stack) error {
	if err := stack.Initialize.Add(middleware.InitializeMiddlewareFunc("TrivyEBSBlockStats",
		func(ctx context.Context, in middleware.InitializeInput, next middleware.InitializeHandler) (middleware.InitializeOutput, middleware.Metadata, error) {
			out, md, err := next.HandleInitialize(ctx, in)
			if input, ok := in.Parameters.(*ebs.GetSnapshotBlockInput); ok && err == nil && input.BlockIndex != nil {
				s.recordFetch(int64(*input.BlockIndex))
			}
			return out, md, err
		}), middleware.After); err != nil {
		return err
	}
	return stack.Finalize.Insert(middleware.FinalizeMiddlewareFunc("TrivyEBSAPIStats",
		func(ctx context.Context, in middleware.FinalizeInput, next middleware.FinalizeHandler) (middleware.FinalizeOutput, middleware.Metadata, error) {
			sec := time.Now().Unix()
			out, md, err := next.HandleFinalize(ctx, in)
			// Use the codes the SDK retries as throttles, so that every throttle
			// absorbed by a retry is counted.
			throttled := false
			if apiErr, ok := errors.AsType[smithy.APIError](err); ok {
				_, throttled = retry.DefaultThrottleErrorCodes[apiErr.ErrorCode()]
			}
			s.record(awsmiddleware.GetOperationName(ctx), sec, throttled)
			return out, md, err
		}), "Retry", middleware.After)
}
