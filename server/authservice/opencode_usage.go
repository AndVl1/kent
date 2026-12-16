package authservice

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"

	authpb "core/shared/protoapi/gen/kent/api/auth"
	"core/shared/textutil"

	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	statusUserAgent          = "kent/dev"
	openCodeGoUsageURL       = "https://opencode.ai/zen/go/v1/usage"
	openCodeGoRollingSeconds = 5 * 60 * 60
	openCodeGoWeeklySeconds  = 7 * 24 * 60 * 60
	openCodeGoMonthlySeconds = 30 * 24 * 60 * 60
)

type openCodeGoUsagePayload struct {
	Usage *openCodeGoUsageWindows `json:"usage"`
}

type openCodeGoUsageWindows struct {
	Rolling *openCodeGoUsageWindow `json:"rolling"`
	Weekly  *openCodeGoUsageWindow `json:"weekly"`
	Monthly *openCodeGoUsageWindow `json:"monthly"`
}

type openCodeGoUsageWindow struct {
	Status   *string  `json:"status"`
	Percent  *float64 `json:"percent"`
	ResetsAt *string  `json:"resetsAt"`
}

func openCodeGoSubscriptionFacts(
	ctx context.Context,
	snapshot connectionSnapshot,
	resolveAPIKey statusAPIKeyResolver,
) *authpb.SubscriptionFacts {
	definition := snapshot.connection.Definition
	if definition.EnvironmentVariable == nil {
		return openCodeGoUsageFailure(errors.New("OpenCode Go usage requires an environment variable on the connection"))
	}
	apiKey, err := resolveAPIKey(snapshot.connection.ID, *definition.EnvironmentVariable)
	if err != nil {
		return openCodeGoUsageFailure(err)
	}
	payload, err := fetchOpenCodeGoUsage(ctx, apiKey)
	if err != nil {
		return openCodeGoUsageFailure(err)
	}
	windows, err := openCodeGoUsageWindowFacts(payload)
	if err != nil {
		return openCodeGoUsageFailure(err)
	}
	return &authpb.SubscriptionFacts{
		Applicable:  true,
		Windows:     windows,
		QuotaSource: textutil.Value(authpb.SubscriptionQuotaSource_SUBSCRIPTION_QUOTA_SOURCE_OPENCODE_GO),
	}
}

func openCodeGoUsageFailure(err error) *authpb.SubscriptionFacts {
	return &authpb.SubscriptionFacts{
		Applicable:  true,
		Failure:     authStatusFailure(err),
		QuotaSource: textutil.Value(authpb.SubscriptionQuotaSource_SUBSCRIPTION_QUOTA_SOURCE_OPENCODE_GO),
	}
}

func fetchOpenCodeGoUsage(ctx context.Context, apiKey string) (openCodeGoUsagePayload, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, openCodeGoUsageURL, nil)
	if err != nil {
		return openCodeGoUsagePayload{}, err
	}
	request.Header.Set("Authorization", "Bearer "+apiKey)
	request.Header.Set("User-Agent", statusUserAgent)
	return fetchStatusPayload[openCodeGoUsagePayload](request, "OpenCode Go usage")
}

func openCodeGoUsageWindowFacts(payload openCodeGoUsagePayload) ([]*authpb.SubscriptionWindowFacts, error) {
	if payload.Usage == nil {
		return nil, errors.New("OpenCode Go usage response is missing usage windows")
	}
	windows := make([]*authpb.SubscriptionWindowFacts, 0, 3)
	for _, spec := range []struct {
		name           string
		window         *openCodeGoUsageWindow
		duration       uint32
		validateStatus bool
	}{
		{name: "rolling", window: payload.Usage.Rolling, duration: openCodeGoRollingSeconds, validateStatus: true},
		{name: "weekly", window: payload.Usage.Weekly, duration: openCodeGoWeeklySeconds},
		{name: "monthly", window: payload.Usage.Monthly, duration: openCodeGoMonthlySeconds},
	} {
		if spec.window == nil {
			return nil, fmt.Errorf("OpenCode Go usage response is missing the %s window", spec.name)
		}
		if spec.validateStatus && spec.window.Status != nil && *spec.window.Status != "ok" {
			return nil, fmt.Errorf("OpenCode Go usage %s status is %q, want ok", spec.name, *spec.window.Status)
		}
		if spec.window.Percent == nil {
			return nil, fmt.Errorf("OpenCode Go usage %s window is missing percent", spec.name)
		}
		percent := *spec.window.Percent
		if math.IsNaN(percent) || math.IsInf(percent, 0) || percent < 0 || percent > 100 {
			return nil, fmt.Errorf("OpenCode Go usage %s percent is outside 0–100: %v", spec.name, percent)
		}
		if spec.window.ResetsAt == nil {
			return nil, fmt.Errorf("OpenCode Go usage %s window is missing resetsAt", spec.name)
		}
		resetAt, err := time.Parse(time.RFC3339, strings.TrimSpace(*spec.window.ResetsAt))
		if err != nil || resetAt.IsZero() {
			return nil, fmt.Errorf("OpenCode Go usage %s resetsAt is invalid: %q", spec.name, *spec.window.ResetsAt)
		}
		timestamp := timestamppb.New(resetAt.UTC())
		if err := timestamp.CheckValid(); err != nil {
			return nil, fmt.Errorf("OpenCode Go usage %s resetsAt is invalid: %w", spec.name, err)
		}
		windows = append(windows, &authpb.SubscriptionWindowFacts{
			Bucket:          authpb.SubscriptionWindowBucket_SUBSCRIPTION_WINDOW_BUCKET_DEFAULT,
			DurationSeconds: spec.duration,
			UsedPercent:     percent,
			ResetAt:         timestamp,
		})
	}
	return windows, nil
}
