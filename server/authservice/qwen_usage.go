package authservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode"

	"core/server/authmanager"
	"core/shared/config"
	authpb "core/shared/protoapi/gen/kent/api/auth"
	"core/shared/textutil"
)

const (
	qwenCloudAPIURL                       = "https://cli.qwencloud.com/data/v2/api.json"
	qwenCloudProductModelStudioRegional   = "ModelStudioRegional"
	qwenCloudActionGenerateCLIAccessToken = "GenerateCLIAccessToken"
	qwenCloudAPIVersion                   = "2026-02-10"
	qwenCloudAPIRegion                    = "ap-southeast-1"
	qwenCloudCLIAccessTokenOperation      = "Qwen Cloud CLI access token"
)

type qwenAPIEnvelope struct {
	Code            *string         `json:"code"`
	SuccessResponse *bool           `json:"successResponse"`
	Data            json.RawMessage `json:"data"`
}

type qwenCLIAccessTokenData struct {
	CLIAccessToken *string `json:"cliAccessToken"`
}

type qwenCLIAccessTokenRequest struct {
	Product string         `json:"product"`
	Action  string         `json:"action"`
	Version string         `json:"version"`
	Region  string         `json:"region"`
	Params  map[string]any `json:"params"`
}

// qwenUsageCLIAccessToken gates a Qwen Cloud Token Plan usage lookup on the
// stored usage credential and exchanges it for a derived CLI access token.
// Missing or expired credentials return sign-in-required failure facts
// without contacting the provider.
func qwenUsageCLIAccessToken(
	ctx context.Context,
	manager *auth.Manager,
	connectionID config.ConnectionID,
) (string, *authpb.SubscriptionFacts) {
	credential, failure := qwenUsageCredential(ctx, manager, connectionID)
	if failure != nil {
		return "", failure
	}
	token, err := qwenGenerateCLIAccessToken(ctx, credential.AccessToken)
	if err != nil {
		return "", qwenUsageFailure(err)
	}
	return token, nil
}

// qwenUsageCredential reads the auxiliary usage credential stored for a
// connection. The auth manager never refreshes or contacts the provider, so
// missing and expired credentials stay local to this process.
func qwenUsageCredential(
	ctx context.Context,
	manager *auth.Manager,
	connectionID config.ConnectionID,
) (auth.UsageCredential, *authpb.SubscriptionFacts) {
	if manager == nil {
		return auth.UsageCredential{}, qwenUsageFailure(errors.New("Qwen Cloud usage requires a usage credential store"))
	}
	credential, err := manager.UsageCredential(ctx, connectionID)
	if err != nil {
		if errors.Is(err, auth.ErrUsageSignInRequired) {
			return auth.UsageCredential{}, qwenUsageSignInFailure(err)
		}
		return auth.UsageCredential{}, qwenUsageFailure(err)
	}
	return credential, nil
}

func qwenGenerateCLIAccessToken(ctx context.Context, accessToken string) (string, error) {
	if strings.TrimSpace(accessToken) == "" {
		return "", errors.New("Qwen Cloud usage access token is empty")
	}
	body, err := json.Marshal(qwenCLIAccessTokenRequest{
		Product: qwenCloudProductModelStudioRegional,
		Action:  qwenCloudActionGenerateCLIAccessToken,
		Version: qwenCloudAPIVersion,
		Region:  qwenCloudAPIRegion,
		Params:  map[string]any{},
	})
	if err != nil {
		return "", fmt.Errorf("encode Qwen Cloud CLI access token request: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, qwenCloudAPIURL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	request.Header.Set("Authorization", "Bearer "+accessToken)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", statusUserAgent)
	payload, err := fetchStatusPayload[qwenAPIEnvelope](request, qwenCloudCLIAccessTokenOperation)
	if err != nil {
		return "", err
	}
	return qwenDerivedCLIAccessToken(payload, accessToken)
}

func qwenDerivedCLIAccessToken(payload qwenAPIEnvelope, accessToken string) (string, error) {
	if payload.Code == nil || *payload.Code != "200" {
		return "", errors.New("Qwen Cloud CLI access token response code was not 200")
	}
	if payload.SuccessResponse == nil || !*payload.SuccessResponse {
		return "", errors.New("Qwen Cloud CLI access token response did not confirm success")
	}
	if len(payload.Data) == 0 {
		return "", errors.New("Qwen Cloud CLI access token response is missing data")
	}
	var data qwenCLIAccessTokenData
	if err := json.Unmarshal(payload.Data, &data); err != nil {
		return "", fmt.Errorf("decode Qwen Cloud CLI access token response data: %w", err)
	}
	if data.CLIAccessToken == nil {
		return "", errors.New("Qwen Cloud CLI access token response is missing cliAccessToken")
	}
	token := *data.CLIAccessToken
	if token == "" || strings.IndexFunc(token, unicode.IsSpace) >= 0 {
		return "", errors.New("Qwen Cloud CLI access token response returned an invalid cliAccessToken")
	}
	if token == accessToken {
		return "", errors.New("Qwen Cloud CLI access token response returned the usage access token")
	}
	return token, nil
}

func qwenUsageSignInFailure(err error) *authpb.SubscriptionFacts {
	classification := authpb.SubscriptionFailureClassification_SUBSCRIPTION_FAILURE_CLASSIFICATION_USAGE_SIGN_IN_REQUIRED
	return &authpb.SubscriptionFacts{
		Applicable:            true,
		Failure:               authStatusFailure(err),
		FailureClassification: &classification,
		QuotaSource:           textutil.Value(authpb.SubscriptionQuotaSource_SUBSCRIPTION_QUOTA_SOURCE_QWEN_CLOUD),
	}
}

func qwenUsageFailure(err error) *authpb.SubscriptionFacts {
	facts := &authpb.SubscriptionFacts{
		Applicable:  true,
		Failure:     authStatusFailure(err),
		QuotaSource: textutil.Value(authpb.SubscriptionQuotaSource_SUBSCRIPTION_QUOTA_SOURCE_QWEN_CLOUD),
	}
	var responseError *statusHTTPError
	if errors.As(err, &responseError) {
		switch responseError.statusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			classification := authpb.SubscriptionFailureClassification_SUBSCRIPTION_FAILURE_CLASSIFICATION_USAGE_SIGN_IN_REQUIRED
			facts.FailureClassification = &classification
		}
	}
	return facts
}
