package authservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"core/server/authmanager"
	"core/shared/config"
	authpb "core/shared/protoapi/gen/kent/api/auth"
	"core/shared/textutil"

	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	qwenCloudAPIURL                       = "https://cli.qwencloud.com/data/v2/api.json"
	qwenCloudProductModelStudioRegional   = "ModelStudioRegional"
	qwenCloudActionGenerateCLIAccessToken = "GenerateCLIAccessToken"
	qwenCloudAPIVersion                   = "2026-02-10"
	qwenCloudAPIRegion                    = "ap-southeast-1"
	qwenCloudCLIAccessTokenOperation      = "Qwen Cloud CLI access token"

	qwenCloudCSDataURL                      = "https://ap-southeast-1-cs-data.qwencloud.com/cli/api.json"
	qwenCloudGatewayAction                  = "IntlBroadScopeAspnGateway"
	qwenCloudGatewayProduct                 = "sfm_bailian"
	qwenCloudGatewayVersion                 = "1.0"
	qwenCloudTokenPlanCommodityCode         = "sfm_tokenplansolo_public_intl"
	qwenCloudTokenPlanSubscriptionAPI       = "zeldaHttp.apikeyMgr./tokenplan/personal/api/v2/subscription"
	qwenCloudTokenPlanUsageAPI              = "zeldaHttp.apikeyMgr./tokenplan/personal/api/v2/usage"
	qwenCloudNotLoginedCode                 = "BailianGateway.Login.NotLogined"
	qwenCloudMaxTimestampMillis             = 8_640_000_000_000_000
	qwenCloudTokenPlanWeeklySeconds         = 7 * 24 * 60 * 60
	qwenCloudTokenPlanMonthlySeconds        = 30 * 24 * 60 * 60
	qwenCloudTokenPlanSubscriptionOperation = "Qwen Cloud Token Plan subscription"
	qwenCloudTokenPlanUsageOperation        = "Qwen Cloud Token Plan usage"
)

var errQwenUsageSignInRequired = errors.New("Qwen Cloud Token Plan sign-in required")

// qwenSubscriptionFacts fetches the Individual Token Plan subscription and its
// selected usage window using the stored usage credential. The derived CLI
// access token is used only for the cs-data gateway calls.
func qwenSubscriptionFacts(
	ctx context.Context,
	manager *auth.Manager,
	connectionID config.ConnectionID,
) *authpb.SubscriptionFacts {
	cliAccessToken, failure := qwenUsageCLIAccessToken(ctx, manager, connectionID)
	if failure != nil {
		return failure
	}
	subscription, err := fetchQwenTokenPlanSubscription(ctx, cliAccessToken)
	if err != nil {
		return qwenUsageFailure(err)
	}
	plan, err := qwenTokenPlanSubscriptionPlan(subscription)
	if err != nil {
		return qwenUsageFailure(err)
	}
	usage, err := fetchQwenTokenPlanUsage(ctx, cliAccessToken)
	if err != nil {
		return qwenUsageFailure(err)
	}
	window, err := qwenTokenPlanUsageWindow(usage)
	if err != nil {
		return qwenUsageFailure(err)
	}
	return &authpb.SubscriptionFacts{
		Applicable:  true,
		Plan:        textutil.Value(plan),
		Windows:     []*authpb.SubscriptionWindowFacts{window},
		QuotaSource: textutil.Value(authpb.SubscriptionQuotaSource_SUBSCRIPTION_QUOTA_SOURCE_QWEN_CLOUD),
	}
}

type qwenCSDataEnvelope struct {
	Code            *string          `json:"code"`
	SuccessResponse *bool            `json:"successResponse"`
	Data            *qwenCSDataLayer `json:"data"`
}

type qwenCSDataLayer struct {
	Success   *bool         `json:"success"`
	ErrorCode *string       `json:"errorCode"`
	DataV2    *qwenCSDataV2 `json:"DataV2"`
}

type qwenCSDataV2 struct {
	Ret  []string          `json:"ret"`
	Data *qwenCSDataResult `json:"data"`
}

type qwenCSDataResult struct {
	Code    *string         `json:"code"`
	Success *bool           `json:"success"`
	Failed  *bool           `json:"failed"`
	Data    json.RawMessage `json:"data"`
}

type qwenCSDataParams struct {
	API  string              `json:"Api"`
	V    string              `json:"V"`
	Data qwenCSDataParamData `json:"Data"`
}

type qwenCSDataParamData struct {
	CommodityCode    *string               `json:"commodityCode,omitempty"`
	CornerstoneParam qwenCSDataCornerstone `json:"cornerstoneParam"`
}

type qwenCSDataCornerstone struct {
	Protocol       string `json:"protocol"`
	Console        string `json:"console"`
	XspLang        string `json:"xsp_lang"`
	ProductCode    string `json:"productCode"`
	SwitchUserType int    `json:"switchUserType"`
	ConsoleSite    string `json:"consoleSite"`
}

func fetchQwenTokenPlanSubscription(ctx context.Context, cliAccessToken string) (json.RawMessage, error) {
	commodityCode := qwenCloudTokenPlanCommodityCode
	data, err := qwenCSDataBusinessData(
		ctx,
		cliAccessToken,
		qwenCloudTokenPlanSubscriptionAPI,
		qwenCloudTokenPlanSubscriptionOperation,
		qwenCSDataParamData{CommodityCode: &commodityCode},
	)
	if err != nil {
		return nil, err
	}
	return data, nil
}

func fetchQwenTokenPlanUsage(ctx context.Context, cliAccessToken string) (json.RawMessage, error) {
	return qwenCSDataBusinessData(
		ctx,
		cliAccessToken,
		qwenCloudTokenPlanUsageAPI,
		qwenCloudTokenPlanUsageOperation,
		qwenCSDataParamData{},
	)
}

func qwenCSDataBusinessData(
	ctx context.Context,
	cliAccessToken string,
	api string,
	operation string,
	data qwenCSDataParamData,
) (json.RawMessage, error) {
	request, err := newQwenCSDataRequest(ctx, cliAccessToken, api, operation, data)
	if err != nil {
		return nil, err
	}
	envelope, err := fetchStatusPayload[qwenCSDataEnvelope](request, operation)
	if err != nil {
		return nil, err
	}
	return qwenCSDataBusinessPayload(envelope, operation)
}

func newQwenCSDataRequest(
	ctx context.Context,
	cliAccessToken string,
	api string,
	operation string,
	data qwenCSDataParamData,
) (*http.Request, error) {
	endpoint, err := url.Parse(qwenCloudCSDataURL)
	if err != nil {
		return nil, fmt.Errorf("%s endpoint: %w", operation, err)
	}
	query := endpoint.Query()
	query.Set("action", qwenCloudGatewayAction)
	query.Set("product", qwenCloudGatewayProduct)
	query.Set("api", api)
	endpoint.RawQuery = query.Encode()

	params, err := json.Marshal(qwenCSDataParams{
		API: api,
		V:   qwenCloudGatewayVersion,
		Data: qwenCSDataParamData{
			CommodityCode: data.CommodityCode,
			CornerstoneParam: qwenCSDataCornerstone{
				Protocol:       "V2",
				Console:        "ONE_CONSOLE",
				XspLang:        "en-US",
				ProductCode:    "p_efm",
				SwitchUserType: 3,
				ConsoleSite:    "QWENCLOUD",
			},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("encode %s request: %w", operation, err)
	}
	form := url.Values{}
	form.Set("params", string(params))
	form.Set("region", qwenCloudAPIRegion)

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("create %s request: %w", operation, err)
	}
	request.Header.Set("Authorization", "Bearer "+cliAccessToken)
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("User-Agent", statusUserAgent)
	return request, nil
}

func qwenCSDataBusinessPayload(envelope qwenCSDataEnvelope, operation string) (json.RawMessage, error) {
	if envelope.Code == nil || *envelope.Code != "200" {
		return nil, fmt.Errorf("%s response code was not 200", operation)
	}
	if envelope.SuccessResponse == nil || !*envelope.SuccessResponse {
		return nil, fmt.Errorf("%s response did not confirm success", operation)
	}
	if envelope.Data == nil {
		return nil, fmt.Errorf("%s response is missing the gateway envelope", operation)
	}
	gateway := envelope.Data
	if gateway.ErrorCode != nil && *gateway.ErrorCode == qwenCloudNotLoginedCode {
		return nil, fmt.Errorf("%w: %s", errQwenUsageSignInRequired, operation)
	}
	if gateway.Success == nil || !*gateway.Success {
		return nil, fmt.Errorf("%s gateway did not confirm success", operation)
	}
	if gateway.ErrorCode != nil && *gateway.ErrorCode != "" {
		return nil, fmt.Errorf("%s gateway returned error code %q", operation, *gateway.ErrorCode)
	}
	if gateway.DataV2 == nil {
		return nil, fmt.Errorf("%s response is missing DataV2", operation)
	}
	if len(gateway.DataV2.Ret) == 0 || !strings.HasPrefix(gateway.DataV2.Ret[0], "SUCCESS::") {
		return nil, fmt.Errorf("%s gateway result was not successful", operation)
	}
	business := gateway.DataV2.Data
	if business == nil {
		return nil, fmt.Errorf("%s response is missing the business envelope", operation)
	}
	if business.Code == nil || *business.Code != "SUCCESS" {
		return nil, fmt.Errorf("%s business response code was not SUCCESS", operation)
	}
	if business.Success == nil || !*business.Success {
		return nil, fmt.Errorf("%s business response did not confirm success", operation)
	}
	if business.Failed != nil && *business.Failed {
		return nil, fmt.Errorf("%s business response was marked as failed", operation)
	}
	return business.Data, nil
}

func qwenTokenPlanSubscriptionPlan(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", errors.New("Qwen Cloud Token Plan subscription data is missing")
	}
	var entity struct {
		Status   *string `json:"status"`
		SpecCode *string `json:"specCode"`
	}
	if err := json.Unmarshal(trimmed, &entity); err != nil {
		return "", fmt.Errorf("decode Qwen Cloud Token Plan subscription: %w", err)
	}
	if entity.Status == nil || *entity.Status != "VALID" {
		return "", errors.New("Qwen Cloud Token Plan subscription status is not VALID")
	}
	if entity.SpecCode == nil || strings.TrimSpace(*entity.SpecCode) == "" {
		return "", errors.New("Qwen Cloud Token Plan subscription is missing specCode")
	}
	return strings.TrimSpace(*entity.SpecCode), nil
}

func qwenTokenPlanUsageWindow(raw json.RawMessage) (*authpb.SubscriptionWindowFacts, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, errors.New("Qwen Cloud Token Plan usage data is missing")
	}
	var entity struct {
		Per1WeekPercentage  *float64 `json:"per1WeekPercentage"`
		Per1WeekResetTime   *int64   `json:"per1WeekResetTime"`
		Per1MonthPercentage *float64 `json:"per1MonthPercentage"`
		Per1MonthResetTime  *int64   `json:"per1MonthResetTime"`
	}
	if err := json.Unmarshal(trimmed, &entity); err != nil {
		return nil, fmt.Errorf("decode Qwen Cloud Token Plan usage: %w", err)
	}
	var (
		ratio       float64
		resetMillis *int64
		duration    uint32
		cycle       string
	)
	switch {
	case entity.Per1WeekPercentage != nil:
		cycle = "weekly"
		ratio = *entity.Per1WeekPercentage
		resetMillis = entity.Per1WeekResetTime
		duration = qwenCloudTokenPlanWeeklySeconds
	case entity.Per1MonthPercentage != nil:
		cycle = "monthly"
		ratio = *entity.Per1MonthPercentage
		resetMillis = entity.Per1MonthResetTime
		duration = qwenCloudTokenPlanMonthlySeconds
	default:
		return nil, errors.New("Qwen Cloud Token Plan usage response is missing a usage window")
	}
	if math.IsNaN(ratio) || math.IsInf(ratio, 0) || ratio < 0 || ratio > 1 {
		return nil, fmt.Errorf("Qwen Cloud Token Plan %s usage percentage is outside 0–1", cycle)
	}
	if resetMillis == nil || *resetMillis <= 0 || *resetMillis > qwenCloudMaxTimestampMillis {
		return nil, fmt.Errorf("Qwen Cloud Token Plan %s usage reset time is invalid", cycle)
	}
	resetAt := time.UnixMilli(*resetMillis).UTC()
	timestamp := timestamppb.New(resetAt)
	if err := timestamp.CheckValid(); err != nil {
		return nil, fmt.Errorf("Qwen Cloud Token Plan %s usage reset time is invalid: %w", cycle, err)
	}
	return &authpb.SubscriptionWindowFacts{
		Bucket:          authpb.SubscriptionWindowBucket_SUBSCRIPTION_WINDOW_BUCKET_DEFAULT,
		DurationSeconds: duration,
		UsedPercent:     ratio * 100,
		ResetAt:         timestamp,
	}, nil
}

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
	if errors.Is(err, errQwenUsageSignInRequired) || errors.Is(err, auth.ErrUsageSignInRequired) {
		classification := authpb.SubscriptionFailureClassification_SUBSCRIPTION_FAILURE_CLASSIFICATION_USAGE_SIGN_IN_REQUIRED
		facts.FailureClassification = &classification
		return facts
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
