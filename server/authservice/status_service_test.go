package authservice

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"core/internal/testharness/httpclient"
	"core/server/authmanager"
	"core/server/sessionstore"
	"core/shared/config"
	authpb "core/shared/protoapi/gen/kent/api/auth"
	"core/shared/textutil"
)

type failingAuthStatusStore struct {
	err error
}

type statusSessionResolver struct {
	record session.PersistedSessionRecord
	err    error
}

func (s *statusSessionResolver) ResolvePersistedSession(context.Context, string) (session.PersistedSessionRecord, error) {
	return s.record, s.err
}

func TestConnectionStatusReadsCurrentSavedSessionBinding(t *testing.T) {
	id := "123e4567-e89b-42d3-a456-426614174000"
	reader := &statusSessionResolver{record: session.PersistedSessionRecord{
		SessionDir: t.TempDir(),
		Meta:       &session.Meta{SessionID: id, ConnectionID: textutil.Value(config.ConnectionID("local"))},
	}}
	resolver := authServiceResolver(t, nil, func(string) (string, bool) { return "key", true })
	service := NewStatusService(resolver, reader)
	request := &authpb.GetStatusRequest{SessionId: &id, SkipSubscriptionUsage: true}
	for _, tc := range []struct {
		binding config.ConnectionID
		method  authpb.AuthMethod
	}{{"local", authpb.AuthMethod_AUTH_METHOD_NONE}, {"api", authpb.AuthMethod_AUTH_METHOD_API_KEY}} {
		reader.record.Meta.ConnectionID = &tc.binding
		result, err := service.GetStatus(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		connection := result.GetResolution().GetKnown().GetSessionConnection()
		if connection == nil || connection.ConnectionId != string(tc.binding) || connection.Method != tc.method {
			t.Fatalf("current saved binding = %+v", result)
		}
	}
	reader.record.Meta.ConnectionID = nil
	result, err := service.GetStatus(t.Context(), request)
	if err != nil || result.GetResolution().GetUnavailable() == nil {
		t.Fatalf("unbound Session must not use global default: %+v, %v", result, err)
	}
	reader.record.Meta.ConnectionID = textutil.Value(config.ConnectionID("deleted"))
	result, err = service.GetStatus(t.Context(), request)
	if err != nil || result.GetResolution().GetUnavailable() == nil {
		t.Fatalf("deleted Connection must not use global default: %+v, %v", result, err)
	}
	reader.err = errors.New("Session read failed")
	result, err = service.GetStatus(t.Context(), request)
	if err != nil || result.GetResolution().GetUnavailable() == nil {
		t.Fatalf("unreadable Session must surface failure: %+v, %v", result, err)
	}
}

func TestConnectionStatusDoesNotLabelGlobalOrProviderTargetsAsSessions(t *testing.T) {
	service := NewStatusService(authServiceResolver(t, nil, func(string) (string, bool) { return "key", true }), nil)
	for _, request := range []*authpb.GetStatusRequest{
		{SkipSubscriptionUsage: true},
		{Provider: &authpb.ProviderSelection{ConnectionId: "api"}, SkipSubscriptionUsage: true},
	} {
		result, err := service.GetStatus(t.Context(), request)
		if err != nil || result.GetResolution().GetKnown() == nil || result.GetResolution().GetKnown().SessionConnection != nil {
			t.Fatalf("non-Session target must not have Session Connection facts: %+v, %v", result, err)
		}
	}
}

func (s failingAuthStatusStore) Load(context.Context) (auth.State, error) {
	return auth.State{}, s.err
}

func (failingAuthStatusStore) Save(context.Context, auth.State) error {
	return nil
}

func TestConnectionStatusReadsStoredOAuthWithoutRefreshing(t *testing.T) {
	now := time.Now()
	manager := auth.NewManager(auth.NewMemoryStore(auth.State{Connections: map[config.ConnectionID]auth.OAuthMethod{
		"work": {AccessToken: "stale", AccountID: "account", Expiry: textutil.Value(now.Add(-time.Hour))},
	}}), map[config.ConnectionProtocol]*auth.OAuthRefresher{config.ConnectionChatGPT: auth.NewOAuthRefresher(func() time.Time { return now }, time.Minute, func(context.Context, auth.OAuthMethod) (auth.OAuthMethod, error) {
		t.Error("status attempted OAuth refresh")
		return auth.OAuthMethod{}, errors.New("unexpected refresh")
	})})
	status, err := NewStatusService(authServiceResolver(t, manager, nil), nil).GetStatus(t.Context(), &authpb.GetStatusRequest{SkipSubscriptionUsage: true})
	if err != nil {
		t.Fatal(err)
	}
	facts := status.Resolution.GetKnown()
	if facts == nil || facts.ConnectionId != "work" || facts.GetOauth().GetAccountId() != "account" {
		t.Fatalf("saved connection facts = %+v", facts)
	}
}

func TestConnectionStatusSeparatesFailuresAndSelectedConnection(t *testing.T) {
	manager := auth.NewManager(failingAuthStatusStore{err: errors.New("unreadable OAuth store")}, nil)
	service := NewStatusService(authServiceResolver(t, manager, func(name string) (string, bool) { return "secret", name == "SERVER_KEY" }), nil)
	status, err := service.GetStatus(t.Context(), &authpb.GetStatusRequest{SkipSubscriptionUsage: true})
	if err != nil || status.Resolution.GetUnavailable() == nil {
		t.Fatalf("OAuth failure was not reported: %+v, %v", status, err)
	}
	for _, id := range []string{"local", "api"} {
		status, err := service.GetStatus(t.Context(), &authpb.GetStatusRequest{
			Provider: &authpb.ProviderSelection{ConnectionId: id}, SkipSubscriptionUsage: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		facts := status.Resolution.GetKnown()
		if facts == nil || facts.ConnectionId != id || status.Subscription.Applicable {
			t.Fatalf("broken default affected %s: %+v", id, status)
		}
		if id == "api" && facts.GetApiKey().EnvironmentVariable != "SERVER_KEY" {
			t.Fatal("API-key facts must identify the environment reference")
		}
	}
}

func TestFetchUsagePayloadUsesTypedOAuthHeaders(t *testing.T) {
	var authorization, accountHeader, acceptEncoding string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorization = r.Header.Get("Authorization")
		accountHeader = r.Header.Get("ChatGPT-Account-Id")
		acceptEncoding = r.Header.Get("Accept-Encoding")
		payload, _ := json.Marshal(usagePayload{PlanType: "pro"})
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		_, _ = writer.Write(payload)
		_ = writer.Close()
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(compressed.Bytes())
	}))
	defer server.Close()

	_, err := fetchUsagePayload(context.Background(), server.URL, auth.OAuthMethod{
		AccessToken: "access-token",
		AccountID:   "acct-1",
	})
	if err != nil {
		t.Fatalf("fetchUsagePayload: %v", err)
	}
	if authorization != "Bearer access-token" || accountHeader != "acct-1" {
		t.Fatalf("headers = authorization %q account %q", authorization, accountHeader)
	}
	if acceptEncoding != "zstd,gzip" {
		t.Fatalf("Accept-Encoding = %q, want zstd,gzip", acceptEncoding)
	}
}

func TestUsageWindowFactsKeepStableDuplicateDurations(t *testing.T) {
	resetAt := time.Date(2026, time.August, 9, 5, 0, 0, 0, time.UTC).Unix()
	windows, err := usageWindowFacts(usagePayload{
		RateLimit: &usageRateLimit{
			PrimaryWindow: &usageWindow{UsedPercent: 10, LimitWindowSeconds: 5 * 3600, ResetAt: resetAt},
		},
		AdditionalRateLimits: []usageExtraBucket{{
			LimitName:      "vision",
			MeteredFeature: "images",
			RateLimit: &usageRateLimit{
				PrimaryWindow: &usageWindow{UsedPercent: 20, LimitWindowSeconds: 5 * 3600, ResetAt: resetAt},
			},
		}},
	})
	if err != nil {
		t.Fatalf("usageWindowFacts: %v", err)
	}
	if len(windows) != 2 ||
		windows[0].Bucket != authpb.SubscriptionWindowBucket_SUBSCRIPTION_WINDOW_BUCKET_DEFAULT ||
		windows[1].Bucket != authpb.SubscriptionWindowBucket_SUBSCRIPTION_WINDOW_BUCKET_ADDITIONAL ||
		windows[1].LimitName == nil || *windows[1].LimitName != "vision" ||
		windows[1].MeteredFeature == nil || *windows[1].MeteredFeature != "images" {
		t.Fatalf("windows = %+v", windows)
	}
}

func TestUsageWindowFactsRejectsNonPositiveDurations(t *testing.T) {
	_, err := usageWindowFacts(usagePayload{
		RateLimit: &usageRateLimit{
			PrimaryWindow: &usageWindow{UsedPercent: 10},
		},
	})
	if err == nil {
		t.Fatal("non-positive usage duration was accepted")
	}
}

func TestGrokStatusProjectsCurrentWeeklyPeriodBoundary(t *testing.T) {
	service, id := grokStatusTestService(t, config.ConnectionGrokCLIProxy)
	withStatusTransport(t, func(request *http.Request) (*http.Response, error) {
		return statusJSONResponse(http.StatusOK, `{
			"subscriptionTier": "SuperGrok",
			"config": {
				"creditUsagePercent": 86,
				"currentPeriod": {
					"type": "USAGE_PERIOD_TYPE_WEEKLY",
					"start": "2026-10-05T00:00:00Z",
					"end": "2026-10-12T00:00:00Z"
				}
			}
		}`, request), nil
	})
	status, err := service.GetStatus(t.Context(), &authpb.GetStatusRequest{
		Provider: &authpb.ProviderSelection{ConnectionId: id},
	})
	if err != nil {
		t.Fatal(err)
	}
	subscription := status.GetSubscription()
	if subscription.GetPlan() != "SuperGrok" || len(subscription.GetWindows()) != 1 {
		t.Fatalf("Grok subscription = %+v", subscription)
	}
	window := subscription.GetWindows()[0]
	if window.GetDurationSeconds() != 7*24*60*60 || window.GetUsedPercent() != 86 ||
		window.GetResetAt() == nil || !window.GetResetAt().AsTime().Equal(time.Date(2026, time.October, 12, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("Grok quota window = %+v", window)
	}
}

func TestGrokStatusDistinguishesMissingAndBlankSubscriptionTier(t *testing.T) {
	for _, tc := range []struct {
		name        string
		payload     string
		wantFailure bool
	}{
		{
			name:    "missing",
			payload: `{"config":{"creditUsagePercent":0}}`,
		},
		{
			name:    "null",
			payload: `{"subscriptionTier":null,"config":{"creditUsagePercent":0}}`,
		},
		{
			name:        "empty",
			payload:     `{"subscriptionTier":"","config":{"creditUsagePercent":0}}`,
			wantFailure: true,
		},
		{
			name:        "whitespace",
			payload:     `{"subscriptionTier":" \t ","config":{"creditUsagePercent":0}}`,
			wantFailure: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service, id := grokStatusTestService(t, config.ConnectionGrokCLIProxy)
			withStatusTransport(t, func(request *http.Request) (*http.Response, error) {
				return statusJSONResponse(http.StatusOK, tc.payload, request), nil
			})
			status, err := service.GetStatus(t.Context(), &authpb.GetStatusRequest{
				Provider: &authpb.ProviderSelection{ConnectionId: id},
			})
			if err != nil {
				t.Fatal(err)
			}

			subscription := status.GetSubscription()
			if tc.wantFailure {
				if subscription.GetFailure() == nil || len(subscription.GetWindows()) != 0 {
					t.Fatalf("invalid tier facts = %+v", subscription)
				}
				return
			}
			if subscription.GetFailure() != nil || subscription.Plan != nil || len(subscription.GetWindows()) != 1 {
				t.Fatalf("absent tier facts = %+v", subscription)
			}
		})
	}
}

func TestGrokStatusOmitsQuotaWindowWhenTotalUsageIsMissing(t *testing.T) {
	service, id := grokStatusTestService(t, config.ConnectionGrokCLIProxy)
	withStatusTransport(t, func(request *http.Request) (*http.Response, error) {
		return statusJSONResponse(http.StatusOK, `{
			"config": {
				"currentPeriod": {
					"type": "USAGE_PERIOD_TYPE_WEEKLY",
					"start": "2026-10-05T00:00:00Z",
					"end": "2026-10-12T00:00:00Z"
				}
			}
		}`, request), nil
	})
	status, err := service.GetStatus(t.Context(), &authpb.GetStatusRequest{
		Provider: &authpb.ProviderSelection{ConnectionId: id},
	})
	if err != nil {
		t.Fatal(err)
	}
	subscription := status.GetSubscription()
	if !subscription.GetApplicable() ||
		subscription.GetQuotaSource() != authpb.SubscriptionQuotaSource_SUBSCRIPTION_QUOTA_SOURCE_GROK ||
		subscription.GetFailure() != nil || len(subscription.GetWindows()) != 0 {
		t.Fatalf("missing Grok total = %+v", subscription)
	}
}

func TestGrokStatusPreservesTotalAndProductContributionsForBothRoutes(t *testing.T) {
	for _, protocol := range []config.ConnectionProtocol{
		config.ConnectionGrokOAuthAPI,
		config.ConnectionGrokCLIProxy,
	} {
		t.Run(string(protocol), func(t *testing.T) {
			service, id := grokStatusTestService(t, protocol)
			withStatusTransport(t, func(request *http.Request) (*http.Response, error) {
				return statusJSONResponse(http.StatusOK, `{
					"config": {
						"creditUsagePercent": 87,
						"productUsage": [
							{"product": "GrokBuild", "usagePercent": 68},
							{"product": "GrokChat", "usagePercent": 19}
						]
					}
				}`, request), nil
			})
			status, err := service.GetStatus(t.Context(), &authpb.GetStatusRequest{
				Provider: &authpb.ProviderSelection{ConnectionId: id},
			})
			if err != nil {
				t.Fatal(err)
			}
			subscription := status.GetSubscription()
			if len(subscription.GetWindows()) != 1 || subscription.GetWindows()[0].GetUsedPercent() != 87 {
				t.Fatalf("Grok total usage = %+v", subscription)
			}
			contributions := subscription.GetWindows()[0].GetGrokContributions()
			if contributions == nil || contributions.GetBuildUsedPercent() != 68 ||
				contributions.GetChatUsedPercent() != 19 {
				t.Fatalf("Grok product contributions = %+v", subscription.GetWindows()[0])
			}
		})
	}
}

func TestGrokStatusDistinguishesZeroAndMissingProductUsage(t *testing.T) {
	service, id := grokStatusTestService(t, config.ConnectionGrokCLIProxy)
	withStatusTransport(t, func(request *http.Request) (*http.Response, error) {
		return statusJSONResponse(http.StatusOK, `{
			"config": {
				"creditUsagePercent": 0,
				"productUsage": [
					{"product": "GrokBuild", "usagePercent": 0},
					{"product": "GrokChat"}
				]
			}
		}`, request), nil
	})
	status, err := service.GetStatus(t.Context(), &authpb.GetStatusRequest{
		Provider: &authpb.ProviderSelection{ConnectionId: id},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(status.GetSubscription().GetWindows()) != 1 {
		t.Fatalf("Grok quota windows = %+v", status.GetSubscription())
	}
	contributions := status.GetSubscription().GetWindows()[0].GetGrokContributions()
	if contributions == nil || contributions.BuildUsedPercent == nil ||
		*contributions.BuildUsedPercent != 0 || contributions.ChatUsedPercent != nil {
		t.Fatalf("Grok contribution presence = %+v", contributions)
	}
}

func TestGrokBillingFailuresClassifyUnavailableSignInStatuses(t *testing.T) {
	for _, statusCode := range []int{
		http.StatusNotFound,
		http.StatusForbidden,
		http.StatusUnauthorized,
		http.StatusInternalServerError,
	} {
		t.Run(http.StatusText(statusCode), func(t *testing.T) {
			service, id := grokStatusTestService(t, config.ConnectionGrokOAuthAPI)
			withStatusTransport(t, func(request *http.Request) (*http.Response, error) {
				body := `{"error":"Subscription required"}`
				if statusCode == http.StatusNotFound {
					body = `{}`
				}
				return statusJSONResponse(statusCode, body, request), nil
			})

			status, err := service.GetStatus(t.Context(), &authpb.GetStatusRequest{
				Provider: &authpb.ProviderSelection{ConnectionId: id},
			})
			if err != nil {
				t.Fatal(err)
			}
			subscription := status.GetSubscription()
			if status.GetResolution().GetKnown() == nil || !subscription.GetApplicable() ||
				subscription.GetFailure() == nil {
				t.Fatalf("Grok HTTP failure facts = %+v", status)
			}
			if statusCode == http.StatusInternalServerError {
				if subscription.FailureClassification != nil {
					t.Fatalf("ordinary provider failure classification = %v", subscription.GetFailureClassification())
				}
			} else if subscription.GetFailureClassification() != authpb.SubscriptionFailureClassification_SUBSCRIPTION_FAILURE_CLASSIFICATION_UNAVAILABLE_FOR_SIGN_IN_METHOD {
				t.Fatalf("HTTP %d classification = %v", statusCode, subscription.GetFailureClassification())
			}
		})
	}
}

func TestStatusHTTPErrorPreservesDiagnosticPresence(t *testing.T) {
	for _, tc := range []struct {
		name       string
		body       string
		diagnostic *string
	}{
		{name: "missing diagnostic", body: `{}`},
		{name: "null diagnostic", body: `{"error":null}`},
		{
			name:       "provider diagnostic",
			body:       `{"error":"Subscription required"}`,
			diagnostic: authStatusTestString("Subscription required"),
		},
		{
			name:       "blank diagnostic",
			body:       `{"error":"  "}`,
			diagnostic: authStatusTestString(""),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withStatusTransport(t, func(request *http.Request) (*http.Response, error) {
				return statusJSONResponse(http.StatusServiceUnavailable, tc.body, request), nil
			})
			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://status.example/billing", nil)
			if err != nil {
				t.Fatal(err)
			}
			_, err = fetchStatusPayload[json.RawMessage](request, "billing")
			var statusErr *statusHTTPError
			if !errors.As(err, &statusErr) {
				t.Fatalf("status error = %v, want typed HTTP failure", err)
			}
			if statusErr.statusCode != http.StatusServiceUnavailable {
				t.Fatalf("HTTP status = %d", statusErr.statusCode)
			}
			if tc.diagnostic == nil {
				if statusErr.diagnostic != nil {
					t.Fatalf("diagnostic = %q, want absent", *statusErr.diagnostic)
				}
			} else if statusErr.diagnostic == nil || *statusErr.diagnostic != *tc.diagnostic {
				t.Fatalf("diagnostic = %v, want %q", statusErr.diagnostic, *tc.diagnostic)
			}
		})
	}
}

func TestGrokBillingOrdinaryFailuresRetainDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name      string
		roundTrip httpclient.RoundTripFunc
	}{
		{
			name: "malformed response",
			roundTrip: func(request *http.Request) (*http.Response, error) {
				return statusJSONResponse(http.StatusOK, `{`, request), nil
			},
		},
		{
			name: "invalid usage percentage",
			roundTrip: func(request *http.Request) (*http.Response, error) {
				return statusJSONResponse(http.StatusOK, `{"config":{"creditUsagePercent":101}}`, request), nil
			},
		},
		{
			name: "transport failure",
			roundTrip: func(*http.Request) (*http.Response, error) {
				return nil, errors.New("controlled transport failure")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service, id := grokStatusTestService(t, config.ConnectionGrokCLIProxy)
			requests := 0
			withStatusTransport(t, func(request *http.Request) (*http.Response, error) {
				requests++
				return tc.roundTrip(request)
			})

			status, err := service.GetStatus(t.Context(), &authpb.GetStatusRequest{
				Provider: &authpb.ProviderSelection{ConnectionId: id},
			})
			if err != nil {
				t.Fatal(err)
			}
			subscription := status.GetSubscription()
			if status.GetResolution().GetKnown() == nil || !subscription.GetApplicable() ||
				subscription.GetFailure() == nil || subscription.GetFailure().GetCause() == "" ||
				subscription.FailureClassification != nil || requests != 1 {
				t.Fatalf("ordinary billing failure facts = %+v, requests=%d", status, requests)
			}
		})
	}
}

func TestOpenCodeGoStatusReportsThreeUsageWindows(t *testing.T) {
	service, id := openCodeGoStatusTestService(t, func(name string) (string, bool) {
		return "secret-opencode-key", name == "OPENCODE_API_KEY"
	})
	var method, requestURL, authorization, userAgent string
	withStatusTransport(t, func(request *http.Request) (*http.Response, error) {
		method = request.Method
		requestURL = request.URL.String()
		authorization = request.Header.Get("Authorization")
		userAgent = request.Header.Get("User-Agent")
		return statusJSONResponse(http.StatusOK, `{
			"usage": {
				"rolling": {"status":"ok","percent":0,"resetsAt":"2026-12-16T22:00:00.000Z"},
				"weekly": {"percent":3,"resetsAt":"2026-12-21T00:00:00Z"},
				"monthly": {"percent":21,"resetsAt":"2027-01-09T21:26:23.000Z"}
			}
		}`, request), nil
	})
	status, err := service.GetStatus(t.Context(), &authpb.GetStatusRequest{
		Provider: &authpb.ProviderSelection{ConnectionId: id},
	})
	if err != nil {
		t.Fatal(err)
	}
	facts := status.GetResolution().GetKnown()
	if facts == nil || facts.GetUsage() != authpb.ConnectionUsage_CONNECTION_USAGE_OPENCODE_GO {
		t.Fatalf("status facts usage = %+v", facts)
	}
	subscription := status.GetSubscription()
	if !subscription.GetApplicable() ||
		subscription.GetQuotaSource() != authpb.SubscriptionQuotaSource_SUBSCRIPTION_QUOTA_SOURCE_OPENCODE_GO ||
		subscription.GetFailure() != nil || subscription.Plan != nil {
		t.Fatalf("OpenCode Go subscription = %+v", subscription)
	}
	windows := subscription.GetWindows()
	if len(windows) != 3 {
		t.Fatalf("OpenCode Go usage windows = %+v", windows)
	}
	for index, expected := range []struct {
		duration uint32
		percent  float64
		resetAt  time.Time
	}{
		{18000, 0, time.Date(2026, time.December, 16, 22, 0, 0, 0, time.UTC)},
		{604800, 3, time.Date(2026, time.December, 21, 0, 0, 0, 0, time.UTC)},
		{2592000, 21, time.Date(2027, time.January, 9, 21, 26, 23, 0, time.UTC)},
	} {
		window := windows[index]
		if window.GetBucket() != authpb.SubscriptionWindowBucket_SUBSCRIPTION_WINDOW_BUCKET_DEFAULT ||
			window.GetDurationSeconds() != expected.duration ||
			window.GetUsedPercent() != expected.percent ||
			window.GetResetAt() == nil || !window.GetResetAt().AsTime().Equal(expected.resetAt) {
			t.Fatalf("OpenCode Go window %d = %+v", index, window)
		}
	}
	if method != http.MethodGet || requestURL != "https://opencode.ai/zen/go/v1/usage" ||
		authorization != "Bearer secret-opencode-key" || userAgent != "kent/dev" {
		t.Fatalf("OpenCode Go request = %s %s authorization %q user-agent %q", method, requestURL, authorization, userAgent)
	}
}

func TestOpenCodeGoStatusReportsUsageFailures(t *testing.T) {
	validResponse := func(rolling, weekly, monthly string) string {
		return `{"usage":{"rolling":` + rolling + `,"weekly":` + weekly + `,"monthly":` + monthly + `}}`
	}
	okRolling := `{"status":"ok","percent":0,"resetsAt":"2026-12-16T22:00:00Z"}`
	okWeekly := `{"percent":3,"resetsAt":"2026-12-21T00:00:00Z"}`
	okMonthly := `{"percent":21,"resetsAt":"2027-01-09T21:26:23Z"}`
	for _, tc := range []struct {
		name       string
		statusCode int
		body       string
	}{
		{name: "missing usage", body: `{}`},
		{name: "missing rolling window", body: validResponse(`null`, okWeekly, okMonthly)},
		{name: "missing weekly window", body: validResponse(okRolling, `null`, okMonthly)},
		{name: "missing monthly window", body: validResponse(okRolling, okWeekly, `null`)},
		{name: "rolling status not ok", body: validResponse(`{"status":"degraded","percent":0,"resetsAt":"2026-12-16T22:00:00Z"}`, okWeekly, okMonthly)},
		{name: "rolling status blank", body: validResponse(`{"status":"","percent":0,"resetsAt":"2026-12-16T22:00:00Z"}`, okWeekly, okMonthly)},
		{name: "missing percent", body: validResponse(`{"status":"ok","resetsAt":"2026-12-16T22:00:00Z"}`, okWeekly, okMonthly)},
		{name: "negative percent", body: validResponse(`{"status":"ok","percent":-1,"resetsAt":"2026-12-16T22:00:00Z"}`, okWeekly, okMonthly)},
		{name: "percent above 100", body: validResponse(okRolling, `{"percent":101,"resetsAt":"2026-12-21T00:00:00Z"}`, okMonthly)},
		{name: "missing resetsAt", body: validResponse(okRolling, okWeekly, `{"percent":21}`)},
		{name: "invalid resetsAt", body: validResponse(okRolling, okWeekly, `{"percent":21,"resetsAt":"not-a-time"}`)},
		{name: "zero resetsAt", body: validResponse(okRolling, okWeekly, `{"percent":21,"resetsAt":"0001-01-01T00:00:00Z"}`)},
		{name: "malformed JSON", body: `{`},
		{name: "unauthorized", statusCode: http.StatusUnauthorized, body: `{"error":"invalid api key"}`},
		{name: "server error", statusCode: http.StatusInternalServerError, body: `{"error":"upstream failure"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			statusCode := tc.statusCode
			if statusCode == 0 {
				statusCode = http.StatusOK
			}
			service, id := openCodeGoStatusTestService(t, func(name string) (string, bool) {
				return "secret-opencode-key", name == "OPENCODE_API_KEY"
			})
			withStatusTransport(t, func(request *http.Request) (*http.Response, error) {
				return statusJSONResponse(statusCode, tc.body, request), nil
			})
			status, err := service.GetStatus(t.Context(), &authpb.GetStatusRequest{
				Provider: &authpb.ProviderSelection{ConnectionId: id},
			})
			if err != nil {
				t.Fatal(err)
			}
			if status.GetResolution().GetKnown() == nil {
				t.Fatalf("OpenCode Go status facts = %+v", status)
			}
			subscription := status.GetSubscription()
			if !subscription.GetApplicable() ||
				subscription.GetQuotaSource() != authpb.SubscriptionQuotaSource_SUBSCRIPTION_QUOTA_SOURCE_OPENCODE_GO ||
				subscription.GetFailure() == nil || subscription.GetFailure().GetCause() == "" ||
				len(subscription.GetWindows()) != 0 || subscription.Plan != nil {
				t.Fatalf("OpenCode Go failure facts = %+v", subscription)
			}
		})
	}
}

func TestOpenCodeGoStatusMissingKeyReportsEnvironmentVariable(t *testing.T) {
	service, id := openCodeGoStatusTestService(t, func(string) (string, bool) { return "", false })
	requests := 0
	withStatusTransport(t, func(request *http.Request) (*http.Response, error) {
		requests++
		return statusJSONResponse(http.StatusOK, `{}`, request), nil
	})
	status, err := service.GetStatus(t.Context(), &authpb.GetStatusRequest{
		Provider: &authpb.ProviderSelection{ConnectionId: id},
	})
	if err != nil {
		t.Fatal(err)
	}
	facts := status.GetResolution().GetKnown()
	if facts == nil || facts.GetUsage() != authpb.ConnectionUsage_CONNECTION_USAGE_OPENCODE_GO ||
		facts.GetApiKey().GetEnvironmentVariable() != "OPENCODE_API_KEY" {
		t.Fatalf("OpenCode Go status facts = %+v", facts)
	}
	subscription := status.GetSubscription()
	if !subscription.GetApplicable() ||
		subscription.GetQuotaSource() != authpb.SubscriptionQuotaSource_SUBSCRIPTION_QUOTA_SOURCE_OPENCODE_GO ||
		subscription.GetFailure() == nil || !strings.Contains(subscription.GetFailure().GetCause(), "OPENCODE_API_KEY") ||
		len(subscription.GetWindows()) != 0 || requests != 0 {
		t.Fatalf("OpenCode Go missing key facts = %+v, requests=%d", subscription, requests)
	}
}

func TestOpenCodeGoStatusRespectsSkipSubscriptionUsage(t *testing.T) {
	service, id := openCodeGoStatusTestService(t, func(name string) (string, bool) {
		return "secret-opencode-key", name == "OPENCODE_API_KEY"
	})
	requests := 0
	withStatusTransport(t, func(request *http.Request) (*http.Response, error) {
		requests++
		return statusJSONResponse(http.StatusOK, `{}`, request), nil
	})
	status, err := service.GetStatus(t.Context(), &authpb.GetStatusRequest{
		Provider: &authpb.ProviderSelection{ConnectionId: id}, SkipSubscriptionUsage: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	facts := status.GetResolution().GetKnown()
	if facts == nil || facts.GetUsage() != authpb.ConnectionUsage_CONNECTION_USAGE_OPENCODE_GO {
		t.Fatalf("OpenCode Go status facts = %+v", facts)
	}
	subscription := status.GetSubscription()
	if subscription.GetApplicable() || subscription.GetFailure() != nil ||
		len(subscription.GetWindows()) != 0 || requests != 0 {
		t.Fatalf("skipped OpenCode Go subscription = %+v, requests=%d", subscription, requests)
	}
}

const (
	qwenUsageAccessTokenForTest  = "qwen-usage-access-secret"
	qwenUsageDerivedTokenForTest = "qwen-usage-derived-secret"
)

func qwenUsageCredentialManager(t *testing.T, credential *auth.UsageCredential) *auth.Manager {
	t.Helper()
	manager := auth.NewManager(auth.NewMemoryStore(auth.EmptyState()), nil)
	if credential != nil {
		if err := manager.SaveUsageCredential(t.Context(), "qwen", *credential); err != nil {
			t.Fatal(err)
		}
	}
	return manager
}

func assertQwenUsageFailure(
	t *testing.T,
	facts *authpb.SubscriptionFacts,
	classification authpb.SubscriptionFailureClassification,
) {
	t.Helper()
	if facts == nil || !facts.GetApplicable() ||
		facts.GetQuotaSource() != authpb.SubscriptionQuotaSource_SUBSCRIPTION_QUOTA_SOURCE_QWEN_CLOUD ||
		facts.GetFailure() == nil || facts.GetFailure().GetCause() == "" ||
		facts.GetFailureClassification() != classification ||
		len(facts.GetWindows()) != 0 || facts.Plan != nil {
		t.Fatalf("Qwen usage failure facts = %+v, want classification %s", facts, classification)
	}
	if strings.Contains(facts.GetFailure().GetCause(), qwenUsageAccessTokenForTest) ||
		strings.Contains(facts.GetFailure().GetCause(), qwenUsageDerivedTokenForTest) {
		t.Fatalf("Qwen usage failure leaked a credential: %s", facts.GetFailure().GetCause())
	}
}

func TestQwenUsageMissingOrExpiredCredentialRequiresSignInWithoutHTTP(t *testing.T) {
	for _, tc := range []struct {
		name       string
		credential *auth.UsageCredential
	}{
		{name: "missing"},
		{name: "expired", credential: &auth.UsageCredential{
			AccessToken: qwenUsageAccessTokenForTest,
			ExpiresAt:   time.Now().UTC().Add(-time.Minute),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager := qwenUsageCredentialManager(t, tc.credential)
			requests := 0
			withStatusTransport(t, func(request *http.Request) (*http.Response, error) {
				requests++
				return nil, errors.New("unexpected HTTP request")
			})
			token, failure := qwenUsageCLIAccessToken(t.Context(), manager, "qwen")
			if token != "" {
				t.Fatalf("Qwen usage derived token = %q, want empty", token)
			}
			assertQwenUsageFailure(
				t, failure,
				authpb.SubscriptionFailureClassification_SUBSCRIPTION_FAILURE_CLASSIFICATION_USAGE_SIGN_IN_REQUIRED,
			)
			if requests != 0 {
				t.Fatalf("Qwen usage credential gate made %d HTTP requests", requests)
			}
		})
	}
}

func TestQwenUsageDerivesCLIAccessTokenWithRequestShape(t *testing.T) {
	manager := qwenUsageCredentialManager(t, &auth.UsageCredential{
		AccessToken: qwenUsageAccessTokenForTest,
		ExpiresAt:   time.Now().UTC().Add(time.Hour),
	})
	var method, requestURL, authorization, contentType, userAgent string
	var requestBody []byte
	withStatusTransport(t, func(request *http.Request) (*http.Response, error) {
		method = request.Method
		requestURL = request.URL.String()
		authorization = request.Header.Get("Authorization")
		contentType = request.Header.Get("Content-Type")
		userAgent = request.Header.Get("User-Agent")
		body, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		requestBody = body
		return statusJSONResponse(http.StatusOK,
			`{"code":"200","successResponse":true,"data":{"cliAccessToken":"`+qwenUsageDerivedTokenForTest+`"}}`,
			request), nil
	})
	token, failure := qwenUsageCLIAccessToken(t.Context(), manager, "qwen")
	if failure != nil {
		t.Fatalf("Qwen usage derived token failure = %+v", failure)
	}
	if token != qwenUsageDerivedTokenForTest {
		t.Fatalf("Qwen usage derived token = %q", token)
	}
	if method != http.MethodPost || requestURL != "https://cli.qwencloud.com/data/v2/api.json" ||
		authorization != "Bearer "+qwenUsageAccessTokenForTest ||
		contentType != "application/json" || userAgent != "kent/dev" {
		t.Fatalf("Qwen usage request = %s %s authorization %q content-type %q user-agent %q",
			method, requestURL, authorization, contentType, userAgent)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(requestBody, &raw); err != nil {
		t.Fatalf("decode Qwen usage request body: %v", err)
	}
	if len(raw) != 5 {
		t.Fatalf("Qwen usage request body fields = %v", raw)
	}
	var decoded struct {
		Product string                     `json:"product"`
		Action  string                     `json:"action"`
		Version string                     `json:"version"`
		Region  string                     `json:"region"`
		Params  map[string]json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(requestBody, &decoded); err != nil {
		t.Fatalf("decode Qwen usage request body: %v", err)
	}
	if decoded.Product != "ModelStudioRegional" || decoded.Action != "GenerateCLIAccessToken" ||
		decoded.Version != "2026-02-10" || decoded.Region != "ap-southeast-1" ||
		decoded.Params == nil || len(decoded.Params) != 0 {
		t.Fatalf("Qwen usage request body = %+v", decoded)
	}
}

func TestQwenUsageDerivedTokenValidationFailures(t *testing.T) {
	derivedBody := func(token string) string {
		return `{"code":"200","successResponse":true,"data":{"cliAccessToken":` + fmt.Sprintf("%q", token) + `}}`
	}
	for _, tc := range []struct {
		name           string
		statusCode     int
		body           string
		classification authpb.SubscriptionFailureClassification
	}{
		{
			name: "outer code not 200",
			body: `{"code":"400","successResponse":true,"data":{"cliAccessToken":"` + qwenUsageDerivedTokenForTest + `"}}`,
		},
		{
			name: "missing outer code",
			body: `{"successResponse":true,"data":{"cliAccessToken":"` + qwenUsageDerivedTokenForTest + `"}}`,
		},
		{
			name: "success response false",
			body: `{"code":"200","successResponse":false,"data":{"cliAccessToken":"` + qwenUsageDerivedTokenForTest + `"}}`,
		},
		{
			name: "missing success response",
			body: `{"code":"200","data":{"cliAccessToken":"` + qwenUsageDerivedTokenForTest + `"}}`,
		},
		{
			name: "missing data",
			body: `{"code":"200","successResponse":true}`,
		},
		{
			name: "null data",
			body: `{"code":"200","successResponse":true,"data":null}`,
		},
		{
			name: "missing cli access token",
			body: `{"code":"200","successResponse":true,"data":{}}`,
		},
		{
			name: "empty cli access token",
			body: derivedBody(""),
		},
		{
			name: "whitespace cli access token",
			body: derivedBody("derived token with spaces"),
		},
		{
			name: "same as access token",
			body: derivedBody(qwenUsageAccessTokenForTest),
		},
		{
			name: "malformed JSON",
			body: `{`,
		},
		{
			name:           "unauthorized",
			statusCode:     http.StatusUnauthorized,
			body:           `{"error":"unauthorized"}`,
			classification: authpb.SubscriptionFailureClassification_SUBSCRIPTION_FAILURE_CLASSIFICATION_USAGE_SIGN_IN_REQUIRED,
		},
		{
			name:           "forbidden",
			statusCode:     http.StatusForbidden,
			body:           `{"error":"forbidden"}`,
			classification: authpb.SubscriptionFailureClassification_SUBSCRIPTION_FAILURE_CLASSIFICATION_USAGE_SIGN_IN_REQUIRED,
		},
		{
			name:       "server error",
			statusCode: http.StatusInternalServerError,
			body:       `{"error":"upstream failure"}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			statusCode := tc.statusCode
			if statusCode == 0 {
				statusCode = http.StatusOK
			}
			manager := qwenUsageCredentialManager(t, &auth.UsageCredential{
				AccessToken: qwenUsageAccessTokenForTest,
				ExpiresAt:   time.Now().UTC().Add(time.Hour),
			})
			withStatusTransport(t, func(request *http.Request) (*http.Response, error) {
				return statusJSONResponse(statusCode, tc.body, request), nil
			})
			token, failure := qwenUsageCLIAccessToken(t.Context(), manager, "qwen")
			if token != "" {
				t.Fatalf("Qwen usage derived token = %q, want empty", token)
			}
			assertQwenUsageFailure(t, failure, tc.classification)
		})
	}
}

func qwenDerivedTokenResponseBody() string {
	return `{"code":"200","successResponse":true,"data":{"cliAccessToken":"` + qwenUsageDerivedTokenForTest + `"}}`
}

func qwenCSDataEnvelopeWithBusiness(businessJSON string) string {
	return `{"code":"200","successResponse":true,"data":{"success":true,"errorCode":"","DataV2":{"ret":["SUCCESS::"],"data":` + businessJSON + `}}}`
}

func qwenCSDataSuccessBody(businessData string) string {
	return qwenCSDataEnvelopeWithBusiness(
		`{"code":"SUCCESS","success":true,"failed":false,"data":` + businessData + `}`,
	)
}

func qwenCloudStatusTestService(t *testing.T, credential *auth.UsageCredential) (*StatusService, string) {
	t.Helper()
	id := config.ConnectionID("qwen-cloud")
	manager := auth.NewManager(auth.NewMemoryStore(auth.EmptyState()), nil)
	if credential != nil {
		if err := manager.SaveUsageCredential(t.Context(), id, *credential); err != nil {
			t.Fatal(err)
		}
	}
	resolver := authServiceResolver(t, manager, func(string) (string, bool) { return "dashscope-key", true })
	endpoint := "https://token-plan.maas.qwencloudapi.com/compatible-mode/v1"
	environmentVariable := "DASHSCOPE_API_KEY"
	usage := config.ConnectionUsageQwenCloud
	if err := config.AddProviderConnection(filepath.Join(resolver.root, "config.toml"), id, config.ProviderConnection{
		Protocol:            config.ConnectionResponses,
		Endpoint:            &endpoint,
		EnvironmentVariable: &environmentVariable,
		Usage:               &usage,
	}); err != nil {
		t.Fatal(err)
	}
	return NewStatusService(resolver, nil), string(id)
}

type capturedQwenStatusRequest struct {
	method        string
	requestURL    string
	authorization string
	contentType   string
	userAgent     string
	body          []byte
}

func captureQwenStatusRequest(request *http.Request) (capturedQwenStatusRequest, error) {
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return capturedQwenStatusRequest{}, err
	}
	return capturedQwenStatusRequest{
		method:        request.Method,
		requestURL:    request.URL.String(),
		authorization: request.Header.Get("Authorization"),
		contentType:   request.Header.Get("Content-Type"),
		userAgent:     request.Header.Get("User-Agent"),
		body:          body,
	}, nil
}

func qwenCSDataFormParams(t *testing.T, request capturedQwenStatusRequest) (url.Values, string, map[string]json.RawMessage) {
	t.Helper()
	form, err := url.ParseQuery(string(request.body))
	if err != nil {
		t.Fatalf("parse Qwen cs-data form: %v", err)
	}
	var params struct {
		API  string          `json:"Api"`
		V    string          `json:"V"`
		Data json.RawMessage `json:"Data"`
	}
	if err := json.Unmarshal([]byte(form.Get("params")), &params); err != nil {
		t.Fatalf("decode Qwen cs-data params: %v", err)
	}
	if params.V != "1.0" {
		t.Fatalf("Qwen cs-data params version = %q", params.V)
	}
	var data map[string]json.RawMessage
	if err := json.Unmarshal(params.Data, &data); err != nil {
		t.Fatalf("decode Qwen cs-data params Data: %v", err)
	}
	return form, params.API, data
}

func assertQwenCornerstoneParam(t *testing.T, data map[string]json.RawMessage) {
	t.Helper()
	raw, present := data["cornerstoneParam"]
	if !present {
		t.Fatalf("Qwen cs-data params missing cornerstoneParam: %v", data)
	}
	var cornerstone map[string]any
	if err := json.Unmarshal(raw, &cornerstone); err != nil {
		t.Fatalf("decode Qwen cs-data cornerstoneParam: %v", err)
	}
	want := map[string]any{
		"protocol":       "V2",
		"console":        "ONE_CONSOLE",
		"xsp_lang":       "en-US",
		"productCode":    "p_efm",
		"switchUserType": float64(3),
		"consoleSite":    "QWENCLOUD",
	}
	if len(cornerstone) != len(want) {
		t.Fatalf("Qwen cs-data cornerstoneParam = %v", cornerstone)
	}
	for key, value := range want {
		if cornerstone[key] != value {
			t.Fatalf("Qwen cs-data cornerstoneParam[%q] = %v, want %v", key, cornerstone[key], value)
		}
	}
}

func TestQwenStatusReportsTokenPlanUsageFromSubscriptionAndUsage(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	service, id := qwenCloudStatusTestService(t, &auth.UsageCredential{
		AccessToken: qwenUsageAccessTokenForTest,
		ExpiresAt:   time.Now().UTC().Add(time.Hour),
	})
	resetAt := time.Date(2027, 1, 9, 21, 26, 23, 0, time.UTC)
	var requests []capturedQwenStatusRequest
	withStatusTransport(t, func(request *http.Request) (*http.Response, error) {
		captured, err := captureQwenStatusRequest(request)
		if err != nil {
			return nil, err
		}
		requests = append(requests, captured)
		if request.URL.Host == "cli.qwencloud.com" {
			return statusJSONResponse(http.StatusOK, qwenDerivedTokenResponseBody(), request), nil
		}
		if request.URL.Host != "ap-southeast-1-cs-data.qwencloud.com" {
			return nil, fmt.Errorf("unexpected Qwen request URL %s", request.URL)
		}
		form, api, data := qwenCSDataFormParams(t, captured)
		if form.Get("region") != "ap-southeast-1" {
			return nil, fmt.Errorf("Qwen cs-data region = %q", form.Get("region"))
		}
		switch api {
		case qwenCloudTokenPlanSubscriptionAPI:
			if len(data) != 2 || string(data["commodityCode"]) != `"`+qwenCloudTokenPlanCommodityCode+`"` {
				return nil, fmt.Errorf("Qwen cs-data subscription Data = %v", data)
			}
			return statusJSONResponse(http.StatusOK, qwenCSDataSuccessBody(
				`{"status":"VALID","specCode":"standard","instanceCode":"instance"}`,
			), request), nil
		case qwenCloudTokenPlanUsageAPI:
			if len(data) != 1 {
				return nil, fmt.Errorf("Qwen cs-data usage Data = %v", data)
			}
			return statusJSONResponse(http.StatusOK, qwenCSDataSuccessBody(
				fmt.Sprintf(`{"per1WeekPercentage":0.21,"per1WeekResetTime":%d}`, resetAt.UnixMilli()),
			), request), nil
		default:
			return nil, fmt.Errorf("unexpected Qwen cs-data api %q", api)
		}
	})
	status, err := service.GetStatus(t.Context(), &authpb.GetStatusRequest{
		Provider: &authpb.ProviderSelection{ConnectionId: id},
	})
	if err != nil {
		t.Fatal(err)
	}
	facts := status.GetResolution().GetKnown()
	if facts == nil || facts.GetUsage() != authpb.ConnectionUsage_CONNECTION_USAGE_QWEN_CLOUD {
		t.Fatalf("Qwen Cloud status usage facts = %+v", facts)
	}
	subscription := status.GetSubscription()
	if !subscription.GetApplicable() || subscription.GetFailure() != nil ||
		subscription.GetPlan() != "standard" ||
		subscription.GetQuotaSource() != authpb.SubscriptionQuotaSource_SUBSCRIPTION_QUOTA_SOURCE_QWEN_CLOUD ||
		len(subscription.GetWindows()) != 1 {
		t.Fatalf("Qwen Cloud Token Plan subscription = %+v", subscription)
	}
	window := subscription.GetWindows()[0]
	if window.GetBucket() != authpb.SubscriptionWindowBucket_SUBSCRIPTION_WINDOW_BUCKET_DEFAULT ||
		window.GetDurationSeconds() != qwenCloudTokenPlanWeeklySeconds ||
		math.Abs(window.GetUsedPercent()-21) > 1e-9 ||
		!window.GetResetAt().AsTime().Equal(resetAt) {
		t.Fatalf("Qwen Cloud Token Plan window = %+v", window)
	}
	if len(requests) != 3 {
		t.Fatalf("Qwen Cloud status made %d requests, want 3", len(requests))
	}
	if requests[0].authorization != "Bearer "+qwenUsageAccessTokenForTest {
		t.Fatalf("Qwen Cloud derived token Authorization = %q", requests[0].authorization)
	}
	for index, wantAPI := range []string{qwenCloudTokenPlanSubscriptionAPI, qwenCloudTokenPlanUsageAPI} {
		request := requests[index+1]
		parsed, err := url.Parse(request.requestURL)
		if err != nil {
			t.Fatal(err)
		}
		query := parsed.Query()
		if request.method != http.MethodPost ||
			len(query) != 3 ||
			parsed.Scheme != "https" || parsed.Host != "ap-southeast-1-cs-data.qwencloud.com" ||
			parsed.Path != "/cli/api.json" ||
			query.Get("action") != qwenCloudGatewayAction ||
			query.Get("product") != qwenCloudGatewayProduct || query.Get("api") != wantAPI {
			t.Fatalf("Qwen cs-data request %d = %+v (%s)", index, request, request.requestURL)
		}
		if request.authorization != "Bearer "+qwenUsageDerivedTokenForTest ||
			request.contentType != "application/x-www-form-urlencoded" ||
			request.userAgent != statusUserAgent {
			t.Fatalf("Qwen cs-data request %d headers = %+v", index, request)
		}
		_, api, data := qwenCSDataFormParams(t, request)
		if api != wantAPI {
			t.Fatalf("Qwen cs-data request %d api = %q, want %q", index, api, wantAPI)
		}
		assertQwenCornerstoneParam(t, data)
	}
}

func TestQwenStatusMissingOrExpiredCredentialRequiresSignIn(t *testing.T) {
	for _, tc := range []struct {
		name       string
		credential *auth.UsageCredential
	}{
		{name: "missing"},
		{name: "expired", credential: &auth.UsageCredential{
			AccessToken: qwenUsageAccessTokenForTest,
			ExpiresAt:   time.Now().UTC().Add(-time.Minute),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service, id := qwenCloudStatusTestService(t, tc.credential)
			requests := 0
			withStatusTransport(t, func(request *http.Request) (*http.Response, error) {
				requests++
				return nil, errors.New("unexpected HTTP request")
			})
			status, err := service.GetStatus(t.Context(), &authpb.GetStatusRequest{
				Provider: &authpb.ProviderSelection{ConnectionId: id},
			})
			if err != nil {
				t.Fatal(err)
			}
			facts := status.GetResolution().GetKnown()
			if facts == nil || facts.GetUsage() != authpb.ConnectionUsage_CONNECTION_USAGE_QWEN_CLOUD {
				t.Fatalf("Qwen Cloud status usage facts = %+v", facts)
			}
			assertQwenUsageFailure(
				t, status.GetSubscription(),
				authpb.SubscriptionFailureClassification_SUBSCRIPTION_FAILURE_CLASSIFICATION_USAGE_SIGN_IN_REQUIRED,
			)
			if requests != 0 {
				t.Fatalf("Qwen Cloud status made %d HTTP requests without a credential", requests)
			}
		})
	}
}

func TestQwenStatusNotLoginedMapsToSignInRequired(t *testing.T) {
	service, id := qwenCloudStatusTestService(t, &auth.UsageCredential{
		AccessToken: qwenUsageAccessTokenForTest,
		ExpiresAt:   time.Now().UTC().Add(time.Hour),
	})
	requests := 0
	withStatusTransport(t, func(request *http.Request) (*http.Response, error) {
		requests++
		if request.URL.Host == "cli.qwencloud.com" {
			return statusJSONResponse(http.StatusOK, qwenDerivedTokenResponseBody(), request), nil
		}
		return statusJSONResponse(http.StatusOK,
			`{"code":"200","successResponse":true,"data":{"success":false,"errorCode":"BailianGateway.Login.NotLogined"}}`,
			request), nil
	})
	status, err := service.GetStatus(t.Context(), &authpb.GetStatusRequest{
		Provider: &authpb.ProviderSelection{ConnectionId: id},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertQwenUsageFailure(
		t, status.GetSubscription(),
		authpb.SubscriptionFailureClassification_SUBSCRIPTION_FAILURE_CLASSIFICATION_USAGE_SIGN_IN_REQUIRED,
	)
	if requests != 2 {
		t.Fatalf("Qwen NotLogined status made %d requests, want 2", requests)
	}
}

func TestQwenStatusTokenPlanFailureBranches(t *testing.T) {
	weeklyUsage := fmt.Sprintf(`{"per1WeekPercentage":0.2,"per1WeekResetTime":%d}`, time.Date(2027, 1, 9, 21, 26, 23, 0, time.UTC).UnixMilli())
	validSubscription := `{"status":"VALID","specCode":"standard"}`
	for _, tc := range []struct {
		name               string
		subscriptionStatus int
		subscriptionBody   string
		usageStatus        int
		usageBody          string
		classification     authpb.SubscriptionFailureClassification
	}{
		{
			name:             "subscription outer code not 200",
			subscriptionBody: `{"code":"400","successResponse":true,"data":{"success":true,"errorCode":"","DataV2":{"ret":["SUCCESS::"],"data":{"code":"SUCCESS","success":true,"data":` + validSubscription + `}}}}`,
		},
		{
			name:             "subscription missing outer code",
			subscriptionBody: `{"successResponse":true,"data":{"success":true,"errorCode":"","DataV2":{"ret":["SUCCESS::"],"data":{"code":"SUCCESS","success":true,"data":` + validSubscription + `}}}}`,
		},
		{
			name:             "subscription outer successResponse false",
			subscriptionBody: `{"code":"200","successResponse":false,"data":{"success":true,"errorCode":"","DataV2":{"ret":["SUCCESS::"],"data":{"code":"SUCCESS","success":true,"data":` + validSubscription + `}}}}`,
		},
		{
			name:             "subscription missing outer successResponse",
			subscriptionBody: `{"code":"200","data":{"success":true,"errorCode":"","DataV2":{"ret":["SUCCESS::"],"data":{"code":"SUCCESS","success":true,"data":` + validSubscription + `}}}}`,
		},
		{
			name:             "subscription missing gateway envelope",
			subscriptionBody: `{"code":"200","successResponse":true}`,
		},
		{
			name:             "subscription gateway missing success",
			subscriptionBody: `{"code":"200","successResponse":true,"data":{"errorCode":"","DataV2":{"ret":["SUCCESS::"],"data":{"code":"SUCCESS","success":true,"data":` + validSubscription + `}}}}`,
		},
		{
			name:             "subscription gateway success false",
			subscriptionBody: `{"code":"200","successResponse":true,"data":{"success":false,"errorCode":"","DataV2":{"ret":["SUCCESS::"],"data":{"code":"SUCCESS","success":true,"data":` + validSubscription + `}}}}`,
		},
		{
			name:             "subscription gateway error code",
			subscriptionBody: `{"code":"200","successResponse":true,"data":{"success":true,"errorCode":"Gateway.Error","DataV2":{"ret":["SUCCESS::"],"data":{"code":"SUCCESS","success":true,"data":` + validSubscription + `}}}}`,
		},
		{
			name:             "subscription missing DataV2",
			subscriptionBody: `{"code":"200","successResponse":true,"data":{"success":true,"errorCode":""}}`,
		},
		{
			name:             "subscription ret not successful",
			subscriptionBody: `{"code":"200","successResponse":true,"data":{"success":true,"errorCode":"","DataV2":{"ret":["FAIL::rejected"],"data":{"code":"SUCCESS","success":true,"data":` + validSubscription + `}}}}`,
		},
		{
			name:             "subscription ret empty",
			subscriptionBody: `{"code":"200","successResponse":true,"data":{"success":true,"errorCode":"","DataV2":{"ret":[],"data":{"code":"SUCCESS","success":true,"data":` + validSubscription + `}}}}`,
		},
		{
			name:             "subscription missing business envelope",
			subscriptionBody: `{"code":"200","successResponse":true,"data":{"success":true,"errorCode":"","DataV2":{"ret":["SUCCESS::"]}}}`,
		},
		{
			name:             "subscription business code not SUCCESS",
			subscriptionBody: qwenCSDataEnvelopeWithBusiness(`{"code":"FAIL","success":true,"data":` + validSubscription + `}`),
		},
		{
			name:             "subscription business missing code",
			subscriptionBody: qwenCSDataEnvelopeWithBusiness(`{"success":true,"data":` + validSubscription + `}`),
		},
		{
			name:             "subscription business success false",
			subscriptionBody: qwenCSDataEnvelopeWithBusiness(`{"code":"SUCCESS","success":false,"data":` + validSubscription + `}`),
		},
		{
			name:             "subscription business missing success",
			subscriptionBody: qwenCSDataEnvelopeWithBusiness(`{"code":"SUCCESS","data":` + validSubscription + `}`),
		},
		{
			name:             "subscription business failed true",
			subscriptionBody: qwenCSDataEnvelopeWithBusiness(`{"code":"SUCCESS","success":true,"failed":true,"data":` + validSubscription + `}`),
		},
		{
			name:             "subscription missing data",
			subscriptionBody: qwenCSDataEnvelopeWithBusiness(`{"code":"SUCCESS","success":true,"failed":false}`),
		},
		{
			name:             "subscription null data",
			subscriptionBody: qwenCSDataSuccessBody(`null`),
		},
		{
			name:             "subscription status not VALID",
			subscriptionBody: qwenCSDataSuccessBody(`{"status":"INVALID","specCode":"standard"}`),
		},
		{
			name:             "subscription missing status",
			subscriptionBody: qwenCSDataSuccessBody(`{"specCode":"standard"}`),
		},
		{
			name:             "subscription blank specCode",
			subscriptionBody: qwenCSDataSuccessBody(`{"status":"VALID","specCode":"  "}`),
		},
		{
			name:             "subscription missing specCode",
			subscriptionBody: qwenCSDataSuccessBody(`{"status":"VALID"}`),
		},
		{
			name:             "usage outer code not 200",
			subscriptionBody: qwenCSDataSuccessBody(validSubscription),
			usageBody:        `{"code":"500","successResponse":true,"data":{"success":true,"errorCode":"","DataV2":{"ret":["SUCCESS::"],"data":{"code":"SUCCESS","success":true,"data":` + weeklyUsage + `}}}}`,
			usageStatus:      http.StatusOK,
		},
		{
			name:             "usage missing data",
			subscriptionBody: qwenCSDataSuccessBody(validSubscription),
			usageBody:        qwenCSDataEnvelopeWithBusiness(`{"code":"SUCCESS","success":true,"failed":false}`),
			usageStatus:      http.StatusOK,
		},
		{
			name:             "usage null data",
			subscriptionBody: qwenCSDataSuccessBody(validSubscription),
			usageBody:        qwenCSDataSuccessBody(`null`),
			usageStatus:      http.StatusOK,
		},
		{
			name:             "usage empty object",
			subscriptionBody: qwenCSDataSuccessBody(validSubscription),
			usageBody:        qwenCSDataSuccessBody(`{}`),
			usageStatus:      http.StatusOK,
		},
		{
			name:             "usage negative percentage",
			subscriptionBody: qwenCSDataSuccessBody(validSubscription),
			usageBody:        qwenCSDataSuccessBody(fmt.Sprintf(`{"per1WeekPercentage":-0.1,"per1WeekResetTime":%d}`, time.Date(2027, 1, 9, 21, 26, 23, 0, time.UTC).UnixMilli())),
			usageStatus:      http.StatusOK,
		},
		{
			name:             "usage percentage above one",
			subscriptionBody: qwenCSDataSuccessBody(validSubscription),
			usageBody:        qwenCSDataSuccessBody(fmt.Sprintf(`{"per1WeekPercentage":1.5,"per1WeekResetTime":%d}`, time.Date(2027, 1, 9, 21, 26, 23, 0, time.UTC).UnixMilli())),
			usageStatus:      http.StatusOK,
		},
		{
			name:             "usage missing reset",
			subscriptionBody: qwenCSDataSuccessBody(validSubscription),
			usageBody:        qwenCSDataSuccessBody(`{"per1WeekPercentage":0.2}`),
			usageStatus:      http.StatusOK,
		},
		{
			name:             "usage zero reset",
			subscriptionBody: qwenCSDataSuccessBody(validSubscription),
			usageBody:        qwenCSDataSuccessBody(`{"per1WeekPercentage":0.2,"per1WeekResetTime":0}`),
			usageStatus:      http.StatusOK,
		},
		{
			name:             "usage negative reset",
			subscriptionBody: qwenCSDataSuccessBody(validSubscription),
			usageBody:        qwenCSDataSuccessBody(`{"per1WeekPercentage":0.2,"per1WeekResetTime":-1}`),
			usageStatus:      http.StatusOK,
		},
		{
			name:             "usage fractional reset",
			subscriptionBody: qwenCSDataSuccessBody(validSubscription),
			usageBody:        qwenCSDataSuccessBody(`{"per1WeekPercentage":0.2,"per1WeekResetTime":1.5}`),
			usageStatus:      http.StatusOK,
		},
		{
			name:             "usage monthly missing reset",
			subscriptionBody: qwenCSDataSuccessBody(validSubscription),
			usageBody:        qwenCSDataSuccessBody(`{"per1WeekPercentage":null,"per1MonthPercentage":0.5}`),
			usageStatus:      http.StatusOK,
		},
		{
			name:             "usage malformed JSON",
			subscriptionBody: qwenCSDataSuccessBody(validSubscription),
			usageBody:        `{`,
			usageStatus:      http.StatusOK,
		},
		{
			name:             "usage gateway NotLogined",
			subscriptionBody: qwenCSDataSuccessBody(validSubscription),
			usageBody:        `{"code":"200","successResponse":true,"data":{"success":false,"errorCode":"BailianGateway.Login.NotLogined"}}`,
			usageStatus:      http.StatusOK,
			classification:   authpb.SubscriptionFailureClassification_SUBSCRIPTION_FAILURE_CLASSIFICATION_USAGE_SIGN_IN_REQUIRED,
		},
		{
			name:             "usage unauthorized",
			subscriptionBody: qwenCSDataSuccessBody(validSubscription),
			usageBody:        `{"error":"unauthorized"}`,
			usageStatus:      http.StatusUnauthorized,
			classification:   authpb.SubscriptionFailureClassification_SUBSCRIPTION_FAILURE_CLASSIFICATION_USAGE_SIGN_IN_REQUIRED,
		},
		{
			name:             "usage forbidden",
			subscriptionBody: qwenCSDataSuccessBody(validSubscription),
			usageBody:        `{"error":"forbidden"}`,
			usageStatus:      http.StatusForbidden,
			classification:   authpb.SubscriptionFailureClassification_SUBSCRIPTION_FAILURE_CLASSIFICATION_USAGE_SIGN_IN_REQUIRED,
		},
		{
			name:             "usage server error",
			subscriptionBody: qwenCSDataSuccessBody(validSubscription),
			usageBody:        `{"error":"upstream failure"}`,
			usageStatus:      http.StatusInternalServerError,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			service, id := qwenCloudStatusTestService(t, &auth.UsageCredential{
				AccessToken: qwenUsageAccessTokenForTest,
				ExpiresAt:   time.Now().UTC().Add(time.Hour),
			})
			requests := 0
			withStatusTransport(t, func(request *http.Request) (*http.Response, error) {
				requests++
				if request.URL.Host == "cli.qwencloud.com" {
					return statusJSONResponse(http.StatusOK, qwenDerivedTokenResponseBody(), request), nil
				}
				captured, err := captureQwenStatusRequest(request)
				if err != nil {
					return nil, err
				}
				_, api, _ := qwenCSDataFormParams(t, captured)
				statusCode := tc.subscriptionStatus
				body := tc.subscriptionBody
				if api == qwenCloudTokenPlanUsageAPI {
					if tc.usageBody == "" {
						return statusJSONResponse(http.StatusInternalServerError, `{"error":"unexpected usage request"}`, request), nil
					}
					statusCode = tc.usageStatus
					body = tc.usageBody
				}
				if statusCode == 0 {
					statusCode = http.StatusOK
				}
				return statusJSONResponse(statusCode, body, request), nil
			})
			status, err := service.GetStatus(t.Context(), &authpb.GetStatusRequest{
				Provider: &authpb.ProviderSelection{ConnectionId: id},
			})
			if err != nil {
				t.Fatal(err)
			}
			assertQwenUsageFailure(t, status.GetSubscription(), tc.classification)
			wantRequests := 2
			if tc.usageBody != "" {
				wantRequests = 3
			}
			if requests != wantRequests {
				t.Fatalf("Qwen Cloud status made %d requests, want %d", requests, wantRequests)
			}
		})
	}
}

func TestQwenTokenPlanUsageWindowSelection(t *testing.T) {
	weeklyReset := time.Date(2027, 1, 5, 8, 0, 0, 0, time.UTC)
	monthlyReset := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name        string
		body        string
		duration    uint32
		usedPercent float64
		resetAt     time.Time
	}{
		{
			name:        "weekly selected over monthly",
			body:        fmt.Sprintf(`{"per1WeekPercentage":0.5,"per1WeekResetTime":%d,"per1MonthPercentage":0.25,"per1MonthResetTime":%d}`, weeklyReset.UnixMilli(), monthlyReset.UnixMilli()),
			duration:    qwenCloudTokenPlanWeeklySeconds,
			usedPercent: 50,
			resetAt:     weeklyReset,
		},
		{
			name:        "monthly selected when weekly is null",
			body:        fmt.Sprintf(`{"per1WeekPercentage":null,"per1MonthPercentage":0.25,"per1MonthResetTime":%d}`, monthlyReset.UnixMilli()),
			duration:    qwenCloudTokenPlanMonthlySeconds,
			usedPercent: 25,
			resetAt:     monthlyReset,
		},
		{
			name:        "zero percent is valid",
			body:        fmt.Sprintf(`{"per1WeekPercentage":0,"per1WeekResetTime":%d}`, weeklyReset.UnixMilli()),
			duration:    qwenCloudTokenPlanWeeklySeconds,
			usedPercent: 0,
			resetAt:     weeklyReset,
		},
		{
			name:        "full percentage is valid",
			body:        fmt.Sprintf(`{"per1MonthPercentage":1,"per1MonthResetTime":%d}`, monthlyReset.UnixMilli()),
			duration:    qwenCloudTokenPlanMonthlySeconds,
			usedPercent: 100,
			resetAt:     monthlyReset,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			window, err := qwenTokenPlanUsageWindow(json.RawMessage(tc.body))
			if err != nil {
				t.Fatalf("parse Qwen Token Plan usage: %v", err)
			}
			if window.GetBucket() != authpb.SubscriptionWindowBucket_SUBSCRIPTION_WINDOW_BUCKET_DEFAULT ||
				window.GetDurationSeconds() != tc.duration ||
				math.Abs(window.GetUsedPercent()-tc.usedPercent) > 1e-9 ||
				!window.GetResetAt().AsTime().Equal(tc.resetAt) {
				t.Fatalf("Qwen Token Plan window = %+v", window)
			}
		})
	}
}

func TestStatusFactsOmitUsageForConnectionsWithoutUsage(t *testing.T) {
	service := NewStatusService(authServiceResolver(t, nil, func(string) (string, bool) { return "key", true }), nil)
	status, err := service.GetStatus(t.Context(), &authpb.GetStatusRequest{
		Provider: &authpb.ProviderSelection{ConnectionId: "api"}, SkipSubscriptionUsage: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	facts := status.GetResolution().GetKnown()
	if facts == nil || facts.Usage != nil {
		t.Fatalf("connection without usage facts = %+v", facts)
	}
}

func openCodeGoStatusTestService(t *testing.T, lookup func(string) (string, bool)) (*StatusService, string) {
	t.Helper()
	resolver := authServiceResolver(t, nil, lookup)
	endpoint := "https://opencode.ai/inference/go/openai/v1"
	environmentVariable := "OPENCODE_API_KEY"
	usage := config.ConnectionUsageOpenCodeGo
	id := config.ConnectionID("opencode-go")
	if err := config.AddProviderConnection(filepath.Join(resolver.root, "config.toml"), id, config.ProviderConnection{
		Protocol:            config.ConnectionResponses,
		Endpoint:            &endpoint,
		EnvironmentVariable: &environmentVariable,
		Usage:               &usage,
	}); err != nil {
		t.Fatal(err)
	}
	return NewStatusService(resolver, nil), string(id)
}

func grokStatusTestService(t *testing.T, protocol config.ConnectionProtocol) (*StatusService, string) {
	t.Helper()
	id := config.ConnectionID(protocol)
	manager := auth.NewManager(auth.NewMemoryStore(auth.EmptyState()), nil)
	if err := manager.SaveOAuth(t.Context(), id, auth.OAuthMethod{
		AccessToken: "selected-grok-token",
		AccountID:   "must-not-send-chatgpt-account",
	}); err != nil {
		t.Fatal(err)
	}
	resolver := authServiceResolver(t, manager, nil)
	if err := config.AddProviderConnection(filepath.Join(resolver.root, "config.toml"), id, config.ProviderConnection{
		Protocol: protocol,
	}); err != nil {
		t.Fatal(err)
	}
	return NewStatusService(resolver, nil), string(id)
}

func withStatusTransport(t *testing.T, transport httpclient.RoundTripFunc) {
	t.Helper()
	previous := http.DefaultTransport
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = previous })
}

func statusJSONResponse(statusCode int, body string, request *http.Request) *http.Response {
	return &http.Response{
		StatusCode: statusCode,
		Status:     fmt.Sprintf("%d %s", statusCode, http.StatusText(statusCode)),
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    request,
	}
}

func authStatusTestString(value string) *string {
	return &value
}
