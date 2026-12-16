package llm

import (
	"bytes"
	"context"
	"core/internal/testharness/httpclient"
	"core/shared/config"
	"core/shared/textutil"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

type customHeaderAuth struct {
	header  string
	headers http.Header
	mode    OpenAIAuthMode
}

func (a customHeaderAuth) ResolveDispatchAuth(context.Context) (*DispatchAuth, error) {
	return &DispatchAuth{Header: a.header, Headers: a.headers, Mode: a.mode}, nil
}

type countingAuth struct {
	calls atomic.Int32
}

func (a *countingAuth) ResolveDispatchAuth(context.Context) (*DispatchAuth, error) {
	a.calls.Add(1)
	return &DispatchAuth{Header: "Bearer token"}, nil
}

type countingOAuthAuth struct {
	countingAuth
}

func (a *countingOAuthAuth) ResolveDispatchAuth(context.Context) (*DispatchAuth, error) {
	a.calls.Add(1)
	return &DispatchAuth{Header: "Bearer token", Mode: OpenAIAuthMode{IsOAuth: true, AccountID: "account-1"}}, nil
}

func TestOpenAIDispatchRejectsInvalidSessionBeforeAuth(t *testing.T) {
	methods := map[string]func(*HTTPTransport, *string) error{
		"generate": func(transport *HTTPTransport, sessionID *string) error {
			_, err := transport.Generate(context.Background(), ResponsesRequest{Model: "gpt-6-sol", ToolChoiceMode: ToolChoiceModeAutomatic, SessionID: sessionID, ReasoningEffort: "high"}, StreamCallbacks{})
			return err
		},
		"compact": func(transport *HTTPTransport, sessionID *string) error {
			_, err := transport.Compact(context.Background(), ResponsesRequest{Model: "gpt-6-sol", ToolChoiceMode: ToolChoiceModeAutomatic, SessionID: sessionID, ReasoningEffort: "high"})
			return err
		},
	}
	invalidSessionIDs := map[string]*string{
		"missing": nil, "present empty": textutil.Value(""), "leading SP": textutil.Value(" session-1"),
		"trailing HTAB": textutil.Value("session-1\t"), "control byte": textutil.Value("session-\n1"),
	}
	authModes := map[string]func() (*HTTPTransport, func() int32){
		"api key": func() (*HTTPTransport, func() int32) {
			auth := &countingAuth{}
			return newTestHTTPTransport(t, auth, testConnectionRegistration(t, config.ProviderConnection{Protocol: config.ConnectionResponses, Endpoint: textutil.Value(defaultOpenAIBaseURL)})), auth.calls.Load
		},
		"OAuth": func() (*HTTPTransport, func() int32) {
			auth := &countingOAuthAuth{}
			return newTestHTTPTransport(t, auth, testConnectionRegistration(t, config.ProviderConnection{Protocol: config.ConnectionChatGPT})), auth.calls.Load
		},
		"anonymous explicit base": func() (*HTTPTransport, func() int32) {
			transport := newTestHTTPTransport(t, nil, testConnectionRegistration(t, config.ProviderConnection{Protocol: config.ConnectionResponses, Endpoint: textutil.Value("https://compatible.example/v1")}))
			return transport, func() int32 { return 0 }
		},
	}
	for authName, newTransport := range authModes {
		for methodName, dispatch := range methods {
			for invalidName, sessionID := range invalidSessionIDs {
				t.Run(authName+"/"+methodName+"/"+invalidName, func(t *testing.T) {
					transport, authCalls := newTransport()
					networkCalls := atomic.Int32{}
					transport.Client = &http.Client{Transport: httpclient.RoundTripFunc(func(*http.Request) (*http.Response, error) {
						networkCalls.Add(1)
						return nil, errors.New("unexpected network request")
					})}
					err := dispatch(transport, sessionID)
					if !errors.Is(err, ErrInvalidRequest) {
						t.Fatalf("error = %v, want invalid Session ID", err)
					}
					if got := authCalls(); got != 0 {
						t.Fatalf("auth calls = %d, want 0", got)
					}
					if got := networkCalls.Load(); got != 0 {
						t.Fatalf("network calls = %d, want 0", got)
					}
				})
			}
		}
	}
}

func TestOAuthGenerateSendsCanonicalCodexIdentityAuthAndRoutingTiers(t *testing.T) {
	var capturedHeaders http.Header
	var capturedBody map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedHeaders = r.Header.Clone()
		serveResponsesTestWebsocket(t, w, r, func(raw json.RawMessage) []string {
			if err := json.Unmarshal(raw, &capturedBody); err != nil {
				t.Error(err)
			}
			return []string{completedResponseSSEJSON}
		})
	}))
	t.Cleanup(server.Close)

	dispatch, err := NewCodexDispatchContext(CodexDispatchFacts{
		SessionID:            "session-1",
		StepID:               "step-1",
		CompactionGeneration: 2,
		RequestKind:          CodexRequestKindTurn.Optional(),
	})
	if err != nil {
		t.Fatalf("dispatch context: %v", err)
	}
	transport := newTestHTTPTransport(t, oauthStaticAuth{}, testConnectionRegistration(t, config.ProviderConnection{Protocol: config.ConnectionChatGPT}))

	transport.Client = newRewritingHTTPClient(t, server)

	request := ResponsesRequest{
		Model:          "gpt-5.6-sol",
		ToolChoiceMode: ToolChoiceModeAutomatic,
		SessionID:      textutil.Value("session-1"),
		CodexDispatch:  dispatch, ReasoningEffort: "high",
	}
	_, err = transport.Generate(context.Background(), request, StreamCallbacks{})
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if got := capturedHeaders.Get("x-codex-routing-hint"); got != "model=gpt-5.6-sol" {
		t.Fatalf("standard routing hint = %q, want model only", got)
	}
	if _, exists := capturedBody["service_tier"]; exists {
		t.Fatalf("standard service_tier = %#v, want omitted", capturedBody["service_tier"])
	}
	if _, exists := capturedBody["stream"]; exists {
		t.Fatal("WebSocket create must omit the HTTP stream option")
	}
	assertCanonicalGenerationMetadata(t, capturedBody)
	request.FastMode = true
	if _, err = transport.Generate(context.Background(), request, StreamCallbacks{}); err != nil {
		t.Fatalf("fast generate: %v", err)
	}
	if got := capturedHeaders.Get("session-id"); got != "session-1" {
		t.Fatalf("session-id = %q, want session-1", got)
	}
	if got := capturedHeaders.Get("session_id"); got != "" {
		t.Fatalf("legacy session_id = %q, want absent", got)
	}
	if got := capturedHeaders.Get("x-codex-routing-hint"); got != "model=gpt-5.6-sol" {
		t.Fatalf("opening routing hint changed: %q", got)
	}
	if authorization, account, originator, userAgent := capturedHeaders.Get("Authorization"),
		capturedHeaders.Get("ChatGPT-Account-Id"), capturedHeaders.Get("originator"), capturedHeaders.Get("User-Agent"); authorization != "Bearer token" || account != "acc-1" ||
		originator != transport.ProviderIdentifier || userAgent != transport.providerUserAgent() {
		t.Fatalf("OAuth identity headers = (%q, %q, %q, %q), want resolved auth, account, originator, and User-Agent",
			authorization, account, originator, userAgent)
	}
	if got := capturedBody["service_tier"]; got != "priority" {
		t.Fatalf("service_tier = %#v, want priority", got)
	}
	if _, exists := capturedBody["stream"]; exists {
		t.Fatal("WebSocket create must omit the HTTP stream option")
	}
	assertCanonicalGenerationMetadata(t, capturedBody)
}

func TestOAuthExplicitCompatibleEndpointSendsCommonIdentityWithoutCodexMetadata(t *testing.T) {
	var capturedHeaders http.Header
	var capturedBody map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedHeaders = r.Header.Clone()
		if err := json.NewDecoder(r.Body).Decode(&capturedBody); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeCompletedResponseSSE(w)
	}))
	t.Cleanup(server.Close)

	transport := newTestHTTPTransport(t, oauthStaticAuth{}, testConnectionRegistration(t, config.ProviderConnection{Protocol: config.ConnectionResponses, Endpoint: textutil.Value(server.URL)}))
	transport.Client = server.Client()

	if _, err := transport.Generate(context.Background(), ResponsesRequest{
		Model:          "gpt-5.6-sol",
		SessionID:      textutil.Value("session-1"),
		ToolChoiceMode: ToolChoiceModeAutomatic, ReasoningEffort: "high",
	}, StreamCallbacks{}); err != nil {
		t.Fatalf("generate: %v", err)
	}
	if got := capturedHeaders.Get("session-id"); got != "session-1" {
		t.Fatalf("session-id = %q, want session-1", got)
	}
	if got := capturedHeaders.Get("x-codex-routing-hint"); got != "" {
		t.Fatalf("Codex routing hint = %q, want absent", got)
	}
	if got := capturedHeaders.Get(codexTurnStateHeader); got != "" {
		t.Fatalf("Codex turn state = %q, want absent", got)
	}
	if _, exists := capturedBody["client_metadata"]; exists {
		t.Fatalf("client_metadata = %#v, want absent", capturedBody["client_metadata"])
	}
}

func assertCanonicalGenerationMetadata(t *testing.T, body map[string]any) {
	t.Helper()
	metadata := requireCodexTurnMetadata(t, body)
	if metadata["session_id"] != "session-1" || metadata["thread_id"] != "session-1" ||
		metadata["turn_id"] != "step-1" || metadata["window_id"] != "session-1:2" ||
		metadata["request_kind"] != "turn" {
		t.Fatalf("turn metadata = %#v, want canonical identity", metadata)
	}
}

func requireCodexTurnMetadata(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	clientMetadata, ok := body["client_metadata"].(map[string]any)
	if !ok {
		t.Fatalf("client_metadata = %#v, want object", body["client_metadata"])
	}
	rawMetadata, ok := clientMetadata["x-codex-turn-metadata"].(string)
	if !ok {
		t.Fatalf("turn metadata = %#v, want JSON string", clientMetadata["x-codex-turn-metadata"])
	}
	var metadata map[string]any
	if err := json.Unmarshal([]byte(rawMetadata), &metadata); err != nil {
		t.Fatalf("decode turn metadata: %v", err)
	}
	return metadata
}

func TestOAuthDispatchRejectsUnrepresentableRoutingModelBeforeProviderHTTP(t *testing.T) {
	methods := map[string]func(*HTTPTransport, string, *CodexDispatchContext) error{
		"generate": func(transport *HTTPTransport, model string, dispatch *CodexDispatchContext) error {
			_, err := transport.Generate(context.Background(), ResponsesRequest{Model: model, ToolChoiceMode: ToolChoiceModeAutomatic, SessionID: textutil.Value("session-1"), CodexDispatch: dispatch}, StreamCallbacks{})
			return err
		},
		"compact": func(transport *HTTPTransport, model string, dispatch *CodexDispatchContext) error {
			_, err := transport.Compact(context.Background(), ResponsesRequest{Model: model, ToolChoiceMode: ToolChoiceModeAutomatic, SessionID: textutil.Value("session-1"), CodexDispatch: dispatch})
			return err
		},
	}
	invalidModels := map[string]string{
		"empty": "", "leading SP": " gpt-6-sol", "trailing HTAB": "gpt-6-sol\t",
		"semicolon": "gpt-6-sol;tier=priority", "control byte": "gpt-\n6-sol",
	}
	for methodName, dispatchRequest := range methods {
		for invalidName, model := range invalidModels {
			t.Run(methodName+"/"+invalidName, func(t *testing.T) {
				dispatch, err := NewCodexDispatchContext(CodexDispatchFacts{
					SessionID:   "session-1",
					StepID:      "step-1",
					RequestKind: CodexRequestKindTurn.Optional(),
				})
				if err != nil {
					t.Fatalf("dispatch context: %v", err)
				}
				networkCalls := atomic.Int32{}
				transport := newTestHTTPTransport(t, oauthStaticAuth{}, testConnectionRegistration(t, config.ProviderConnection{Protocol: config.ConnectionChatGPT}))

				transport.Client = &http.Client{Transport: httpclient.RoundTripFunc(func(*http.Request) (*http.Response, error) {
					networkCalls.Add(1)
					return nil, errors.New("unexpected network request")
				})}

				err = dispatchRequest(transport, model, dispatch)
				if !errors.Is(err, ErrInvalidRequest) {
					t.Fatalf("error = %v, want invalid routing model", err)
				}
				if got := networkCalls.Load(); got != 0 {
					t.Fatalf("network calls = %d, want 0", got)
				}
			})
		}
	}
}

func TestOAuthDispatchRejectsMissingCodexContextBeforeProviderHTTP(t *testing.T) {
	methods := map[string]func(*HTTPTransport) error{
		"generate": func(transport *HTTPTransport) error {
			_, err := transport.Generate(context.Background(), ResponsesRequest{Model: "unknown-model", ToolChoiceMode: ToolChoiceModeAutomatic, SessionID: textutil.Value("session-1")}, StreamCallbacks{})
			return err
		},
		"compact": func(transport *HTTPTransport) error {
			_, err := transport.Compact(context.Background(), ResponsesRequest{Model: "unknown-model", ToolChoiceMode: ToolChoiceModeAutomatic, SessionID: textutil.Value("session-1")})
			return err
		},
	}
	for name, dispatch := range methods {
		t.Run(name, func(t *testing.T) {
			networkCalls := atomic.Int32{}
			transport := newTestHTTPTransport(t, oauthStaticAuth{}, testConnectionRegistration(t, config.ProviderConnection{Protocol: config.ConnectionChatGPT}))

			transport.Client = &http.Client{Transport: httpclient.RoundTripFunc(func(*http.Request) (*http.Response, error) {
				networkCalls.Add(1)
				return nil, errors.New("unexpected network request")
			})}

			err := dispatch(transport)
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("error = %v, want missing Codex dispatch context", err)
			}
			if got := networkCalls.Load(); got != 0 {
				t.Fatalf("network calls = %d, want 0", got)
			}
		})
	}
}

func TestGenerateMergesConnectionCustomHeadersWithDeterministicPrecedence(t *testing.T) {
	captured := make(chan http.Header, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured <- r.Header.Clone()
		if err := json.NewDecoder(r.Body).Decode(&map[string]any{}); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeCompletedResponseSSE(w)
	}))
	t.Cleanup(server.Close)

	auth := customHeaderAuth{
		header: "Bearer token",
		headers: http.Header{
			"x-opencode-session": {"opencode-session-constant"},
			"Authorization":      {"Bearer custom-attempt"},
			"originator":         {"custom-originator"},
			"session-id":         {"custom-session"},
			"User-Agent":         {"custom-agent"},
		},
	}
	transport := newTestHTTPTransport(t, auth, testConnectionRegistration(t, config.ProviderConnection{Protocol: config.ConnectionResponses, Endpoint: textutil.Value(server.URL)}))
	transport.Client = server.Client()
	transport.ProviderIdentifier = "acme_agent"

	if _, err := transport.Generate(context.Background(), ResponsesRequest{
		Model: "gpt-6-sol", ReasoningEffort: "high", ToolChoiceMode: ToolChoiceModeAutomatic, SessionID: textutil.Value("session-1"),
		Items: PrepareResponsesInputItems([]ResponseItem{{Type: ResponseItemTypeMessage, Role: textutil.Value(RoleUser), Content: textutil.Value("hello")}}),
	}, StreamCallbacks{}); err != nil {
		t.Fatalf("generate: %v", err)
	}
	headers := <-captured
	if got := headers.Get("x-opencode-session"); got != "opencode-session-constant" {
		t.Fatalf("x-opencode-session = %q, want configured custom header", got)
	}
	if got := headers.Get("Authorization"); got != "Bearer token" {
		t.Fatalf("Authorization = %q, want auth-layer credential", got)
	}
	if got := headers.Get("originator"); got != "acme_agent" {
		t.Fatalf("originator = %q, want provider policy override", got)
	}
	if got := headers.Get("session-id"); got != "session-1" {
		t.Fatalf("session-id = %q, want provider policy session header", got)
	}
	if got, want := headers.Get("User-Agent"), "acme_agent/"+config.Version; got != want {
		t.Fatalf("User-Agent = %q, want %q", got, want)
	}
}

func TestGenerateSendsCustomHeadersWithoutAuthorizationForAuthlessDispatch(t *testing.T) {
	captured := make(chan http.Header, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured <- r.Header.Clone()
		if err := json.NewDecoder(r.Body).Decode(&map[string]any{}); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeCompletedResponseSSE(w)
	}))
	t.Cleanup(server.Close)

	auth := customHeaderAuth{headers: http.Header{"x-opencode-session": {"opencode-session-constant"}}}
	transport := newTestHTTPTransport(t, auth, testConnectionRegistration(t, config.ProviderConnection{Protocol: config.ConnectionResponses, Endpoint: textutil.Value(server.URL)}))
	transport.Client = server.Client()

	if _, err := transport.Generate(context.Background(), ResponsesRequest{
		Model: "gpt-6-sol", ReasoningEffort: "high", ToolChoiceMode: ToolChoiceModeAutomatic, SessionID: textutil.Value("session-1"),
		Items: PrepareResponsesInputItems([]ResponseItem{{Type: ResponseItemTypeMessage, Role: textutil.Value(RoleUser), Content: textutil.Value("hello")}}),
	}, StreamCallbacks{}); err != nil {
		t.Fatalf("generate: %v", err)
	}
	headers := <-captured
	if got := headers.Get("x-opencode-session"); got != "opencode-session-constant" {
		t.Fatalf("x-opencode-session = %q, want configured custom header", got)
	}
	if values := headers.Values("Authorization"); len(values) != 0 {
		t.Fatalf("Authorization = %q, want absent for auth-less dispatch", values)
	}
}

func TestGenerateRejectsDispatchWithoutCredentialOrHeaders(t *testing.T) {
	networkCalls := atomic.Int32{}
	transport := newTestHTTPTransport(t, customHeaderAuth{}, testConnectionRegistration(t, config.ProviderConnection{Protocol: config.ConnectionResponses, Endpoint: textutil.Value("https://compatible.example/v1")}))
	transport.Client = &http.Client{Transport: httpclient.RoundTripFunc(func(*http.Request) (*http.Response, error) {
		networkCalls.Add(1)
		return nil, errors.New("unexpected network request")
	})}

	_, err := transport.Generate(context.Background(), ResponsesRequest{
		Model: "gpt-6-sol", ReasoningEffort: "high", ToolChoiceMode: ToolChoiceModeAutomatic, SessionID: textutil.Value("session-1"),
		Items: PrepareResponsesInputItems([]ResponseItem{{Type: ResponseItemTypeMessage, Role: textutil.Value(RoleUser), Content: textutil.Value("hello")}}),
	}, StreamCallbacks{})
	if !IsAuthenticationError(err) {
		t.Fatalf("error = %v, want authentication error", err)
	}
	if got := networkCalls.Load(); got != 0 {
		t.Fatalf("network calls = %d, want 0", got)
	}
}

func TestSequentialSessionRequestsKeepStableCustomSessionHeader(t *testing.T) {
	captured := make(chan http.Header, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured <- r.Header.Clone()
		if err := json.NewDecoder(r.Body).Decode(&map[string]any{}); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeCompletedResponseSSE(w)
	}))
	t.Cleanup(server.Close)

	auth := customHeaderAuth{
		header:  "Bearer token",
		headers: http.Header{"x-opencode-session": {"opencode-session-constant"}},
	}
	transport := newTestHTTPTransport(t, auth, testConnectionRegistration(t, config.ProviderConnection{Protocol: config.ConnectionResponses, Endpoint: textutil.Value(server.URL)}))
	transport.Client = server.Client()

	request := ResponsesRequest{
		Model: "gpt-6-sol", ReasoningEffort: "high", ToolChoiceMode: ToolChoiceModeAutomatic, SessionID: textutil.Value("session-1"),
		Items: PrepareResponsesInputItems([]ResponseItem{{Type: ResponseItemTypeMessage, Role: textutil.Value(RoleUser), Content: textutil.Value("hello")}}),
	}
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := transport.Generate(context.Background(), request, StreamCallbacks{}); err != nil {
			t.Fatalf("generate %d: %v", attempt, err)
		}
	}
	first, second := <-captured, <-captured
	if first.Get("x-opencode-session") != "opencode-session-constant" || second.Get("x-opencode-session") != "opencode-session-constant" {
		t.Fatalf("session header values = %q, %q; want stable configured value", first.Get("x-opencode-session"), second.Get("x-opencode-session"))
	}
}

func TestCompactRetainsConnectionCustomHeaders(t *testing.T) {
	captured := make(chan http.Header, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured <- r.Header.Clone()
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"compaction\",\"id\":\"cmp_1\",\"encrypted_content\":\"enc_1\"}}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15},\"output\":[{\"type\":\"compaction\",\"id\":\"cmp_1\",\"encrypted_content\":\"enc_1\"}]}}\n\n"))
	}))
	t.Cleanup(server.Close)

	auth := customHeaderAuth{
		header:  "Bearer token",
		headers: http.Header{"x-opencode-session": {"opencode-session-constant"}},
	}
	transport := newTestHTTPTransport(t, auth, testConnectionRegistration(t, config.ProviderConnection{Protocol: config.ConnectionResponses, Endpoint: textutil.Value(defaultOpenAIBaseURL)}))
	transport.Client = newRewritingHTTPClient(t, server)

	if _, err := transport.Compact(context.Background(), ResponsesRequest{
		Model: "gpt-6-sol", ReasoningEffort: "high", ToolChoiceMode: ToolChoiceModeAutomatic, SessionID: textutil.Value("session-1"),
		Items: PrepareResponsesInputItems([]ResponseItem{{Type: ResponseItemTypeMessage, Role: textutil.Value(RoleUser), Content: textutil.Value("hello")}}),
	}); err != nil {
		t.Fatalf("compact: %v", err)
	}
	headers := <-captured
	if got := headers.Get("x-opencode-session"); got != "opencode-session-constant" {
		t.Fatalf("compact x-opencode-session = %q, want configured custom header", got)
	}
	if got := headers.Get("Authorization"); got != "Bearer token" {
		t.Fatalf("compact Authorization = %q, want auth-layer credential", got)
	}
	if got, want := headers.Get("User-Agent"), transport.providerUserAgent(); got != want {
		t.Fatalf("compact User-Agent = %q, want %q", got, want)
	}
}

func TestProviderErrorAndDebugLogsDoNotExposeCustomHeaderValues(t *testing.T) {
	const secret = "opencode-session-secret-value"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":{"message":"bad request","code":"invalid_request"}}`, http.StatusBadRequest)
	}))
	t.Cleanup(server.Close)

	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	auth := customHeaderAuth{
		header:  "Bearer token",
		headers: http.Header{"x-opencode-session": {secret}},
	}
	transport := newTestHTTPTransport(t, auth, testConnectionRegistration(t, config.ProviderConnection{Protocol: config.ConnectionResponses, Endpoint: textutil.Value(server.URL)}))
	transport.Client = server.Client()
	transport.Debug = true

	_, err := transport.Generate(context.Background(), ResponsesRequest{
		Model: "gpt-6-sol", ReasoningEffort: "high", ToolChoiceMode: ToolChoiceModeAutomatic, SessionID: textutil.Value("session-1"),
		Items: PrepareResponsesInputItems([]ResponseItem{{Type: ResponseItemTypeMessage, Role: textutil.Value(RoleUser), Content: textutil.Value("hello")}}),
	}, StreamCallbacks{})
	if err == nil {
		t.Fatal("generate unexpectedly succeeded")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error %q leaked custom header value", err.Error())
	}
	if logs.Len() == 0 {
		t.Fatal("expected debug logs from failed attempt")
	}
	if strings.Contains(logs.String(), secret) {
		t.Fatalf("debug logs leaked custom header value")
	}
}
