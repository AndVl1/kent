package authservice

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"core/internal/testharness/httpclient"
	"core/server/authmanager"
	"core/shared/config"
	authpb "core/shared/protoapi/gen/kent/api/auth"
	"core/shared/serverapi"

	"github.com/google/uuid"
	"google.golang.org/protobuf/encoding/protojson"
)

const qwenUsageLoginConfig = `
connection = "qwen"
[connections.qwen]
protocol = "responses"
endpoint = "https://example.invalid/v1"
environment_variable = "OPENCODE_API_KEY"
usage = "qwen-cloud"
[connections.qwen2]
protocol = "responses"
endpoint = "https://example.invalid/v1"
environment_variable = "OPENCODE_API_KEY"
usage = "qwen-cloud"
[connections.opencode]
protocol = "responses"
endpoint = "https://example.invalid/v1"
environment_variable = "OPENCODE_API_KEY"
usage = "opencode-go"
[connections.plain]
protocol = "responses"
endpoint = "http://localhost:1234"
environment_variable = "SERVER_KEY"
[connections.chat]
protocol = "chatgpt-codex"
`

const (
	usageLoginDeviceToken  = "device-token-secret"
	usageLoginAccessToken  = "usage-access-secret"
	usageLoginVerification = "https://chat.qwen.ai/device?code=abc"
	qwenPendingBody        = `{"Success":true,"Data":{"Status":"authorization_pending"}}`
	qwenSlowDownBody       = `{"Success":true,"Data":{"Status":"slow_down"}}`
	qwenDeniedBody         = `{"Success":true,"Data":{"Status":"access_denied"}}`
	qwenExpiredBody        = `{"status":"expired_token"}`
	usageLoginPollUUID     = "123e4567-e89b-42d3-a456-426614174000"
)

func qwenDeviceCodeBody() string {
	return `{"Success":true,"Data":{"Token":"` + usageLoginDeviceToken +
		`","VerificationUrl":"` + usageLoginVerification + `","ExpiresIn":900,"Interval":5}}`
}

func qwenCompleteBody(expiresAt time.Time) string {
	return `{"Success":true,"Data":{"Status":"complete","Credentials":{"AccessToken":"` +
		usageLoginAccessToken + `","ExpireTime":"` + expiresAt.UTC().Format(time.RFC3339) + `"}}}`
}

func newUsageLoginFixture(t *testing.T, configText string, handler http.HandlerFunc) (*BootstrapService, *auth.Manager) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "config.toml"), []byte(configText), 0o600); err != nil {
		t.Fatal(err)
	}
	manager := auth.NewManager(auth.NewMemoryStore(auth.EmptyState()), nil)
	resolver := NewConnectionResolver(root, manager, func(string) (string, bool) {
		return "inference-key", true
	}, config.Loaders{})
	service := NewBootstrapService(t.Context(), resolver, auth.OpenAIOAuthOptions{
		HTTPClient: &http.Client{Transport: httpclient.NewURLRewriteTransport(target, server.Client().Transport, "")},
	})
	return service, manager
}

func requireUsageLoginConnectionFailure(t *testing.T, err error, reason authpb.ConnectionFailureReason, connectionID string) {
	t.Helper()
	var failure *serverapi.ConnectionFailure
	if !errors.As(err, &failure) {
		t.Fatalf("error = %v, want connection failure %s for %q", err, reason, connectionID)
	}
	if failure.Details.GetReason() != reason || failure.Details.GetConnectionId() != connectionID {
		t.Fatalf("connection failure = %+v, want reason %s and connection %q", failure.Details, reason, connectionID)
	}
}

func assertUsageLoginNoSecret(t *testing.T, label string, text string) {
	t.Helper()
	for _, secret := range []string{usageLoginDeviceToken, usageLoginAccessToken, "code_verifier"} {
		if strings.Contains(text, secret) {
			t.Fatalf("%s leaked %q: %s", label, secret, text)
		}
	}
}

func TestUsageLoginRejectsUnsupportedConnections(t *testing.T) {
	var requests atomic.Int32
	service, manager := newUsageLoginFixture(t, qwenUsageLoginConfig, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	})
	tests := []struct {
		connectionID string
		reason       authpb.ConnectionFailureReason
	}{
		{connectionID: "missing", reason: authpb.ConnectionFailureReason_CONNECTION_FAILURE_REASON_NOT_FOUND},
		{connectionID: "opencode", reason: authpb.ConnectionFailureReason_CONNECTION_FAILURE_REASON_NOT_SUBSCRIPTION},
		{connectionID: "plain", reason: authpb.ConnectionFailureReason_CONNECTION_FAILURE_REASON_NOT_SUBSCRIPTION},
		{connectionID: "chat", reason: authpb.ConnectionFailureReason_CONNECTION_FAILURE_REASON_NOT_SUBSCRIPTION},
	}
	for _, test := range tests {
		t.Run(test.connectionID, func(t *testing.T) {
			_, err := service.StartUsageLogin(t.Context(), &authpb.StartUsageLoginRequest{ConnectionId: test.connectionID})
			requireUsageLoginConnectionFailure(t, err, test.reason, test.connectionID)
			_, err = service.PollUsageLogin(t.Context(), &authpb.PollUsageLoginRequest{
				ConnectionId: test.connectionID, LoginId: usageLoginPollUUID,
			})
			requireUsageLoginConnectionFailure(t, err, test.reason, test.connectionID)
		})
	}
	if requests.Load() != 0 {
		t.Fatalf("unsupported connections issued %d HTTP requests", requests.Load())
	}
	state, err := manager.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if state.QwenDeviceClientID != nil {
		t.Fatalf("unsupported connection created device client ID %q", *state.QwenDeviceClientID)
	}
}

func TestUsageLoginRequiresCredentialStore(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "config.toml"), []byte(qwenUsageLoginConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	service := NewBootstrapService(t.Context(), NewConnectionResolver(root, nil, nil, config.Loaders{}), auth.OpenAIOAuthOptions{})
	_, err := service.StartUsageLogin(t.Context(), &authpb.StartUsageLoginRequest{ConnectionId: "qwen"})
	requireUsageLoginConnectionFailure(t, err, authpb.ConnectionFailureReason_CONNECTION_FAILURE_REASON_SIGN_IN_REQUIRED, "qwen")
}

func TestUsageLoginStartReturnsInstructionsWithoutSecrets(t *testing.T) {
	var mu sync.Mutex
	var startQueries []url.Values
	var startMethods, startPaths []string
	service, manager := newUsageLoginFixture(t, qwenUsageLoginConfig, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cli/device/code" {
			t.Errorf("unexpected device start path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		mu.Lock()
		startQueries = append(startQueries, r.URL.Query())
		startMethods = append(startMethods, r.Method)
		startPaths = append(startPaths, r.URL.Path)
		mu.Unlock()
		_, _ = w.Write([]byte(qwenDeviceCodeBody()))
	})
	before := time.Now().UTC()
	first, err := service.StartUsageLogin(t.Context(), &authpb.StartUsageLoginRequest{ConnectionId: "qwen"})
	if err != nil {
		t.Fatal(err)
	}
	if first.ConnectionId != "qwen" || first.VerificationUrl != usageLoginVerification || first.PollIntervalSeconds != 5 {
		t.Fatalf("first instructions = %+v", first)
	}
	parsedLoginID, err := uuid.Parse(first.LoginId)
	if err != nil || parsedLoginID.Version() != 4 {
		t.Fatalf("login ID %q is not a UUID v4: %v", first.LoginId, err)
	}
	if first.ExpiresAt == nil {
		t.Fatal("instructions omitted expiry")
	}
	expiresAt := first.ExpiresAt.AsTime()
	if expiresAt.Before(before.Add(895*time.Second)) || expiresAt.After(time.Now().UTC().Add(905*time.Second)) {
		t.Fatalf("expires_at = %v, want about 900s from now", expiresAt)
	}
	encoded, err := protojson.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	assertUsageLoginNoSecret(t, "start instructions", string(encoded))

	second, err := service.StartUsageLogin(t.Context(), &authpb.StartUsageLoginRequest{ConnectionId: "qwen"})
	if err != nil {
		t.Fatal(err)
	}
	if second.LoginId == first.LoginId {
		t.Fatal("replacing pending login reused the first login ID")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(startQueries) != 2 {
		t.Fatalf("device start requests = %d, want 2", len(startQueries))
	}
	for index, query := range startQueries {
		if startMethods[index] != http.MethodPost || startPaths[index] != "/cli/device/code" {
			t.Fatalf("device start request %d = %s %s", index, startMethods[index], startPaths[index])
		}
		if query.Get("code_challenge_method") != "S256" || query.Get("code_challenge") == "" {
			t.Fatalf("device start query %d = %v", index, query)
		}
		if query.Get("code_verifier") != "" {
			t.Fatalf("device start query %d exposed the PKCE verifier", index)
		}
	}
	clientID := startQueries[0].Get("client_id")
	if parsed, err := uuid.Parse(clientID); err != nil || parsed.Version() != 4 {
		t.Fatalf("device client_id %q is not a UUID v4: %v", clientID, err)
	}
	if startQueries[1].Get("client_id") != clientID {
		t.Fatalf("device client_id changed between logins: %q vs %q", startQueries[0].Get("client_id"), startQueries[1].Get("client_id"))
	}
	state, err := manager.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if state.QwenDeviceClientID == nil || *state.QwenDeviceClientID != clientID {
		t.Fatalf("persisted device client ID = %v, want %q", state.QwenDeviceClientID, clientID)
	}
}

func TestUsageLoginPollStatusTransitions(t *testing.T) {
	tests := []struct {
		name               string
		body               string
		wantState          authpb.UsageLoginState
		wantInterval       *int64
		secondBody         string
		wantSecondState    authpb.UsageLoginState
		wantSecondInterval *int64
		wantTokenRequests  int32
	}{
		{
			name: "pending", body: qwenPendingBody, wantState: authpb.UsageLoginState_USAGE_LOGIN_STATE_PENDING,
			secondBody: qwenPendingBody, wantSecondState: authpb.UsageLoginState_USAGE_LOGIN_STATE_PENDING,
			wantTokenRequests: 2,
		},
		{
			name: "slow down updates interval", body: qwenSlowDownBody, wantState: authpb.UsageLoginState_USAGE_LOGIN_STATE_PENDING,
			wantInterval: int64Value(10), secondBody: qwenSlowDownBody,
			wantSecondState: authpb.UsageLoginState_USAGE_LOGIN_STATE_PENDING, wantSecondInterval: int64Value(15),
			wantTokenRequests: 2,
		},
		{
			name: "denied is terminal", body: qwenDeniedBody, wantState: authpb.UsageLoginState_USAGE_LOGIN_STATE_DENIED,
			wantSecondState: authpb.UsageLoginState_USAGE_LOGIN_STATE_DENIED, wantTokenRequests: 1,
		},
		{
			name: "upstream expiry is terminal", body: qwenExpiredBody, wantState: authpb.UsageLoginState_USAGE_LOGIN_STATE_EXPIRED,
			wantSecondState: authpb.UsageLoginState_USAGE_LOGIN_STATE_EXPIRED, wantTokenRequests: 1,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var mu sync.Mutex
			var pollQueries []url.Values
			var tokenRequests atomic.Int32
			service, _ := newUsageLoginFixture(t, qwenUsageLoginConfig, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/cli/device/code":
					_, _ = w.Write([]byte(qwenDeviceCodeBody()))
				case "/cli/device/token":
					mu.Lock()
					pollQueries = append(pollQueries, r.URL.Query())
					mu.Unlock()
					tokenRequests.Add(1)
					body := test.body
					if len(pollQueries) > 1 && test.secondBody != "" {
						body = test.secondBody
					}
					_, _ = w.Write([]byte(body))
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					w.WriteHeader(http.StatusNotFound)
				}
			})
			instructions, err := service.StartUsageLogin(t.Context(), &authpb.StartUsageLoginRequest{ConnectionId: "qwen"})
			if err != nil {
				t.Fatal(err)
			}
			first, err := service.PollUsageLogin(t.Context(), &authpb.PollUsageLoginRequest{
				ConnectionId: "qwen", LoginId: instructions.LoginId,
			})
			if err != nil {
				t.Fatal(err)
			}
			if first.State != test.wantState || !equalOptionalInt64(first.PollIntervalSeconds, test.wantInterval) {
				t.Fatalf("first poll = %+v, want state %s interval %v", first, test.wantState, test.wantInterval)
			}
			encoded, err := protojson.Marshal(first)
			if err != nil {
				t.Fatal(err)
			}
			assertUsageLoginNoSecret(t, "first poll status", string(encoded))

			second, err := service.PollUsageLogin(t.Context(), &authpb.PollUsageLoginRequest{
				ConnectionId: "qwen", LoginId: instructions.LoginId,
			})
			if err != nil {
				t.Fatal(err)
			}
			if second.State != test.wantSecondState || !equalOptionalInt64(second.PollIntervalSeconds, test.wantSecondInterval) {
				t.Fatalf("second poll = %+v, want state %s interval %v", second, test.wantSecondState, test.wantSecondInterval)
			}
			if tokenRequests.Load() != test.wantTokenRequests {
				t.Fatalf("token requests = %d, want %d", tokenRequests.Load(), test.wantTokenRequests)
			}
			mu.Lock()
			defer mu.Unlock()
			for index, query := range pollQueries {
				if query.Get("token") != usageLoginDeviceToken || query.Get("code_verifier") == "" || query.Get("client_id") == "" {
					t.Fatalf("token poll query %d = %v", index, query)
				}
			}
		})
	}
}

func int64Value(value int64) *int64 { return &value }

func equalOptionalInt64(left *int64, right *int64) bool {
	if left == nil || right == nil {
		return left == right
	}
	return *left == *right
}

func TestUsageLoginCompleteStoresCredentialAndNeverReturnsToken(t *testing.T) {
	expiresAt := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	var tokenRequests atomic.Int32
	service, manager := newUsageLoginFixture(t, qwenUsageLoginConfig, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cli/device/code":
			_, _ = w.Write([]byte(qwenDeviceCodeBody()))
		case "/cli/device/token":
			tokenRequests.Add(1)
			time.Sleep(50 * time.Millisecond)
			_, _ = w.Write([]byte(qwenCompleteBody(expiresAt)))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	instructions, err := service.StartUsageLogin(t.Context(), &authpb.StartUsageLoginRequest{ConnectionId: "qwen"})
	if err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	results := make([]*authpb.UsageLoginStatus, 2)
	errs := make([]error, 2)
	for index := range results {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			results[index], errs[index] = service.PollUsageLogin(t.Context(), &authpb.PollUsageLoginRequest{
				ConnectionId: "qwen", LoginId: instructions.LoginId,
			})
		}(index)
	}
	wait.Wait()
	for index := range results {
		if errs[index] != nil {
			t.Fatalf("concurrent poll %d failed: %v", index, errs[index])
		}
		if results[index].State != authpb.UsageLoginState_USAGE_LOGIN_STATE_COMPLETE {
			t.Fatalf("concurrent poll %d state = %s, want complete", index, results[index].State)
		}
		encoded, err := protojson.Marshal(results[index])
		if err != nil {
			t.Fatal(err)
		}
		assertUsageLoginNoSecret(t, "complete poll status", string(encoded))
	}
	if tokenRequests.Load() != 1 {
		t.Fatalf("token requests = %d, want 1 (concurrent polls must not duplicate completion)", tokenRequests.Load())
	}
	credential, err := manager.UsageCredential(t.Context(), "qwen")
	if err != nil {
		t.Fatal(err)
	}
	if credential.AccessToken != usageLoginAccessToken || !credential.ExpiresAt.Equal(expiresAt) {
		t.Fatalf("stored usage credential = %+v, want token ending in %d and expiry %v", credential, len(usageLoginAccessToken), expiresAt)
	}
	third, err := service.PollUsageLogin(t.Context(), &authpb.PollUsageLoginRequest{
		ConnectionId: "qwen", LoginId: instructions.LoginId,
	})
	if err != nil {
		t.Fatal(err)
	}
	if third.State != authpb.UsageLoginState_USAGE_LOGIN_STATE_COMPLETE || tokenRequests.Load() != 1 {
		t.Fatalf("terminal poll = %+v with %d token requests", third, tokenRequests.Load())
	}
}

func TestUsageLoginReplacementAndExpiry(t *testing.T) {
	var nowMu sync.Mutex
	now := time.Now().UTC()
	var tokenRequests atomic.Int32
	service, _ := newUsageLoginFixture(t, qwenUsageLoginConfig, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cli/device/code":
			_, _ = w.Write([]byte(qwenDeviceCodeBody()))
		case "/cli/device/token":
			tokenRequests.Add(1)
			_, _ = w.Write([]byte(qwenPendingBody))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	service.now = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	first, err := service.StartUsageLogin(t.Context(), &authpb.StartUsageLoginRequest{ConnectionId: "qwen"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := service.StartUsageLogin(t.Context(), &authpb.StartUsageLoginRequest{ConnectionId: "qwen2"})
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := service.StartUsageLogin(t.Context(), &authpb.StartUsageLoginRequest{ConnectionId: "qwen"})
	if err != nil {
		t.Fatal(err)
	}
	if replacement.LoginId == first.LoginId {
		t.Fatal("replacement reused the prior login ID")
	}
	if _, err := service.PollUsageLogin(t.Context(), &authpb.PollUsageLoginRequest{
		ConnectionId: "qwen", LoginId: first.LoginId,
	}); err == nil || !strings.Contains(err.Error(), "no longer pending") {
		t.Fatalf("poll of replaced login = %v, want not-pending error", err)
	}
	if tokenRequests.Load() != 0 {
		t.Fatalf("replaced login poll issued %d token requests", tokenRequests.Load())
	}
	pending, err := service.PollUsageLogin(t.Context(), &authpb.PollUsageLoginRequest{
		ConnectionId: "qwen", LoginId: replacement.LoginId,
	})
	if err != nil || pending.State != authpb.UsageLoginState_USAGE_LOGIN_STATE_PENDING {
		t.Fatalf("replacement poll = %+v, %v", pending, err)
	}
	if tokenRequests.Load() != 1 {
		t.Fatalf("token requests = %d, want 1", tokenRequests.Load())
	}

	nowMu.Lock()
	now = now.Add(2 * time.Hour)
	nowMu.Unlock()
	expired, err := service.PollUsageLogin(t.Context(), &authpb.PollUsageLoginRequest{
		ConnectionId: "qwen", LoginId: replacement.LoginId,
	})
	if err != nil {
		t.Fatal(err)
	}
	if expired.State != authpb.UsageLoginState_USAGE_LOGIN_STATE_EXPIRED {
		t.Fatalf("expired login state = %s", expired.State)
	}
	if tokenRequests.Load() != 1 {
		t.Fatalf("expired login issued a token request: %d", tokenRequests.Load())
	}

	afterExpiry, err := service.StartUsageLogin(t.Context(), &authpb.StartUsageLoginRequest{ConnectionId: "qwen"})
	if err != nil {
		t.Fatal(err)
	}
	if afterExpiry.LoginId == replacement.LoginId {
		t.Fatal("new login reused an expired login ID")
	}
	if _, err := service.PollUsageLogin(t.Context(), &authpb.PollUsageLoginRequest{
		ConnectionId: "qwen", LoginId: replacement.LoginId,
	}); err == nil || !strings.Contains(err.Error(), "no longer pending") {
		t.Fatalf("poll of pruned login = %v, want not-pending error", err)
	}
	if _, err := service.PollUsageLogin(t.Context(), &authpb.PollUsageLoginRequest{
		ConnectionId: "qwen2", LoginId: other.LoginId,
	}); err == nil || !strings.Contains(err.Error(), "no longer pending") {
		t.Fatalf("poll of another connection's pruned login = %v, want not-pending error", err)
	}
}

func TestUsageLoginSurvivesCanceledObserver(t *testing.T) {
	var tokenRequests atomic.Int32
	service, _ := newUsageLoginFixture(t, qwenUsageLoginConfig, func(w http.ResponseWriter, r *http.Request) {
		if err := r.Context().Err(); err != nil {
			t.Errorf("observer cancellation reached device endpoint: %v", err)
			return
		}
		switch r.URL.Path {
		case "/cli/device/code":
			_, _ = w.Write([]byte(qwenDeviceCodeBody()))
		case "/cli/device/token":
			tokenRequests.Add(1)
			_, _ = w.Write([]byte(qwenPendingBody))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	observer, cancel := context.WithCancel(t.Context())
	cancel()
	instructions, err := service.StartUsageLogin(observer, &authpb.StartUsageLoginRequest{ConnectionId: "qwen"})
	if err != nil {
		t.Fatalf("start with disconnected observer failed: %v", err)
	}
	status, err := service.PollUsageLogin(observer, &authpb.PollUsageLoginRequest{
		ConnectionId: "qwen", LoginId: instructions.LoginId,
	})
	if err != nil {
		t.Fatalf("poll with disconnected observer failed: %v", err)
	}
	if status.State != authpb.UsageLoginState_USAGE_LOGIN_STATE_PENDING || tokenRequests.Load() != 1 {
		t.Fatalf("poll with disconnected observer = %+v, %d token requests", status, tokenRequests.Load())
	}
}

func TestUsageLoginPollAfterConnectionRemovalIsTyped(t *testing.T) {
	var tokenRequests atomic.Int32
	service, _ := newUsageLoginFixture(t, qwenUsageLoginConfig, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cli/device/code":
			_, _ = w.Write([]byte(qwenDeviceCodeBody()))
		case "/cli/device/token":
			tokenRequests.Add(1)
			_, _ = w.Write([]byte(qwenPendingBody))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	instructions, err := service.StartUsageLogin(t.Context(), &authpb.StartUsageLoginRequest{ConnectionId: "qwen"})
	if err != nil {
		t.Fatal(err)
	}
	removedConfig := `
connection = "plain"
[connections.plain]
protocol = "responses"
endpoint = "http://localhost:1234"
environment_variable = "SERVER_KEY"
`
	if err := os.WriteFile(filepath.Join(service.connections.root, "config.toml"), []byte(removedConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = service.PollUsageLogin(t.Context(), &authpb.PollUsageLoginRequest{
		ConnectionId: "qwen", LoginId: instructions.LoginId,
	})
	requireUsageLoginConnectionFailure(t, err, authpb.ConnectionFailureReason_CONNECTION_FAILURE_REASON_NOT_FOUND, "qwen")
	if tokenRequests.Load() != 0 {
		t.Fatalf("poll after connection removal issued %d token requests", tokenRequests.Load())
	}
}

func TestUsageLoginStartFailureDoesNotLeakDeviceToken(t *testing.T) {
	service, _ := newUsageLoginFixture(t, qwenUsageLoginConfig, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"Success":false,"Data":{"Token":"` + usageLoginDeviceToken + `"}}`))
	})
	_, err := service.StartUsageLogin(t.Context(), &authpb.StartUsageLoginRequest{ConnectionId: "qwen"})
	if err == nil {
		t.Fatal("device start failure reported success")
	}
	assertUsageLoginNoSecret(t, "device start error", err.Error())
	service.usageMu.Lock()
	defer service.usageMu.Unlock()
	if len(service.usageLogins) != 0 {
		t.Fatalf("failed device start left %d pending logins", len(service.usageLogins))
	}
}

func TestUsageLoginValidatesConnectionThroughInjectedConfigLoader(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cli/device/code" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(qwenDeviceCodeBody()))
	}))
	t.Cleanup(server.Close)
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	configRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(configRoot, "config.toml"), []byte(qwenUsageLoginConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	app, err := config.LoadGlobal(config.LoadOptions{ConfigRoot: configRoot})
	if err != nil {
		t.Fatal(err)
	}
	manager := auth.NewManager(auth.NewMemoryStore(auth.EmptyState()), nil)
	resolver := NewConnectionResolver(t.TempDir(), manager, func(string) (string, bool) {
		return "inference-key", true
	}, config.Loaders{Global: func(config.LoadOptions) (config.App, error) {
		return app, nil
	}})
	service := NewBootstrapService(t.Context(), resolver, auth.OpenAIOAuthOptions{
		HTTPClient: &http.Client{Transport: httpclient.NewURLRewriteTransport(target, server.Client().Transport, "")},
	})
	instructions, err := service.StartUsageLogin(t.Context(), &authpb.StartUsageLoginRequest{ConnectionId: "qwen"})
	if err != nil {
		t.Fatalf("start through injected config loader failed: %v", err)
	}
	if instructions.ConnectionId != "qwen" || instructions.LoginId == "" {
		t.Fatalf("instructions = %+v", instructions)
	}
}

func TestUsageLoginStalePollDoesNotPersistCredential(t *testing.T) {
	tokenStarted := make(chan struct{})
	releaseToken := make(chan struct{})
	var tokenCalls atomic.Int32
	service, manager := newUsageLoginFixture(t, qwenUsageLoginConfig, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cli/device/code":
			_, _ = w.Write([]byte(qwenDeviceCodeBody()))
		case "/cli/device/token":
			if tokenCalls.Add(1) == 1 {
				close(tokenStarted)
				<-releaseToken
			}
			_, _ = w.Write([]byte(qwenCompleteBody(time.Now().UTC().Add(time.Hour))))
		default:
			http.NotFound(w, r)
		}
	})
	first, err := service.StartUsageLogin(t.Context(), &authpb.StartUsageLoginRequest{ConnectionId: "qwen"})
	if err != nil {
		t.Fatal(err)
	}
	pollDone := make(chan error, 1)
	go func() {
		_, err := service.PollUsageLogin(t.Context(), &authpb.PollUsageLoginRequest{
			ConnectionId: "qwen", LoginId: first.LoginId,
		})
		pollDone <- err
	}()
	<-tokenStarted
	replacement, err := service.StartUsageLogin(t.Context(), &authpb.StartUsageLoginRequest{ConnectionId: "qwen"})
	if err != nil {
		t.Fatal(err)
	}
	close(releaseToken)
	if err := <-pollDone; err == nil {
		t.Fatal("stale poll reported success after replacement")
	}
	if _, err := manager.UsageCredential(t.Context(), "qwen"); !errors.Is(err, auth.ErrUsageSignInRequired) {
		t.Fatalf("stale poll persisted a credential: %v", err)
	}
	status, err := service.PollUsageLogin(t.Context(), &authpb.PollUsageLoginRequest{
		ConnectionId: "qwen", LoginId: replacement.LoginId,
	})
	if err != nil {
		t.Fatal(err)
	}
	if status.State != authpb.UsageLoginState_USAGE_LOGIN_STATE_COMPLETE {
		t.Fatalf("replacement poll state = %s", status.State)
	}
	credential, err := manager.UsageCredential(t.Context(), "qwen")
	if err != nil {
		t.Fatal(err)
	}
	if credential.AccessToken != usageLoginAccessToken {
		t.Fatalf("stored credential = %+v", credential)
	}
}

func TestUsageLoginPollUnknownLoginRejectsWithoutHTTP(t *testing.T) {
	var requests atomic.Int32
	service, _ := newUsageLoginFixture(t, qwenUsageLoginConfig, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	})
	_, err := service.PollUsageLogin(t.Context(), &authpb.PollUsageLoginRequest{
		ConnectionId: "qwen", LoginId: usageLoginPollUUID,
	})
	if err == nil || !strings.Contains(err.Error(), "no longer pending") {
		t.Fatalf("unknown login poll = %v, want not-pending error", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("unknown login poll issued %d HTTP requests", requests.Load())
	}
}
