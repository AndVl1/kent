package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"core/shared/config"
)

func qwenCredentialCommit(manager *Manager) QwenUsageCredentialCommit {
	return func(ctx context.Context, connectionID config.ConnectionID, credential UsageCredential) error {
		return manager.SaveUsageCredential(ctx, connectionID, credential)
	}
}

func qwenTestClient(server *httptest.Server) qwenOAuthClient {
	client := newQwenOAuthClient(server.Client())
	client.authBaseURL = server.URL
	return client
}

func TestQwenOAuthClientProductionDefaults(t *testing.T) {
	client := newQwenOAuthClient(nil)
	if client.authBaseURL != "https://t.qwencloud.com" ||
		client.apiURL != "https://cli.qwencloud.com/data/v2/api.json" ||
		client.csDataURL != "https://ap-southeast-1-cs-data.qwencloud.com/cli/api.json" {
		t.Fatalf("unexpected Qwen OAuth defaults: %+v", client)
	}
	if client.httpClient == nil {
		t.Fatal("expected a default HTTP client")
	}
}

func TestQwenPKCEGeneratesS256Challenge(t *testing.T) {
	verifier, challenge, err := newQwenPKCE()
	if err != nil {
		t.Fatalf("newQwenPKCE() error = %v", err)
	}
	if len(verifier) < 43 || len(verifier) > 128 {
		t.Fatalf("verifier length = %d, want 43..128", len(verifier))
	}
	if strings.ContainsAny(verifier, "+/=") {
		t.Fatalf("verifier is not base64url without padding: %q", verifier)
	}
	digest := sha256.Sum256([]byte(verifier))
	if want := base64.RawURLEncoding.EncodeToString(digest[:]); challenge != want {
		t.Fatalf("challenge = %q, want S256 %q", challenge, want)
	}
	secondVerifier, secondChallenge, err := newQwenPKCE()
	if err != nil {
		t.Fatalf("second newQwenPKCE() error = %v", err)
	}
	if secondVerifier == verifier || secondChallenge == challenge {
		t.Fatal("PKCE generation repeated the same verifier")
	}
}

func TestQwenDeviceStartSendsPKCEAndValidatesInstructions(t *testing.T) {
	var captured url.Values
	var method, path string
	before := time.Now().UTC()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		captured = r.URL.Query()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Success": true,
			"Data": map[string]any{
				"Token":           "device-token",
				"VerificationUrl": "https://chat.qwen.ai/device?code=abc",
				"ExpiresIn":       900,
				"Interval":        5,
			},
		})
	}))
	defer server.Close()

	authorization, err := qwenTestClient(server).startDevice(t.Context(), "6f9d2f2e-4a2a-4e1b-9d0e-2a7c4f6a1b3c")
	if err != nil {
		t.Fatalf("startDevice() error = %v", err)
	}
	if method != http.MethodPost || path != "/cli/device/code" {
		t.Fatalf("request = %s %s, want POST /cli/device/code", method, path)
	}
	if captured.Get("client_id") != "6f9d2f2e-4a2a-4e1b-9d0e-2a7c4f6a1b3c" {
		t.Fatalf("client_id = %q", captured.Get("client_id"))
	}
	if captured.Get("code_challenge_method") != "S256" {
		t.Fatalf("code_challenge_method = %q, want S256", captured.Get("code_challenge_method"))
	}
	digest := sha256.Sum256([]byte(authorization.CodeVerifier))
	if want := base64.RawURLEncoding.EncodeToString(digest[:]); captured.Get("code_challenge") != want {
		t.Fatalf("code_challenge = %q, want %q", captured.Get("code_challenge"), want)
	}
	if authorization.DeviceToken != "device-token" ||
		authorization.VerificationURL != "https://chat.qwen.ai/device?code=abc" ||
		authorization.PollInterval != 5*time.Second {
		t.Fatalf("unexpected authorization: %+v", authorization)
	}
	if authorization.ExpiresAt.Before(before.Add(900*time.Second)) || authorization.ExpiresAt.After(time.Now().UTC().Add(900*time.Second)) {
		t.Fatalf("expiry = %v, want about 900s from now", authorization.ExpiresAt)
	}
}

func TestQwenDeviceStartRejectsMalformedOrFailedResponses(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "unsuccessful envelope", status: http.StatusOK, body: `{"Success":false,"Data":{"Token":"device-token","VerificationUrl":"https://chat.qwen.ai/device","ExpiresIn":900,"Interval":5}}`},
		{name: "missing data", status: http.StatusOK, body: `{"Success":true}`},
		{name: "missing token", status: http.StatusOK, body: `{"Success":true,"Data":{"VerificationUrl":"https://chat.qwen.ai/device","ExpiresIn":900,"Interval":5}}`},
		{name: "missing expires", status: http.StatusOK, body: `{"Success":true,"Data":{"Token":"device-token","VerificationUrl":"https://chat.qwen.ai/device","Interval":5}}`},
		{name: "zero expires", status: http.StatusOK, body: `{"Success":true,"Data":{"Token":"device-token","VerificationUrl":"https://chat.qwen.ai/device","ExpiresIn":0,"Interval":5}}`},
		{name: "missing interval", status: http.StatusOK, body: `{"Success":true,"Data":{"Token":"device-token","VerificationUrl":"https://chat.qwen.ai/device","ExpiresIn":900}}`},
		{name: "zero interval", status: http.StatusOK, body: `{"Success":true,"Data":{"Token":"device-token","VerificationUrl":"https://chat.qwen.ai/device","ExpiresIn":900,"Interval":0}}`},
		{name: "overflowing expires", status: http.StatusOK, body: `{"Success":true,"Data":{"Token":"device-token","VerificationUrl":"https://chat.qwen.ai/device","ExpiresIn":9223372037,"Interval":5}}`},
		{name: "malformed json", status: http.StatusOK, body: `{"Success":true`},
		{name: "http failure", status: http.StatusInternalServerError, body: `{"Success":true,"Data":{"Token":"device-token","VerificationUrl":"https://chat.qwen.ai/device","ExpiresIn":900,"Interval":5}}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			if _, err := qwenTestClient(server).startDevice(t.Context(), "client-id"); err == nil {
				t.Fatal("startDevice() succeeded, want error")
			} else if strings.Contains(err.Error(), "device-token") {
				t.Fatalf("error leaked device token: %v", err)
			}
		})
	}
}

func TestQwenDeviceStartRejectsInvalidVerificationURL(t *testing.T) {
	tests := []struct {
		name string
		url  string
	}{
		{name: "http scheme", url: "http://chat.qwen.ai/device"},
		{name: "relative path", url: "/device"},
		{name: "missing host", url: "https:///device"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"Success": true,
					"Data": map[string]any{
						"Token":           "device-token",
						"VerificationUrl": test.url,
						"ExpiresIn":       900,
						"Interval":        5,
					},
				})
			}))
			defer server.Close()
			if _, err := qwenTestClient(server).startDevice(t.Context(), "client-id"); err == nil {
				t.Fatal("startDevice() succeeded, want error")
			} else if strings.Contains(err.Error(), "device-token") {
				t.Fatalf("error leaked device token: %v", err)
			}
		})
	}
}

func TestQwenDeviceStartRequiresClientID(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	if _, err := qwenTestClient(server).startDevice(t.Context(), " "); err == nil {
		t.Fatal("startDevice() succeeded without a client ID")
	}
	if requests != 0 {
		t.Fatalf("startDevice() issued %d requests without a client ID", requests)
	}
}

type qwenRoundTripFunc func(*http.Request) (*http.Response, error)

func (f qwenRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newQwenPollManager() (*Manager, *MemoryStore) {
	store := NewMemoryStore(EmptyState())
	return NewManager(store, nil), store
}

func qwenPollAuthorization() QwenDeviceAuthorization {
	return QwenDeviceAuthorization{
		DeviceToken:     "device-token-secret",
		CodeVerifier:    "verifier-secret",
		VerificationURL: "https://chat.qwen.ai/device?code=abc",
		PollInterval:    5 * time.Second,
		ExpiresAt:       time.Now().UTC().Add(15 * time.Minute),
	}
}

func assertNoQwenSecret(t *testing.T, label string, text string) {
	t.Helper()
	for _, secret := range []string{"device-token-secret", "verifier-secret", "usage-access-secret"} {
		if strings.Contains(text, secret) {
			t.Fatalf("%s leaked %q: %s", label, secret, text)
		}
	}
}

func testQwenPollRequest(t *testing.T, handler http.HandlerFunc) (*httptest.Server, qwenOAuthClient) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server, qwenTestClient(server)
}

func TestQwenDevicePollStatusesAndSlowDownInterval(t *testing.T) {
	tests := []struct {
		name         string
		body         string
		wantStatus   QwenDevicePollStatus
		wantInterval time.Duration
	}{
		{
			name:       "authorization pending",
			body:       `{"Success":true,"Data":{"Status":"authorization_pending"}}`,
			wantStatus: QwenDevicePollPending,
		},
		{
			name:         "slow down",
			body:         `{"Success":true,"Data":{"Status":"slow_down"}}`,
			wantStatus:   QwenDevicePollSlowDown,
			wantInterval: 10 * time.Second,
		},
		{
			name:       "snake authorization pending",
			body:       `{"status":"authorization_pending"}`,
			wantStatus: QwenDevicePollPending,
		},
		{
			name:         "snake slow down",
			body:         `{"status":"slow_down"}`,
			wantStatus:   QwenDevicePollSlowDown,
			wantInterval: 10 * time.Second,
		},
		{
			name:       "access denied",
			body:       `{"Success":true,"Data":{"Status":"access_denied"}}`,
			wantStatus: QwenDevicePollDenied,
		},
		{
			name:       "expired token",
			body:       `{"status":"expired_token"}`,
			wantStatus: QwenDevicePollExpired,
		},
		{
			name:       "absent status defaults to pending",
			body:       `{"Success":true,"Data":{}}`,
			wantStatus: QwenDevicePollPending,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var method, path string
			var query url.Values
			server, client := testQwenPollRequest(t, func(w http.ResponseWriter, r *http.Request) {
				method, path, query = r.Method, r.URL.Path, r.URL.Query()
				_, _ = w.Write([]byte(test.body))
			})
			defer server.Close()
			manager, store := newQwenPollManager()

			result, err := client.pollDevice(t.Context(), "work", "client-id", qwenPollAuthorization(), 5*time.Second, qwenCredentialCommit(manager))
			if err != nil {
				t.Fatalf("pollDevice() error = %v", err)
			}
			if method != http.MethodPost || path != "/cli/device/token" {
				t.Fatalf("request = %s %s, want POST /cli/device/token", method, path)
			}
			if query.Get("client_id") != "client-id" ||
				query.Get("token") != "device-token-secret" ||
				query.Get("code_verifier") != "verifier-secret" {
				t.Fatalf("poll query = %v", query)
			}
			if result.Status != test.wantStatus || result.PollInterval != test.wantInterval {
				t.Fatalf("result = %+v, want status %q interval %v", result, test.wantStatus, test.wantInterval)
			}
			encoded, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			assertNoQwenSecret(t, "poll result", string(encoded))
			state, err := store.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if len(state.UsageConnections) != 0 {
				t.Fatalf("non-complete poll stored credentials: %+v", state.UsageConnections)
			}
		})
	}
}

func TestQwenDevicePollCompleteStoresCredentialWithoutReturningToken(t *testing.T) {
	expiresAt := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	tests := []struct {
		name string
		body string
	}{
		{
			name: "pascal shape",
			body: `{"Success":true,"Data":{"Status":"complete","Credentials":{"AccessToken":"usage-access-secret","ExpireTime":"` + expiresAt.Format(time.RFC3339) + `"}}}`,
		},
		{
			name: "snake shape",
			body: `{"status":"complete","credentials":{"access_token":"usage-access-secret","expire_time":"` + expiresAt.Format(time.RFC3339) + `"}}`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server, client := testQwenPollRequest(t, func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(test.body))
			})
			defer server.Close()
			manager, _ := newQwenPollManager()

			result, err := client.pollDevice(t.Context(), "work", "client-id", qwenPollAuthorization(), 5*time.Second, qwenCredentialCommit(manager))
			if err != nil {
				t.Fatalf("pollDevice() error = %v", err)
			}
			if result.Status != QwenDevicePollComplete || result.PollInterval != 0 {
				t.Fatalf("result = %+v, want complete without interval", result)
			}
			encoded, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			assertNoQwenSecret(t, "poll result", string(encoded))

			credential, err := manager.UsageCredential(t.Context(), "work")
			if err != nil {
				t.Fatalf("UsageCredential() error = %v", err)
			}
			if credential.AccessToken != "usage-access-secret" || !credential.ExpiresAt.Equal(expiresAt) {
				t.Fatalf("stored credential = %+v, want expiry %v", credential, expiresAt)
			}
		})
	}
}

func TestQwenDevicePollCompleteRejectsInvalidCredentialsWithoutLeakingToken(t *testing.T) {
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	past := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	tests := []struct {
		name string
		body string
	}{
		{name: "omitted credentials", body: `{"Success":true,"Data":{"Status":"complete"}}`},
		{name: "omitted access token", body: `{"Success":true,"Data":{"Status":"complete","Credentials":{"ExpireTime":"` + future + `"}}}`},
		{name: "blank access token", body: `{"Success":true,"Data":{"Status":"complete","Credentials":{"AccessToken":" ","ExpireTime":"` + future + `"}}}`},
		{name: "omitted expiry", body: `{"Success":true,"Data":{"Status":"complete","Credentials":{"AccessToken":"usage-access-secret"}}}`},
		{name: "malformed expiry", body: `{"Success":true,"Data":{"Status":"complete","Credentials":{"AccessToken":"usage-access-secret","ExpireTime":"not-a-time"}}}`},
		{name: "past expiry", body: `{"Success":true,"Data":{"Status":"complete","Credentials":{"AccessToken":"usage-access-secret","ExpireTime":"` + past + `"}}}`},
		{name: "unsuccessful envelope", body: `{"Success":false,"Data":{"Status":"complete","Credentials":{"AccessToken":"usage-access-secret","ExpireTime":"` + future + `"}}}`},
		{name: "unsuccessful snake envelope", body: `{"success":false,"status":"complete","credentials":{"access_token":"usage-access-secret","expire_time":"` + future + `"}}}`},
		{name: "unsupported status", body: `{"Success":true,"Data":{"Status":"surprise"}}`},
		{name: "malformed json", body: `{`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server, client := testQwenPollRequest(t, func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(test.body))
			})
			defer server.Close()
			manager, store := newQwenPollManager()

			_, err := client.pollDevice(t.Context(), "work", "client-id", qwenPollAuthorization(), 5*time.Second, qwenCredentialCommit(manager))
			if err == nil {
				t.Fatal("pollDevice() succeeded, want error")
			}
			assertNoQwenSecret(t, "error", err.Error())
			state, loadErr := store.Load(t.Context())
			if loadErr != nil {
				t.Fatal(loadErr)
			}
			if len(state.UsageConnections) != 0 {
				t.Fatalf("invalid completion stored credentials: %+v", state.UsageConnections)
			}
		})
	}
}

func TestQwenDevicePollStoreFailureDoesNotLeakToken(t *testing.T) {
	future := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	server, client := testQwenPollRequest(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Success":true,"Data":{"Status":"complete","Credentials":{"AccessToken":"usage-access-secret","ExpireTime":"` + future + `"}}}`))
	})
	defer server.Close()
	manager := NewManager(nil, nil)

	if _, err := client.pollDevice(t.Context(), "work", "client-id", qwenPollAuthorization(), 5*time.Second, qwenCredentialCommit(manager)); err == nil {
		t.Fatal("pollDevice() succeeded without a credential store")
	} else {
		assertNoQwenSecret(t, "error", err.Error())
	}
}

func TestQwenDevicePollHTTPFailuresMapTerminalSignalsAndSanitizeTokens(t *testing.T) {
	tests := []struct {
		name         string
		statusCode   int
		body         string
		wantStatus   QwenDevicePollStatus
		wantInterval time.Duration
		wantError    bool
	}{
		{name: "generic http failure", statusCode: http.StatusInternalServerError, body: `internal error`, wantError: true},
		{name: "json slow down", statusCode: http.StatusTooManyRequests, body: `{"error":"slow_down"}`, wantStatus: QwenDevicePollSlowDown, wantInterval: 10 * time.Second},
		{name: "json authorization pending", statusCode: http.StatusBadRequest, body: `{"error":"authorization_pending"}`, wantStatus: QwenDevicePollPending},
		{name: "pascal authorization pending", statusCode: http.StatusBadRequest, body: `{"Success":false,"Data":{"Status":"authorization_pending"}}`, wantStatus: QwenDevicePollPending},
		{name: "pascal access denied", statusCode: http.StatusForbidden, body: `{"Success":false,"Data":{"Status":"access_denied"}}`, wantStatus: QwenDevicePollDenied},
		{name: "plain expired token", statusCode: http.StatusBadRequest, body: `expired_token`, wantStatus: QwenDevicePollExpired},
		{name: "json expired token", statusCode: http.StatusBadRequest, body: `{"error":"expired_token"}`, wantStatus: QwenDevicePollExpired},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server, client := testQwenPollRequest(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(test.statusCode)
				_, _ = w.Write([]byte(test.body))
			})
			defer server.Close()
			manager, store := newQwenPollManager()

			result, err := client.pollDevice(t.Context(), "work", "client-id", qwenPollAuthorization(), 5*time.Second, qwenCredentialCommit(manager))
			if test.wantError {
				if err == nil {
					t.Fatal("pollDevice() succeeded, want error")
				}
				assertNoQwenSecret(t, "error", err.Error())
			} else {
				if err != nil {
					t.Fatalf("pollDevice() error = %v", err)
				}
				if result.Status != test.wantStatus || result.PollInterval != test.wantInterval {
					t.Fatalf("result = %+v, want status %q interval %v", result, test.wantStatus, test.wantInterval)
				}
				encoded, marshalErr := json.Marshal(result)
				if marshalErr != nil {
					t.Fatal(marshalErr)
				}
				assertNoQwenSecret(t, "poll result", string(encoded))
			}
			state, loadErr := store.Load(t.Context())
			if loadErr != nil {
				t.Fatal(loadErr)
			}
			if len(state.UsageConnections) != 0 {
				t.Fatalf("failed poll stored credentials: %+v", state.UsageConnections)
			}
		})
	}
}

func TestQwenDevicePollTransportFailureDoesNotLeakDeviceToken(t *testing.T) {
	client := newQwenOAuthClient(&http.Client{Transport: qwenRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("dial failed")
	})})
	manager, _ := newQwenPollManager()

	_, err := client.pollDevice(t.Context(), "work", "client-id", qwenPollAuthorization(), 5*time.Second, qwenCredentialCommit(manager))
	if err == nil {
		t.Fatal("pollDevice() succeeded on transport failure")
	}
	assertNoQwenSecret(t, "error", err.Error())
}

func TestQwenDevicePollRequiresInputsBeforeRequest(t *testing.T) {
	requests := 0
	server, client := testQwenPollRequest(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()
	manager, _ := newQwenPollManager()
	valid := qwenPollAuthorization()
	tests := []struct {
		name     string
		commit   QwenUsageCredentialCommit
		id       string
		clientID string
		auth     QwenDeviceAuthorization
		interval time.Duration
	}{
		{name: "missing client id", commit: qwenCredentialCommit(manager), id: "work", clientID: " ", auth: valid, interval: 5 * time.Second},
		{name: "invalid connection id", commit: qwenCredentialCommit(manager), id: " ", clientID: "client-id", auth: valid, interval: 5 * time.Second},
		{name: "missing device token", commit: qwenCredentialCommit(manager), id: "work", clientID: "client-id", auth: QwenDeviceAuthorization{CodeVerifier: "verifier-secret"}, interval: 5 * time.Second},
		{name: "missing verifier", commit: qwenCredentialCommit(manager), id: "work", clientID: "client-id", auth: QwenDeviceAuthorization{DeviceToken: "device-token-secret"}, interval: 5 * time.Second},
		{name: "nonpositive interval", commit: qwenCredentialCommit(manager), id: "work", clientID: "client-id", auth: valid, interval: 0},
		{name: "missing commit", commit: nil, id: "work", clientID: "client-id", auth: valid, interval: 5 * time.Second},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := client.pollDevice(t.Context(), config.ConnectionID(test.id), test.clientID, test.auth, test.interval, test.commit); err == nil {
				t.Fatal("pollDevice() succeeded, want error")
			}
		})
	}
	if requests != 0 {
		t.Fatalf("pollDevice() issued %d requests for invalid inputs", requests)
	}
}

func TestQwenUsageDeviceFlowExportedEntrypoints(t *testing.T) {
	expiresAt := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	var pollQuery url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cli/device/code":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Success": true,
				"Data": map[string]any{
					"Token":           "device-token-secret",
					"VerificationUrl": "https://chat.qwen.ai/device?code=abc",
					"ExpiresIn":       900,
					"Interval":        5,
				},
			})
		case "/cli/device/token":
			pollQuery = r.URL.Query()
			_, _ = w.Write([]byte(`{"Success":true,"Data":{"Status":"complete","Credentials":{"AccessToken":"usage-access-secret","ExpireTime":"` + expiresAt.Format(time.RFC3339) + `"}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: qwenRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		clone := r.Clone(r.Context())
		clone.URL.Scheme = target.Scheme
		clone.URL.Host = target.Host
		return http.DefaultTransport.RoundTrip(clone)
	})}

	authorization, err := BeginQwenUsageDeviceFlow(t.Context(), client, "client-id")
	if err != nil {
		t.Fatalf("BeginQwenUsageDeviceFlow() error = %v", err)
	}
	if authorization.DeviceToken != "device-token-secret" || authorization.PollInterval != 5*time.Second {
		t.Fatalf("authorization = %+v", authorization)
	}
	manager, _ := newQwenPollManager()
	result, err := PollQwenUsageDeviceFlow(t.Context(), client, config.ConnectionID("work"), "client-id", authorization, authorization.PollInterval, qwenCredentialCommit(manager))
	if err != nil {
		t.Fatalf("PollQwenUsageDeviceFlow() error = %v", err)
	}
	if result.Status != QwenDevicePollComplete {
		t.Fatalf("result = %+v, want complete", result)
	}
	if pollQuery.Get("client_id") != "client-id" ||
		pollQuery.Get("token") != authorization.DeviceToken ||
		pollQuery.Get("code_verifier") != authorization.CodeVerifier {
		t.Fatalf("poll query = %v", pollQuery)
	}
	credential, err := manager.UsageCredential(t.Context(), "work")
	if err != nil {
		t.Fatalf("UsageCredential() error = %v", err)
	}
	if credential.AccessToken != "usage-access-secret" || !credential.ExpiresAt.Equal(expiresAt) {
		t.Fatalf("stored credential = %+v", credential)
	}
}
