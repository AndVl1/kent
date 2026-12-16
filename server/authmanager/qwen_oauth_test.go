package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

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
