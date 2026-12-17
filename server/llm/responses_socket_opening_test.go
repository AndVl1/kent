package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"core/shared/config"
	"core/shared/textutil"
)

func TestResponsesSocketOpeningSendsConnectionCustomHeaders(t *testing.T) {
	captured := make(chan http.Header, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured <- r.Header.Clone()
		serveResponsesTestWebsocket(t, w, r, func(json.RawMessage) []string { return []string{completedResponseSSEJSON} })
	}))
	t.Cleanup(server.Close)

	auth := customHeaderAuth{
		header:  "Bearer token",
		headers: http.Header{"x-opencode-session": {"opencode-session-constant"}},
	}
	transport := newTestHTTPTransport(t, auth, testConnectionRegistration(t, config.ProviderConnection{Protocol: config.ConnectionResponses, Endpoint: textutil.Value(defaultOpenAIBaseURL)}))
	transport.Client = newRewritingHTTPClient(t, server)

	if _, err := transport.Generate(context.Background(), ResponsesRequest{
		Model: "gpt-6-sol", ReasoningEffort: "high", ToolChoiceMode: ToolChoiceModeAutomatic, SessionID: textutil.Value("session-1"),
		Items: PrepareResponsesInputItems([]ResponseItem{{Type: ResponseItemTypeMessage, Role: textutil.Value(RoleUser), Content: textutil.Value("hello")}}),
	}, StreamCallbacks{}); err != nil {
		t.Fatalf("generate: %v", err)
	}
	headers := <-captured
	if got := headers.Get("x-opencode-session"); got != "opencode-session-constant" {
		t.Fatalf("websocket handshake x-opencode-session = %q, want configured custom header", got)
	}
	if got := headers.Get("Authorization"); got != "Bearer token" {
		t.Fatalf("websocket handshake Authorization = %q, want auth-layer credential", got)
	}
	if got, want := headers.Get("User-Agent"), transport.providerUserAgent(); got != want {
		t.Fatalf("websocket handshake User-Agent = %q, want %q", got, want)
	}
}
