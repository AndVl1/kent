package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestConnectionHeadersAndUsageDeclaration(t *testing.T) {
	_, _, app := loadConfigTestFileApp(t, `
[connections.opencode]
protocol = "responses"
endpoint = "https://opencode.ai/inference/go/openai/v1"
environment_variable = "OPENCODE_API_KEY"
usage = "opencode-go"
headers = { "x-opencode-session" = "constant-session-id" }

[connections.qwen]
protocol = "responses"
endpoint = "https://token-plan.maas.qwencloudapi.com/compatible-mode/v1"
environment_variable = "DASHSCOPE_API_KEY"
usage = "qwen-cloud"

[connections.qwen.headers]
"X-Custom-Header" = "custom-value"
"x-another" = "another-value"
`, LoadOptions{})

	opencode := app.Settings.Connections["opencode"]
	wantOpenCodeHeaders := map[string]string{"X-Opencode-Session": "constant-session-id"}
	if !reflect.DeepEqual(opencode.Headers, wantOpenCodeHeaders) {
		t.Fatalf("opencode headers = %#v, want %#v", opencode.Headers, wantOpenCodeHeaders)
	}
	if opencode.Usage == nil || *opencode.Usage != ConnectionUsageOpenCodeGo {
		t.Fatalf("opencode usage = %v, want %q", opencode.Usage, ConnectionUsageOpenCodeGo)
	}
	if err := opencode.Validate(); err != nil {
		t.Fatalf("validate opencode connection: %v", err)
	}

	qwen := app.Settings.Connections["qwen"]
	wantQwenHeaders := map[string]string{"X-Custom-Header": "custom-value", "X-Another": "another-value"}
	if !reflect.DeepEqual(qwen.Headers, wantQwenHeaders) {
		t.Fatalf("qwen headers = %#v, want %#v", qwen.Headers, wantQwenHeaders)
	}
	if qwen.Usage == nil || *qwen.Usage != ConnectionUsageQwenCloud {
		t.Fatalf("qwen usage = %v, want %q", qwen.Usage, ConnectionUsageQwenCloud)
	}
	if err := qwen.Validate(); err != nil {
		t.Fatalf("validate qwen connection: %v", err)
	}
}

func TestConnectionHeadersAllowedForAllProtocols(t *testing.T) {
	for _, test := range []struct {
		protocol string
		fields   string
	}{
		{"chatgpt-codex", ""},
		{"grok-cli-proxy", ""},
		{"grok-oauth-api", ""},
		{"grok-api-key", `environment_variable = "GROK_API_KEY"`},
		{"deepseek-api-key", `environment_variable = "DEEPSEEK_API_KEY"`},
		{"responses", `endpoint = "http://localhost:1234/v1"`},
	} {
		t.Run(test.protocol, func(t *testing.T) {
			_, _, app := loadConfigTestFileApp(t, "[connections.local]\nprotocol = \""+test.protocol+"\"\n"+test.fields+"\nheaders = { \"x-test\" = \"value\" }\n", LoadOptions{})
			connection := app.Settings.Connections["local"]
			if !reflect.DeepEqual(connection.Headers, map[string]string{"X-Test": "value"}) {
				t.Fatalf("%s headers = %#v", test.protocol, connection.Headers)
			}
			if connection.Usage != nil {
				t.Fatalf("%s usage = %v, want nil", test.protocol, connection.Usage)
			}
			if err := connection.Validate(); err != nil {
				t.Fatalf("validate %s: %v", test.protocol, err)
			}
		})
	}
}

func TestConnectionHeadersRejectInvalidDeclarations(t *testing.T) {
	for _, test := range []struct {
		name    string
		headers string
	}{
		{name: "empty map", headers: `headers = {}`},
		{name: "invalid name with space", headers: `headers = { "bad header" = "value-secret" }`},
		{name: "invalid name with colon", headers: `headers = { "bad:name" = "value-secret" }`},
		{name: "empty name", headers: `headers = { "" = "value-secret" }`},
		{name: "newline in value", headers: `headers = { "x-test" = "value-secret\r\nInjected: yes" }`},
		{name: "carriage return in value", headers: `headers = { "x-test" = "value-secret\r" }`},
		{name: "control character in value", headers: `headers = { "x-test" = "value-secret\u0001" }`},
		{name: "non-string value", headers: `headers = { "x-test" = 1 }`},
		{name: "duplicate canonical names", headers: `headers = { "x-test" = "first-secret", "X-Test" = "second-secret" }`},
		{name: "nested table", headers: "[connections.local.headers.nested]\nx-test = \"value-secret\""},
		{name: "empty nested table value", headers: `headers = { "x-test" = {} }`},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := loadConfigTestFileError(t, `[connections.local]
protocol = "responses"
endpoint = "http://localhost:1234/v1"
`+test.headers+"\n", LoadOptions{})
			if err == nil {
				t.Fatal("invalid headers accepted")
			}
			message := err.Error()
			for _, secret := range []string{"value-secret", "first-secret", "second-secret", "Injected"} {
				if strings.Contains(message, secret) {
					t.Fatalf("error leaked header value %q: %v", secret, err)
				}
			}
		})
	}
}

func TestConnectionHeadersRejectReservedNames(t *testing.T) {
	for _, name := range []string{
		"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
		"TE", "Trailer", "Transfer-Encoding", "Upgrade",
		"Host", "Content-Length", "Authorization", "User-Agent",
		"connection", "te", "host", "authorization",
	} {
		t.Run(name, func(t *testing.T) {
			body := `[connections.local]
protocol = "responses"
endpoint = "http://localhost:1234/v1"
headers = { "` + name + `" = "header-value-secret" }
`
			err := loadConfigTestFileError(t, body, LoadOptions{})
			if err == nil {
				t.Fatalf("accepted reserved header %q", name)
			}
			if strings.Contains(err.Error(), "header-value-secret") {
				t.Fatalf("error leaked header value: %v", err)
			}
		})
	}
}

func TestConnectionUsageRequiresAPIKeyResponses(t *testing.T) {
	for _, test := range []struct {
		name   string
		body   string
		secret string
	}{
		{
			name: "unknown value",
			body: `protocol = "responses"
endpoint = "http://localhost:1234/v1"
environment_variable = "KEY"
usage = "unknown-source"`,
		},
		{
			name: "blank value",
			body: `protocol = "responses"
endpoint = "http://localhost:1234/v1"
environment_variable = "KEY"
usage = ""`,
		},
		{
			name: "responses without environment variable",
			body: `protocol = "responses"
endpoint = "http://localhost:1234/v1"
usage = "opencode-go"`,
		},
		{
			name: "responses with blank environment variable",
			body: `protocol = "responses"
endpoint = "http://localhost:1234/v1"
environment_variable = ""
usage = "qwen-cloud"`,
		},
		{
			name: "chatgpt",
			body: `protocol = "chatgpt-codex"
usage = "opencode-go"`,
		},
		{
			name: "grok oauth",
			body: `protocol = "grok-oauth-api"
usage = "qwen-cloud"`,
		},
		{
			name: "grok api key",
			body: `protocol = "grok-api-key"
environment_variable = "GROK_API_KEY"
usage = "opencode-go"`,
		},
		{
			name: "deepseek api key",
			body: `protocol = "deepseek-api-key"
environment_variable = "DEEPSEEK_API_KEY"
usage = "qwen-cloud"`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := loadConfigTestFileError(t, "[connections.local]\n"+test.body+"\n", LoadOptions{})
			if err == nil {
				t.Fatal("unsupported usage configuration accepted")
			}
			if test.secret != "" && strings.Contains(err.Error(), test.secret) {
				t.Fatalf("error leaked secret: %v", err)
			}
		})
	}
}
