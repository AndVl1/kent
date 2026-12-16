package protoapi_test

import (
	"strings"
	"testing"

	"core/shared/config"
	"core/shared/protoapi"
	authpb "core/shared/protoapi/gen/kent/api/auth"
)

func TestConnectionCapabilityOverridesSurviveProtoTransport(t *testing.T) {
	endpoint := "http://localhost:1234/v1"
	connection := config.ProviderConnection{
		Protocol: config.ConnectionResponses,
		Endpoint: &endpoint,
		Capabilities: config.ProviderCapabilitiesOverride{
			ProviderID:           "openai-compatible",
			SupportsResponsesAPI: true,
			SupportsFastMode:     true,
		},
	}

	wire := protoapi.ConnectionToProto("local", connection)
	if wire.Capabilities == nil || !wire.Capabilities.SupportsFastMode {
		t.Fatalf("wire capabilities = %+v, want fast-mode support", wire.Capabilities)
	}
	id, received, err := protoapi.ConnectionFromProto(wire)
	if err != nil {
		t.Fatalf("ConnectionFromProto: %v", err)
	}
	if id != "local" || received.Capabilities != connection.Capabilities {
		t.Fatalf("round-trip connection = (%q, %+v), want (%q, %+v)", id, received, "local", connection)
	}
}

func TestConnectionFromProtoPersistsDeepSeekBase(t *testing.T) {
	env := "DEEPSEEK_API_KEY"
	official := "  https://api.deepseek.com/ "
	custom := " https://models.example.test/v1/ "
	for _, test := range []struct {
		name     string
		endpoint *string
		want     *string
	}{
		{name: "omitted"},
		{name: "official", endpoint: &official},
		{name: "custom", endpoint: &custom, want: ptr("https://models.example.test/v1")},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, received, err := protoapi.ConnectionFromProto(&authpb.ConnectionDefinition{
				Id: "deepseek-1", Protocol: authpb.ConnectionProtocol_CONNECTION_PROTOCOL_DEEPSEEK_API_KEY,
				EnvironmentVariable: &env, Endpoint: test.endpoint,
			})
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case test.want == nil && received.Endpoint != nil:
				t.Fatalf("endpoint = %q, want none", *received.Endpoint)
			case test.want != nil && (received.Endpoint == nil || *received.Endpoint != *test.want):
				t.Fatalf("endpoint = %v, want %q", received.Endpoint, *test.want)
			}
		})
	}
	_, _, err := protoapi.ConnectionFromProto(&authpb.ConnectionDefinition{
		Id: "deepseek-1", Protocol: authpb.ConnectionProtocol_CONNECTION_PROTOCOL_DEEPSEEK_API_KEY,
		EnvironmentVariable: &env, Endpoint: ptr("not a url"),
	})
	if err == nil {
		t.Fatal("accepted a non-absolute DeepSeek base")
	}
}

func TestConnectionUsageSurvivesProtoTransport(t *testing.T) {
	endpoint := "http://localhost:1234/v1"
	env := "OPENCODE_API_KEY"
	for _, usage := range []config.ConnectionUsage{config.ConnectionUsageOpenCodeGo, config.ConnectionUsageQwenCloud} {
		connection := config.ProviderConnection{
			Protocol:            config.ConnectionResponses,
			Endpoint:            &endpoint,
			EnvironmentVariable: &env,
			Usage:               &usage,
		}
		wire := protoapi.ConnectionToProto("opencode-go", connection)
		if wire.Usage == nil {
			t.Fatalf("wire usage for %q = nil", usage)
		}
		if err := protoapi.Validate(wire); err != nil {
			t.Fatalf("validate usage %q: %v", usage, err)
		}
		id, received, err := protoapi.ConnectionFromProto(wire)
		if err != nil {
			t.Fatalf("ConnectionFromProto usage %q: %v", usage, err)
		}
		if id != "opencode-go" || received.Usage == nil || *received.Usage != usage {
			t.Fatalf("round-trip connection = (%q, %v), want (%q, %q)", id, received.Usage, "opencode-go", usage)
		}
	}
}

func TestConnectionWithoutUsageOmitsProtoUsage(t *testing.T) {
	endpoint := "http://localhost:1234/v1"
	wire := protoapi.ConnectionToProto("local", config.ProviderConnection{
		Protocol: config.ConnectionResponses,
		Endpoint: &endpoint,
	})
	if wire.Usage != nil {
		t.Fatalf("wire usage = %v, want absent", *wire.Usage)
	}
	_, received, err := protoapi.ConnectionFromProto(wire)
	if err != nil {
		t.Fatalf("ConnectionFromProto: %v", err)
	}
	if received.Usage != nil {
		t.Fatalf("received usage = %q, want absent", *received.Usage)
	}
}

func TestConnectionUsageProtoValidation(t *testing.T) {
	endpoint := "http://localhost:1234/v1"
	env := "OPENCODE_API_KEY"
	usage := authpb.ConnectionUsage_CONNECTION_USAGE_QWEN_CLOUD
	if err := protoapi.Validate(&authpb.ConnectionDefinition{
		Id: "qwen", Protocol: authpb.ConnectionProtocol_CONNECTION_PROTOCOL_RESPONSES,
		Endpoint: &endpoint, EnvironmentVariable: &env, Usage: &usage,
	}); err != nil {
		t.Fatalf("API-key Responses connection with usage rejected: %v", err)
	}
	unspecified := authpb.ConnectionUsage_CONNECTION_USAGE_UNSPECIFIED
	for name, definition := range map[string]*authpb.ConnectionDefinition{
		"missing environment variable": {
			Id: "qwen", Protocol: authpb.ConnectionProtocol_CONNECTION_PROTOCOL_RESPONSES,
			Endpoint: &endpoint, Usage: &usage,
		},
		"non-Responses protocol": {
			Id: "qwen", Protocol: authpb.ConnectionProtocol_CONNECTION_PROTOCOL_GROK_API_KEY,
			EnvironmentVariable: &env, Usage: &usage,
		},
		"unspecified usage": {
			Id: "qwen", Protocol: authpb.ConnectionProtocol_CONNECTION_PROTOCOL_RESPONSES,
			Endpoint: &endpoint, EnvironmentVariable: &env, Usage: &unspecified,
		},
	} {
		if err := protoapi.Validate(definition); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestConnectionHeadersDoNotEnterProto(t *testing.T) {
	endpoint := "http://localhost:1234/v1"
	wire := protoapi.ConnectionToProto("opencode-go", config.ProviderConnection{
		Protocol: config.ConnectionResponses,
		Endpoint: &endpoint,
		Headers:  map[string]string{"x-opencode-session": "session-secret-value"},
	})
	encoded, err := protoapi.Marshal(wire)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	for _, secret := range []string{"x-opencode-session", "session-secret-value"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("serialized connection contains %q", secret)
		}
	}
}

func ptr(value string) *string { return &value }
