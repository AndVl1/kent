import { expect, test } from "bun:test";
import { create } from "@app/server-api-contract";
import {
  AuthService,
  AuthMethod,
  ConnectionFailureReason,
  ConnectionProtocol,
  ConnectionUsage,
  SubscriptionWindowBucket,
  SubscriptionQuotaSource,
  SubscriptionFailureClassification,
  SubscriptionFactsSchema,
  UsageLoginState,
  type SubscriptionFacts,
} from "@app/server-api-contract/gen/kent/api/auth/auth_pb";
import { FakeRpcTransport, unexpectedProjectOverflow } from "@/test-support/api";
import { ApiClient } from "./client";

const loginID = "9a033091-f67a-4e1d-9a6a-05caec0c03b0";

function statusResult(options: {
  method: AuthMethod;
  usage?: ConnectionUsage;
  partialFailure?: string | undefined;
  subscription?: SubscriptionFacts | undefined;
}) {
  const { method, partialFailure, subscription, usage } = options;
  return create(AuthService.method.getStatus.output, {
    outcome: {
      case: "success",
      value: {
        resolution: {
          resolution: {
            case: "known",
            value: {
              method,
              ...(usage === undefined ? {} : { usage }),
              connectionId: "connection",
              provider: { kind: 1, identifier: "openai" },
              methodFacts:
                method === AuthMethod.API_KEY
                  ? { case: "apiKey", value: { environmentVariable: "KEY" } }
                  : method === AuthMethod.NONE
                    ? { case: "noAuth", value: {} }
                    : { case: "oauth", value: {} },
            },
          },
          ...(partialFailure === undefined ? {} : { partialFailure: { cause: partialFailure } }),
        },
        subscription:
          subscription ??
          (partialFailure !== undefined || method !== AuthMethod.OAUTH
            ? { applicable: false }
            : {
                applicable: true,
                quotaSource: SubscriptionQuotaSource.CHATGPT,
                windows: [
                  { bucket: SubscriptionWindowBucket.DEFAULT, durationSeconds: 18000, usedPercent: 25 },
                ],
              }),
      },
    },
  });
}

function clientWithStatus(result: ReturnType<typeof statusResult>) {
  return new ApiClient(
    new FakeRpcTransport([
      {
        descriptor: AuthService.method.getStatus,
        result,
      },
    ]),
    unexpectedProjectOverflow,
  );
}

function client(method: AuthMethod, partialFailure?: string, subscription?: SubscriptionFacts) {
  return clientWithStatus(statusResult({ method, partialFailure, subscription }));
}

async function rejected(operation: () => Promise<unknown>): Promise<unknown> {
  try {
    await operation();
  } catch (error) {
    return error;
  }
  throw new Error("Expected operation to reject.");
}
test("optional plan and reset remain absent at the descriptor boundary", async () => {
  expect(await client(AuthMethod.OAUTH).getSubscriptionUsage("connection")).toMatchObject({
    plan: null,
    windows: [{ resetAt: null, limitName: null, meteredFeature: null, contributions: null }],
  });
});

test("provider-confirmed unsupported quota is omitted", async () => {
  const subscription = create(SubscriptionFactsSchema, {
    applicable: true,
    quotaSource: SubscriptionQuotaSource.GROK,
    failure: { cause: "unsupported" },
    failureClassification: SubscriptionFailureClassification.UNAVAILABLE_FOR_SIGN_IN_METHOD,
  });
  expect(
    await client(AuthMethod.OAUTH, undefined, subscription).getSubscriptionUsage("connection"),
  ).toBeNull();
});

test("unresolvable Session bindings are omitted", async () => {
  const transport = new FakeRpcTransport([
    {
      descriptor: AuthService.method.getStatus,
      result: create(AuthService.method.getStatus.output, {
        outcome: {
          case: "success",
          value: {
            resolution: { resolution: { case: "unavailable", value: { cause: "removed connection" } } },
            subscription: { applicable: false },
          },
        },
      }),
    },
  ]);
  const api = new ApiClient(transport, unexpectedProjectOverflow);
  expect(await api.getSubscriptionBinding(crypto.randomUUID())).toBeNull();
});

test("supplied plan, reset and zero Grok contributions remain structured", async () => {
  const subscription = create(SubscriptionFactsSchema, {
    applicable: true,
    plan: "SuperGrok",
    quotaSource: SubscriptionQuotaSource.GROK,
    windows: [
      {
        bucket: SubscriptionWindowBucket.ADDITIONAL,
        durationSeconds: 7200,
        usedPercent: 30,
        resetAt: { seconds: 1900000000n, nanos: 0 },
        limitName: "premium",
        meteredFeature: "requests",
        grokContributions: { buildUsedPercent: 0, chatUsedPercent: 30 },
      },
    ],
  });
  expect(await client(AuthMethod.OAUTH, undefined, subscription).getSubscriptionUsage("connection")).toEqual({
    plan: "SuperGrok",
    source: "grok",
    windows: [
      {
        bucket: "additional",
        durationSeconds: 7200,
        usedPercent: 30,
        resetAt: 1900000000000,
        limitName: "premium",
        meteredFeature: "requests",
        contributions: { build: 0, chat: 30 },
      },
    ],
  });
});

test("unsupported credential failures are omitted while signed-out subscriptions remain inspectable", async () => {
  expect(await client(AuthMethod.API_KEY, "Missing key").getSubscriptionUsage("connection")).toBeNull();
  expect(await client(AuthMethod.NONE).getSubscriptionUsage("connection")).toBeNull();
  expect(
    await client(AuthMethod.API_KEY, "Missing key").getSubscriptionBinding(
      "9a033091-f67a-4e1d-9a6a-05caec0c03b0",
    ),
  ).toEqual({ connectionID: "connection", supported: false });
  expect(client(AuthMethod.OAUTH, "Signed out").getSubscriptionUsage("connection")).rejects.toMatchObject({
    kind: "auth",
  });
  expect(
    client(AuthMethod.OAUTH, "Signed out").getSubscriptionBinding("9a033091-f67a-4e1d-9a6a-05caec0c03b0"),
  ).rejects.toMatchObject({
    kind: "auth",
    binding: { connectionID: "connection", supported: true },
  });
});

test("catalog marks usage connections as supported", async () => {
  const transport = new FakeRpcTransport([
    {
      descriptor: AuthService.method.getConnections,
      result: create(AuthService.method.getConnections.output, {
        outcome: {
          case: "success",
          value: {
            connections: [
              { id: "chat", protocol: ConnectionProtocol.CHATGPT },
              { id: "grok_cli", protocol: ConnectionProtocol.GROK_CLI_PROXY },
              { id: "grok_oauth", protocol: ConnectionProtocol.GROK_OAUTH_API },
              {
                id: "opencode_go",
                protocol: ConnectionProtocol.RESPONSES,
                endpoint: "https://opencode.ai/inference/go/openai/v1",
                environmentVariable: "OPENCODE_API_KEY",
                usage: ConnectionUsage.OPENCODE_GO,
              },
              {
                id: "qwen_cloud",
                protocol: ConnectionProtocol.RESPONSES,
                endpoint: "https://token-plan.maas.qwencloudapi.com/compatible-mode/v1",
                environmentVariable: "DASHSCOPE_API_KEY",
                usage: ConnectionUsage.QWEN_CLOUD,
              },
              {
                id: "plain",
                protocol: ConnectionProtocol.RESPONSES,
                endpoint: "https://api.example.com/v1",
                environmentVariable: "OTHER_KEY",
              },
            ],
          },
        },
      }),
    },
  ]);
  expect(await new ApiClient(transport, unexpectedProjectOverflow).getSubscriptionConnections()).toEqual([
    { id: "chat", supported: true },
    { id: "grok_cli", supported: true },
    { id: "grok_oauth", supported: true },
    { id: "opencode_go", supported: true },
    { id: "qwen_cloud", supported: true },
    { id: "plain", supported: false },
  ]);
});

test.each([
  {
    quotaSource: SubscriptionQuotaSource.OPENCODE_GO,
    usage: ConnectionUsage.OPENCODE_GO,
    source: "opencode-go",
  },
  {
    quotaSource: SubscriptionQuotaSource.QWEN_CLOUD,
    usage: ConnectionUsage.QWEN_CLOUD,
    source: "qwen-cloud",
  },
] as const)(
  "maps $source quota usage and supports its session binding",
  async ({ quotaSource, usage, source }) => {
    const api = clientWithStatus(
      statusResult({
        method: AuthMethod.API_KEY,
        usage,
        subscription: create(SubscriptionFactsSchema, {
          applicable: true,
          quotaSource,
          windows: [{ bucket: SubscriptionWindowBucket.DEFAULT, durationSeconds: 18000, usedPercent: 40 }],
        }),
      }),
    );
    expect(await api.getSubscriptionUsage("connection")).toMatchObject({
      source,
      windows: [{ usedPercent: 40 }],
    });
    expect(await api.getSubscriptionBinding(loginID)).toEqual({
      connectionID: "connection",
      supported: true,
    });
  },
);

test("usage sign-in-required failures remain structured quota errors", async () => {
  const api = clientWithStatus(
    statusResult({
      method: AuthMethod.API_KEY,
      usage: ConnectionUsage.QWEN_CLOUD,
      subscription: create(SubscriptionFactsSchema, {
        applicable: true,
        quotaSource: SubscriptionQuotaSource.QWEN_CLOUD,
        failure: { cause: "Usage sign-in required" },
        failureClassification: SubscriptionFailureClassification.USAGE_SIGN_IN_REQUIRED,
      }),
    }),
  );
  expect(await rejected(async () => api.getSubscriptionUsage("connection"))).toMatchObject({
    kind: "quota",
    source: "qwen-cloud",
    classification: "usage_sign_in_required",
    message: "Usage sign-in required",
  });
});

test("usage login start maps device instructions", async () => {
  const transport = new FakeRpcTransport([
    {
      descriptor: AuthService.method.startUsageLogin,
      result: create(AuthService.method.startUsageLogin.output, {
        outcome: {
          case: "success",
          value: {
            connectionId: "qwen_cloud",
            loginId: loginID,
            verificationUrl: "https://t.qwencloud.com/device",
            pollIntervalSeconds: 5n,
            expiresAt: { seconds: 1900000000n, nanos: 0 },
          },
        },
      }),
    },
  ]);
  const api = new ApiClient(transport, unexpectedProjectOverflow);
  expect(await api.startUsageLogin("qwen_cloud")).toEqual({
    connectionID: "qwen_cloud",
    loginID,
    verificationURL: "https://t.qwencloud.com/device",
    pollIntervalSeconds: 5,
    expiresAt: 1900000000000,
  });
  expect(transport.descriptorCalls[0]?.request).toMatchObject({ connectionId: "qwen_cloud" });
});

test.each([
  { state: UsageLoginState.PENDING, interval: 7n, expectedState: "pending", expectedInterval: 7 },
  { state: UsageLoginState.COMPLETE, interval: undefined, expectedState: "complete", expectedInterval: null },
  { state: UsageLoginState.EXPIRED, interval: undefined, expectedState: "expired", expectedInterval: null },
  { state: UsageLoginState.DENIED, interval: undefined, expectedState: "denied", expectedInterval: null },
] as const)(
  "usage login poll maps $expectedState",
  async ({ state, interval, expectedState, expectedInterval }) => {
    const transport = new FakeRpcTransport([
      {
        descriptor: AuthService.method.pollUsageLogin,
        result: create(AuthService.method.pollUsageLogin.output, {
          outcome: {
            case: "success",
            value: {
              state,
              ...(interval === undefined ? {} : { pollIntervalSeconds: interval }),
            },
          },
        }),
      },
    ]);
    const api = new ApiClient(transport, unexpectedProjectOverflow);
    expect(await api.pollUsageLogin("qwen_cloud", loginID)).toEqual({
      state: expectedState,
      pollIntervalSeconds: expectedInterval,
    });
    expect(transport.descriptorCalls[0]?.request).toMatchObject({
      connectionId: "qwen_cloud",
      loginId: loginID,
    });
  },
);

test("usage login errors remain structured RPC failures", async () => {
  const connectionFailure = new FakeRpcTransport([
    {
      descriptor: AuthService.method.startUsageLogin,
      result: create(AuthService.method.startUsageLogin.output, {
        outcome: {
          case: "error",
          value: {
            code: "connection_failure",
            detail: {
              case: "connectionFailure",
              value: {
                reason: ConnectionFailureReason.NOT_SUBSCRIPTION,
                connectionId: "plain",
              },
            },
          },
        },
      }),
    },
  ]);
  expect(
    await rejected(async () =>
      new ApiClient(connectionFailure, unexpectedProjectOverflow).startUsageLogin("plain"),
    ),
  ).toMatchObject({
    code: "connection_failure",
    data: {
      detail: {
        case: "connectionFailure",
        value: { reason: ConnectionFailureReason.NOT_SUBSCRIPTION, connectionId: "plain" },
      },
    },
  });

  const internalFailure = new FakeRpcTransport([
    {
      descriptor: AuthService.method.pollUsageLogin,
      result: create(AuthService.method.pollUsageLogin.output, {
        outcome: {
          case: "error",
          value: {
            code: "internal_failure",
            detail: { case: "internalFailure", value: { cause: "sign-in store unavailable" } },
          },
        },
      }),
    },
  ]);
  expect(
    await rejected(async () =>
      new ApiClient(internalFailure, unexpectedProjectOverflow).pollUsageLogin("qwen_cloud", loginID),
    ),
  ).toMatchObject({
    code: "internal_failure",
    message: "sign-in store unavailable",
  });
});

test.each([
  {
    method: AuthService.method.getStatus,
    read: async (api: ApiClient) => api.getSubscriptionBinding("9a033091-f67a-4e1d-9a6a-05caec0c03b0"),
  },
  {
    method: AuthService.method.getStatus,
    read: async (api: ApiClient) => api.getSubscriptionUsage("connection"),
  },
  {
    method: AuthService.method.getConnections,
    read: async (api: ApiClient) => api.getSubscriptionConnections(),
  },
])("preserves supplied internal-failure diagnostics for Auth reads %#", async ({ method, read }) => {
  const cause = crypto.randomUUID();
  const transport = new FakeRpcTransport([
    {
      descriptor: method,
      result: create(method.output, {
        outcome: {
          case: "error",
          value: {
            code: "internal_failure",
            detail: { case: "internalFailure", value: { cause } },
          },
        },
      }),
    },
  ]);
  expect(read(new ApiClient(transport, unexpectedProjectOverflow))).rejects.toMatchObject({
    code: "internal_failure",
    message: cause,
  });
});
