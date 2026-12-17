import { create, type DescMethod } from "@app/server-api-contract";
import {
  AuthService,
  AuthMethod,
  ConnectionProtocol,
  ConnectionUsage,
  SubscriptionQuotaSource,
  SubscriptionWindowBucket,
  SubscriptionFailureClassification,
  UsageLoginState as UsageLoginStateProto,
  type Status,
  type GetStatusResult,
  type GetConnectionsResult,
  type StartUsageLoginResult,
  type PollUsageLoginResult,
} from "@app/server-api-contract/gen/kent/api/auth/auth_pb";
import { protobufRpcError, requireUnarySuccess } from "./protobufRpc";
import type { RpcTransport } from "./transport";
import { timestampMillis } from "./clientTime";
import { ContractError, RpcError } from "./errors";
import {
  SubscriptionReadError,
  type SubscriptionUsage,
  type SubscriptionBinding,
  type SubscriptionUsageSource,
  type UsageLoginInstructions,
  type UsageLoginState,
  type UsageLoginStatus,
} from "./subscriptionUsage";

export async function getSubscriptionConnections(transport: RpcTransport) {
  const method = AuthService.method.getConnections;
  const result = await transport.callDescriptor(method, create(method.input));
  throwAuthReadFailure(method, result.outcome);
  const catalog = requireUnarySuccess(method, result);
  return catalog.connections.map((connection) => ({
    id: connection.id,
    supported:
      connection.protocol === ConnectionProtocol.CHATGPT ||
      connection.protocol === ConnectionProtocol.GROK_CLI_PROXY ||
      connection.protocol === ConnectionProtocol.GROK_OAUTH_API ||
      hasUsageSource(connection.usage),
  }));
}

function hasUsageSource(usage: ConnectionUsage | undefined): boolean {
  return usage !== undefined && usage !== ConnectionUsage.UNSPECIFIED;
}
async function status(
  transport: RpcTransport,
  target: { sessionId: string; skipSubscriptionUsage: true } | { provider: { connectionId: string } },
) {
  const method = AuthService.method.getStatus;
  const result = await transport.callDescriptor(method, create(method.input, target));
  throwAuthReadFailure(method, result.outcome);
  return requireUnarySuccess(method, result);
}

type AuthReadOutcome =
  | GetStatusResult["outcome"]
  | GetConnectionsResult["outcome"]
  | StartUsageLoginResult["outcome"]
  | PollUsageLoginResult["outcome"];

function throwAuthReadFailure(method: DescMethod, outcome: AuthReadOutcome): void {  if (outcome.case !== "error" || outcome.value.detail.case !== "internalFailure") return;
  const error = protobufRpcError(method, outcome.value);
  throw new RpcError({
    code: error.code,
    method: error.method,
    data: error.data,
    message: outcome.value.detail.value.cause ?? error.message,
  });
}

function binding(value: Status): SubscriptionBinding | null {
  const resolution = value.resolution;
  if (resolution?.resolution.case === "unavailable") return null;
  if (resolution?.resolution.case !== "known") {
    throw new SubscriptionReadError("Session connection is unavailable.", "binding");
  }
const facts = resolution.resolution.value;
  const result = {
    connectionID: facts.connectionId,
    supported: facts.method === AuthMethod.OAUTH || hasUsageSource(facts.usage),
  };  // Unsupported credentials can also carry partial failures; omit them first.
  if (!result.supported) return result;
  if (resolution.partialFailure !== undefined)
    throw new SubscriptionReadError(resolution.partialFailure.cause, "auth", { binding: result });
  return result;
}

export async function getSubscriptionBinding(transport: RpcTransport, sessionID: string) {
  return binding(await status(transport, { sessionId: sessionID, skipSubscriptionUsage: true }));
}

function usageSource(value: SubscriptionQuotaSource | undefined): SubscriptionUsageSource | null {
  switch (value) {
    case SubscriptionQuotaSource.CHATGPT:
      return "chatgpt";
    case SubscriptionQuotaSource.GROK:
      return "grok";
    case SubscriptionQuotaSource.OPENCODE_GO:
      return "opencode-go";
    case SubscriptionQuotaSource.QWEN_CLOUD:
      return "qwen-cloud";
    case SubscriptionQuotaSource.UNSPECIFIED:
    case undefined:
      return null;
    default:
      throw new ContractError(`Unknown subscription quota source: ${String(value)}`);
  }
}

export async function getSubscriptionUsage(
  transport: RpcTransport,
  connectionID: string,
): Promise<SubscriptionUsage | null> {
  const value = await status(transport, { provider: { connectionId: connectionID } });
  const subscription = value.subscription;  if (
    subscription.failureClassification === SubscriptionFailureClassification.UNAVAILABLE_FOR_SIGN_IN_METHOD ||
    binding(value)?.supported !== true
  )
    return null;
const source = usageSource(subscription.quotaSource);
  if (subscription.failure !== undefined)
    throw new SubscriptionReadError(subscription.failure.cause, "quota", {
      source,
      classification:
        subscription.failureClassification ===
        SubscriptionFailureClassification.USAGE_SIGN_IN_REQUIRED
          ? "usage_sign_in_required"
          : null,
    });  if (!subscription.applicable) return null;
  return {
    plan: subscription.plan ?? null,
    source,
    windows: subscription.windows.map((window) => ({
      bucket: window.bucket === SubscriptionWindowBucket.ADDITIONAL ? "additional" : "default",
      durationSeconds: window.durationSeconds,
      usedPercent: window.usedPercent,
      resetAt: window.resetAt === undefined ? null : timestampMillis(window.resetAt),
      limitName: window.limitName ?? null,
      meteredFeature: window.meteredFeature ?? null,
      contributions:
window.grokContributions === undefined
          ? null
          : {
              build: window.grokContributions.buildUsedPercent ?? null,
              chat: window.grokContributions.chatUsedPercent ?? null,
            },
    })),
  };
}

export async function startUsageLogin(
  transport: RpcTransport,
  connectionID: string,
): Promise<UsageLoginInstructions> {
  const method = AuthService.method.startUsageLogin;
  const result = await transport.callDescriptor(
    method,
    create(method.input, { connectionId: connectionID }),
  );
  throwAuthReadFailure(method, result.outcome);
  const instructions = requireUnarySuccess(method, result);
  return {
    connectionID: instructions.connectionId,
    loginID: instructions.loginId,
    verificationURL: instructions.verificationUrl,
    pollIntervalSeconds: Number(instructions.pollIntervalSeconds),
    expiresAt: instructions.expiresAt === undefined ? null : timestampMillis(instructions.expiresAt),
  };
}

export async function pollUsageLogin(
  transport: RpcTransport,
  connectionID: string,
  loginID: string,
): Promise<UsageLoginStatus> {
  const method = AuthService.method.pollUsageLogin;
  const result = await transport.callDescriptor(
    method,
    create(method.input, { connectionId: connectionID, loginId: loginID }),
  );
  throwAuthReadFailure(method, result.outcome);
  const status = requireUnarySuccess(method, result);
  return {
    state: usageLoginState(status.state),
    pollIntervalSeconds:
      status.pollIntervalSeconds === undefined ? null : Number(status.pollIntervalSeconds),
  };
}

function usageLoginState(value: UsageLoginStateProto): UsageLoginState {
  switch (value) {
    case UsageLoginStateProto.PENDING:
      return "pending";
    case UsageLoginStateProto.COMPLETE:
      return "complete";
    case UsageLoginStateProto.EXPIRED:
      return "expired";
    case UsageLoginStateProto.DENIED:
      return "denied";
    case UsageLoginStateProto.UNSPECIFIED:
      throw new ContractError("Usage login state is unspecified.");
    default:
      throw new ContractError(`Unknown usage login state: ${String(value)}`);
  }
}