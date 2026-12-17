export type SubscriptionConnection = Readonly<{ id: string; supported: boolean }>;
export type SubscriptionBinding = Readonly<{ connectionID: string; supported: boolean }>;
export type SubscriptionUsageSource = "chatgpt" | "grok" | "opencode-go" | "qwen-cloud";
export type SubscriptionReadErrorClassification = "usage_sign_in_required";
export type SubscriptionWindow = Readonly<{
  bucket: "default" | "additional";
  durationSeconds: number;
  usedPercent: number;
  resetAt: number | null;
  limitName: string | null;
  meteredFeature: string | null;
  contributions: Readonly<{ build: number | null; chat: number | null }> | null;
}>;
export type SubscriptionUsage = Readonly<{
  plan: string | null;
  source: SubscriptionUsageSource | null;
  windows: readonly SubscriptionWindow[];
}>;
export class SubscriptionReadError extends Error {
  readonly source: SubscriptionUsageSource | null;
  readonly binding: SubscriptionBinding | null;
  readonly classification: SubscriptionReadErrorClassification | null;
  constructor(
    message: string,
    readonly kind: "binding" | "auth" | "quota",
    facts: Readonly<{
      source?: SubscriptionUsageSource | null;
      binding?: SubscriptionBinding | null;
      classification?: SubscriptionReadErrorClassification | null;
    }> = {},
  ) {
    super(message);
    this.source = facts.source ?? null;
    this.binding = facts.binding ?? null;
    this.classification = facts.classification ?? null;
  }
}

export type UsageLoginState = "pending" | "complete" | "expired" | "denied";
export type UsageLoginInstructions = Readonly<{
  connectionID: string;
  loginID: string;
  verificationURL: string;
  pollIntervalSeconds: number;
  expiresAt: number | null;
}>;
export type UsageLoginStatus = Readonly<{
  state: UsageLoginState;
  pollIntervalSeconds: number | null;
}>;
