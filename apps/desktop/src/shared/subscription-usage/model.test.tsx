import { expect, test, vi } from "bun:test";
import { RegistryProvider, useAtomValue, useAtomSet } from "@effect/atom-react";
import { QueryClient } from "@tanstack/react-query";
import { act, fireEvent, render, renderHook, screen, waitFor } from "@testing-library/react";
import { useEffect, type ReactNode } from "react";
import { appI18n } from "@/i18n";
import { createTestServices, TestAppProviders } from "@/test-support/app-services";
import { deferred } from "@/test-support/chat-runtime";
import {
  SubscriptionReadError,
  type SubscriptionUsage,
  type SubscriptionConnection,
} from "@/api";
import type { UsageLoginStatus } from "@/api/subscriptionUsage";
import { createSubscriptionUsageModel } from "./model";
import { UsageContent } from "./UsageContent";
import { useSubscriptionUsageModel } from "./useSubscriptionUsageModel";

const usage: SubscriptionUsage = { plan: "Pro", source: "chatgpt", windows: [] };

function setup(connections: readonly SubscriptionConnection[] | Error = [{ id: "one", supported: true }]) {
  const { api } = createTestServices([]);
  const client = new QueryClient();
  const read = vi.spyOn(api, "getSubscriptionUsage");
  const binding = vi
    .spyOn(api, "getSubscriptionBinding")
    .mockResolvedValue({ connectionID: "one", supported: true });
  const catalog = vi.spyOn(api, "getSubscriptionConnections");
  if (connections instanceof Error) catalog.mockRejectedValue(connections);
  else catalog.mockResolvedValue(connections);
  const openExternalLink = vi.fn();
  const chrome = createSubscriptionUsageModel({ api, client, sessionID: null, openExternalLink });
  const chat = createSubscriptionUsageModel({ api, client, sessionID: "session", openExternalLink });
  const view = renderHook(
    () => ({
      chrome: useAtomValue(chrome.state),
      chat: useAtomValue(chat.state),
      chromeLogin: useAtomValue(chrome.login),
      openChrome: useAtomSet(chrome.open),
      openChat: useAtomSet(chat.open),
      retryChrome: useAtomSet(chrome.retry),
      retryChat: useAtomSet(chat.retry),
      signInChrome: useAtomSet(chrome.signIn),
    }),
    { wrapper: ({ children }: { children: ReactNode }) => <RegistryProvider>{children}</RegistryProvider> },
  );
  return { ...view, api, client, read, catalog, binding, openExternalLink };
}

test("unavailable Session bindings are hidden without quota reads", async () => {
  const view = setup();
  view.binding.mockResolvedValue(null);
  act(() => {
    view.result.current.openChat();
  });
  await waitFor(() => {
    expect(view.binding).toHaveBeenCalledTimes(1);
    expect(view.result.current.chat.hidden).toBe(true);
  });
  expect(view.result.current.chat.error).toBeNull();
  expect(view.read).not.toHaveBeenCalled();
});

test("two consumers share an in-flight connection read and its cached result", async () => {
  const view = setup();
  const response = deferred<SubscriptionUsage>();
  view.read.mockReturnValue(response.promise);
  act(() => {
    view.result.current.openChrome();
    view.result.current.openChat();
  });
  await waitFor(() => {
    expect(view.read).toHaveBeenCalledTimes(1);
  });
  await act(async () => {
    response.resolve(usage);
  });
  await waitFor(() => {
    expect(view.result.current.chrome.rows[0]?.data).toEqual(usage);
    expect(view.result.current.chat.rows[0]?.data).toEqual(usage);
  });
});

test("reopening explicitly refreshes without hiding cached content", async () => {
  const view = setup();
  view.read.mockResolvedValueOnce(usage);
  act(() => {
    view.result.current.openChrome();
  });
  await waitFor(() => {
    expect(view.result.current.chrome.rows[0]?.data).toEqual(usage);
  });
  const refresh = deferred<SubscriptionUsage>();
  view.read.mockReturnValueOnce(refresh.promise);
  act(() => {
    view.result.current.openChrome();
  });
  await waitFor(() => {
    expect(view.read).toHaveBeenCalledTimes(2);
  });
  expect(view.result.current.chrome.rows[0]?.data).toEqual(usage);
  await act(async () => {
    refresh.resolve({ ...usage, plan: "Plus" });
  });
  await waitFor(() => {
    expect(view.result.current.chrome.rows[0]?.data?.plan).toBe("Plus");
  });
});

test("successes appear progressively and Retry refreshes failures only", async () => {
  const view = setup([
    { id: "one", supported: true },
    { id: "two", supported: true },
    { id: "api", supported: false },
  ]);
  const slow = deferred<SubscriptionUsage>();
  view.read.mockImplementation(async (id) => {
    if (id === "one") return usage;
    return slow.promise;
  });
  act(() => {
    view.result.current.openChrome();
  });
  await waitFor(() => {
    expect(view.result.current.chrome.rows[0]?.data).toEqual(usage);
  });
  await act(async () => {
    slow.reject(new Error("Quota unavailable"));
  });
  await waitFor(() => {
    expect(view.result.current.chrome.failed).toBe(true);
  });
  view.read.mockResolvedValue(usage);
  act(() => {
    view.result.current.retryChrome(undefined);
  });
  await waitFor(() => {
    expect(view.result.current.chrome.failed).toBe(false);
  });
  expect(view.read.mock.calls.map(([id]) => id)).toEqual(["one", "two", "two"]);
});

test("Retry resolves failed prerequisites before loading their connections", async () => {
  const view = setup(new Error("Catalog unavailable"));
  view.read.mockResolvedValue(usage);
  act(() => {
    view.result.current.openChrome();
  });
  await waitFor(() => {
    expect(view.result.current.chrome.error).toBeInstanceOf(Error);
  });
  expect(view.read).not.toHaveBeenCalled();
  view.catalog.mockResolvedValue([{ id: "one", supported: true }]);
  act(() => {
    view.result.current.retryChrome(undefined);
  });
  await waitFor(() => {
    expect(view.result.current.chrome.rows[0]?.data).toEqual(usage);
  });
  view.binding.mockRejectedValueOnce(new Error("Binding unavailable"));
  act(() => {
    view.result.current.openChat();
  });
  await waitFor(() => {
    expect(view.result.current.chat.error).toBeInstanceOf(Error);
  });
  view.binding.mockResolvedValue({ connectionID: "two", supported: true });
  act(() => {
    view.result.current.retryChat(undefined);
  });
  await waitFor(() => {
    expect(view.result.current.chat.rows[0]?.id).toBe("two");
  });
  await waitFor(() => {
    expect(view.result.current.chat.rows[0]?.data).toEqual(usage);
  });
});

test("a failed refresh retains cached usage with observable diagnostics", async () => {
  const view = setup();
  view.read.mockResolvedValueOnce(usage);
  act(() => {
    view.result.current.openChrome();
  });
  await waitFor(() => {
    expect(view.result.current.chrome.rows[0]?.data).toEqual(usage);
  });
  view.read.mockRejectedValueOnce(new Error("Quota unavailable"));
  act(() => {
    view.result.current.openChrome();
  });
  await waitFor(() => {
    expect(view.result.current.chrome.failed).toBe(true);
  });
  expect(view.result.current.chrome.rows[0]?.data).toEqual(usage);
  expect(view.result.current.chrome.rows[0]?.error).toBeInstanceOf(Error);
});

const qwenUsage: SubscriptionUsage = {
  plan: "Token Plan",
  source: "qwen-cloud",
  windows: [
    {
      bucket: "default",
      durationSeconds: 2592000,
      usedPercent: 20,
      resetAt: null,
      limitName: null,
      meteredFeature: null,
      contributions: null,
    },
  ],
};

function loginInstructions(connectionID = "one") {
  return {
    connectionID,
    loginID: "login-1",
    verificationURL: "https://example.test/verify",
    pollIntervalSeconds: 0,
    expiresAt: Date.now() + 60_000,
  };
}

test("usage sign-in opens the verification URL and refreshes usage after completion", async () => {
  const view = setup();
  view.read.mockResolvedValue(usage);
  const start = vi.spyOn(view.api, "startUsageLogin").mockResolvedValue(loginInstructions());
  const first = deferred<UsageLoginStatus>();
  const second = deferred<UsageLoginStatus>();
  const poll = vi.spyOn(view.api, "pollUsageLogin");
  poll.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
  act(() => {
    view.result.current.signInChrome("one");
  });
  await waitFor(() => {
    expect(view.result.current.chromeLogin).toMatchObject({
      state: "pending",
      connectionID: "one",
      verificationURL: "https://example.test/verify",
    });
  });
  expect(start).toHaveBeenCalledWith("one");
  expect(view.openExternalLink).toHaveBeenCalledTimes(1);
  expect(view.openExternalLink).toHaveBeenCalledWith("https://example.test/verify");
  await act(async () => {
    first.resolve({ state: "pending", pollIntervalSeconds: 0 });
  });
  await waitFor(() => {
    expect(poll).toHaveBeenCalledTimes(2);
  });
  expect(view.result.current.chromeLogin.state).toBe("pending");
  expect(view.read).not.toHaveBeenCalled();
  await act(async () => {
    second.resolve({ state: "complete", pollIntervalSeconds: null });
  });
  await waitFor(() => {
    expect(view.result.current.chromeLogin.state).toBe("complete");
  });
  expect(poll).toHaveBeenNthCalledWith(1, "one", "login-1");
  expect(poll).toHaveBeenNthCalledWith(2, "one", "login-1");
  await waitFor(() => {
    expect(view.read).toHaveBeenCalledWith("one");
  });
});

for (const terminal of ["expired", "denied"] as const) {
  test(`usage sign-in stops on ${terminal} without refreshing usage`, async () => {
    const view = setup();
    view.read.mockResolvedValue(usage);
    vi.spyOn(view.api, "startUsageLogin").mockResolvedValue(loginInstructions());
    vi.spyOn(view.api, "pollUsageLogin").mockResolvedValue({
      state: terminal,
      pollIntervalSeconds: null,
    });
    act(() => {
      view.result.current.signInChrome("one");
    });
    await waitFor(() => {
      expect(view.result.current.chromeLogin.state).toBe(terminal);
    });
    expect(view.read).not.toHaveBeenCalled();
  });
}

test("usage sign-in surfaces start failures without opening a link", async () => {
  const view = setup();
  const failure = new Error("Sign-in unavailable");
  vi.spyOn(view.api, "startUsageLogin").mockRejectedValue(failure);
  act(() => {
    view.result.current.signInChrome("one");
  });
  await waitFor(() => {
    expect(view.result.current.chromeLogin).toMatchObject({
      state: "failed",
      connectionID: "one",
      error: failure,
    });
  });
  expect(view.openExternalLink).not.toHaveBeenCalled();
});

test("usage sign-in surfaces poll failures", async () => {
  const view = setup();
  const failure = new Error("Poll unavailable");
  vi.spyOn(view.api, "startUsageLogin").mockResolvedValue(loginInstructions());
  vi.spyOn(view.api, "pollUsageLogin").mockRejectedValue(failure);
  act(() => {
    view.result.current.signInChrome("one");
  });
  await waitFor(() => {
    expect(view.result.current.chromeLogin).toMatchObject({
      state: "failed",
      connectionID: "one",
      error: failure,
    });
  });
  expect(view.openExternalLink).toHaveBeenCalledTimes(1);
});

function UsageHarness() {
  const model = useSubscriptionUsageModel(null);
  const open = useAtomSet(model.open);
  useEffect(() => {
    open();
  }, [open]);
  return <UsageContent model={model} />;
}

test("UsageContent offers sign-in for sign-in-required usage and refreshes after completion", async () => {
  const services = createTestServices([]);
  const openExternal = vi.spyOn(services.nativeBridge.links, "openExternal").mockResolvedValue(undefined);
  let reads = 0;
  vi.spyOn(services.api, "getSubscriptionConnections").mockResolvedValue([
    { id: "qwen", supported: true },
  ]);
  vi.spyOn(services.api, "getSubscriptionUsage").mockImplementation(async () => {
    reads += 1;
    if (reads === 1) {
      throw new SubscriptionReadError("Sign in required.", "quota", {
        source: "qwen-cloud",
        classification: "usage_sign_in_required",
      });
    }
    return qwenUsage;
  });
  vi.spyOn(services.api, "startUsageLogin").mockResolvedValue(loginInstructions("qwen"));
  const polled = deferred<UsageLoginStatus>();
  vi.spyOn(services.api, "pollUsageLogin").mockReturnValue(polled.promise);
  render(
    <TestAppProviders services={services} skipAnimations>
      <UsageHarness />
    </TestAppProviders>,
  );
  const button = await screen.findByRole("button", { name: appI18n.t("subscriptionUsage.signIn") });
  fireEvent.click(button);
  await waitFor(() => {
    expect(openExternal).toHaveBeenCalledWith("https://example.test/verify");
  });
  expect(await screen.findByText(appI18n.t("subscriptionUsage.signInPending"))).toBeInTheDocument();
  await act(async () => {
    polled.resolve({ state: "complete", pollIntervalSeconds: null });
  });
  await waitFor(() => {
    expect(reads).toBe(2);
  });
  await waitFor(() => {
    expect(screen.queryByRole("button", { name: appI18n.t("subscriptionUsage.signIn") })).toBeNull();
  });
  expect(
    screen.getAllByText(appI18n.t("subscriptionUsage.remaining", { percent: 80 })).length,
  ).toBeGreaterThan(0);
  expect(screen.queryByText(appI18n.t("subscriptionUsage.signInPending"))).toBeNull();
});
