import { useMemo } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useAppServices, useOpenExternalLink } from "@/app-facade";
import { createSubscriptionUsageModel } from "./model";

export function useSubscriptionUsageModel(sessionID: string | null) {
  const { api } = useAppServices();
  const client = useQueryClient();
  const openExternalLink = useOpenExternalLink();
  return useMemo(
    () => createSubscriptionUsageModel({ api, client, sessionID, openExternalLink }),
    [api, client, openExternalLink, sessionID],
  );
}
