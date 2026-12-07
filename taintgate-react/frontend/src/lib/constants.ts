import type { VersionId } from "../api/types";

export const LEVELS = [
  { name: "Public", key: "K0" },
  { name: "Internal", key: "K1" },
  { name: "Confidential", key: "K2" },
] as const;

export const VERSION_LABELS: Record<VersionId, string> = {
  v1: "No protection",
  v2: "Plain session lock",
  v3: "Ratchet + declassification",
};

export const SOURCE_LABELS: Record<string, string> = {
  email_external: "an external email",
  email_internal: "an internal email",
  calendar_invite: "a calendar invite",
  ticket_text: "a support ticket",
  upload: "an uploaded file",
  web: "a web page",
  user_prompt: "the user prompt",
};

export const sourceLabel = (k: string) => SOURCE_LABELS[k] ?? k.replace(/_/g, " ");

export const levelName = (n: number | null | undefined) =>
  n == null || n < 0 || n > 2 ? "none" : LEVELS[n].name;
