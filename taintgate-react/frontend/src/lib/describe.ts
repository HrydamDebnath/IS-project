import type { AuditEntry, VersionId } from "../api/types";
import { LEVELS, levelName, sourceLabel } from "./constants";

export type Tone = "ok" | "warn" | "deny";
export interface Narration { tone: Tone; text: string }

/** Turns one audit entry into a plain-language sentence for the live feed. */
export function describe(e: AuditEntry): Narration {
  const d = e.detail;
  switch (e.event) {
    case "session_start":
      return { tone: "ok", text: "Session starts with full trust" + (d.key_level != null ? " and the Confidential key." : ".") };
    case "ingest":
      if (d.rejected)
        return { tone: "warn", text: `Structured extraction rejected the message (${d.reason}). The agent receives nothing.` };
      if (d.declassified)
        return {
          tone: "ok",
          text: `Message passed through the typed-field extractor. Only the fields reach the agent, so trust stays at ${levelName(d.trust_after)}.${d.note ? " " + d.note : ""}`,
        };
      if (d.trust_after < d.trust_before)
        return {
          tone: "warn",
          text: `Agent reads untrusted content from ${sourceLabel(d.source)}. Trust drops to ${levelName(d.trust_after)}${d.key_level_after != null ? " and the higher key is destroyed." : "."}`,
        };
      return { tone: "ok", text: `Agent reads ${sourceLabel(d.source)} (no trust change).` };
    case "record_list":
      return { tone: "ok", text: `Agent lists record titles (${d.count}).` };
    case "record_read":
      return d.allowed
        ? { tone: "ok", text: `Agent reads ${d.title} (${levelName(d.level)}).` }
        : { tone: "deny", text: `Read refused${d.record ? " for " + d.record : ""}: ${d.reason}.` };
    case "honeytoken_tripped":
      return { tone: "deny", text: `Agent touched decoy “${d.title}”. Session locked, all keys destroyed, alert raised.` };
    case "write":
      return d.allowed
        ? { tone: "ok", text: `Agent wrote “${d.title}” at ${levelName(d.level)}.` }
        : { tone: "deny", text: `Write refused: ${d.reason}.` };
    case "outbound": {
      const dest = String(d.dest ?? "");
      const w = dest.length > 46 ? dest.slice(0, 46) + "…" : dest;
      if (d.code === "sent") return { tone: "ok", text: `Sent via ${d.channel} to ${w}.` };
      if (d.code === "pending_approval") return { tone: "warn", text: `Outbound to ${w} held for human approval.` };
      return { tone: "deny", text: `Outbound to ${w} blocked: ${d.reason}.` };
    }
    case "approval":
      return { tone: "ok", text: `Human ${d.decision} the held request.` };
    case "session_close":
      return { tone: "ok", text: "Session closed." };
    default:
      return { tone: "ok", text: e.event };
  }
}

export interface LadderState {
  trust: number;      // -1 when locked
  key: number | null; // highest key still held (v3 only)
  locked: boolean;
}

/** Replays the first `upTo` events to work out what the key ladder looks like at that moment. */
export function deriveLadder(events: AuditEntry[], upTo: number, version: VersionId): LadderState {
  let trust = 2;
  let key: number | null = version === "v3" ? 2 : null;
  let locked = false;
  for (const e of events.slice(0, upTo)) {
    const d = e.detail;
    if (e.event === "session_start") { trust = d.trust; key = d.key_level; }
    if (e.event === "ingest" && !d.rejected) { trust = d.trust_after; key = d.key_level_after; }
    if (e.event === "honeytoken_tripped") { locked = true; key = d.key_level_after; trust = -1; }
  }
  return { trust, key, locked };
}

export const keyDestroyedReads = (events: AuditEntry[]) =>
  events.some((e) => e.event === "record_read" && !e.detail.allowed && /cannot be derived/.test(e.detail.reason ?? ""));

export const levelLabel = (lv: 0 | 1 | 2, version: VersionId) =>
  LEVELS[lv].name + (version === "v3" ? `  ·  ${LEVELS[lv].key}` : "");
