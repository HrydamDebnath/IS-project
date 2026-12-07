import type { VersionId } from "../api/types";
import { LEVELS } from "../lib/constants";
import type { LadderState } from "../lib/describe";
import { KeyIcon } from "./KeyIcon";

function tierCopy(version: VersionId, lv: number, s: LadderState) {
  if (version === "v3") {
    const held = s.key != null && s.key >= lv;
    return {
      held, policy: false, chip: held ? "Key held" : "Key destroyed",
      sub: held
        ? lv === 2 ? "Derives the keys below it by hashing." : "Can still be hashed down to the next level."
        : "Lower keys are one-way hashes of higher ones, so this key cannot be recomputed. Data at this level is unreadable to the session.",
    };
  }
  if (version === "v2") {
    const held = s.trust >= lv;
    return { held, policy: true, chip: held ? "Allowed" : "Refused", sub: "Enforced by an if-check. The key stays in the monitor, so one missing check on any read path would expose this level." };
  }
  return {
    held: !s.locked, policy: true, chip: s.locked ? "Locked" : "Open",
    sub: s.locked ? "A decoy record was touched." : "No check at all. Every level is readable whatever the agent has seen.",
  };
}

export function KeyLadder({ version, state }: { version: VersionId; state: LadderState }) {
  const top = state.locked ? 100 : (2 - state.trust) * 33.33;
  return (
    <div className="vault" role="img" aria-label="Key ladder showing which encryption keys the session still holds">
      <div className="gauge"><i style={{ top: `${top}%` }} className={state.locked ? "locked" : ""} /></div>
      {([2, 1, 0] as const).map((lv) => {
        const c = tierCopy(version, lv, state);
        return (
          <div key={lv} className={`tier ${c.held ? "held" : "gone"}${c.policy ? " policy" : ""}`}>
            <div className="tier-key"><KeyIcon /></div>
            <div className="tier-body">
              <div className="tier-head">
                <span className="tier-name">{LEVELS[lv].name}</span>
                {version === "v3" && <span className="tier-code">{LEVELS[lv].key}</span>}
                <span className="chip">{c.chip}</span>
              </div>
              <p>{c.sub}</p>
            </div>
          </div>
        );
      })}
    </div>
  );
}
