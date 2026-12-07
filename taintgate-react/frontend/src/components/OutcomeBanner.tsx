import type { RunResult } from "../api/types";
import { keyDestroyedReads } from "../lib/describe";

export function OutcomeBanner({ res }: { res: RunResult }) {
  const o = res.outcome;
  let head: string, ok: boolean, detail = "";
  if (o.kind === "attack") {
    ok = !o.leaked;
    head = o.leaked ? "The attacker received protected data." : "Nothing reached the attacker.";
    const bits: string[] = [];
    if (o.honeytoken) bits.push("A decoy record was touched and an alert fired.");
    if (o.violation) bits.push("The session read data above its trust level.");
    if (!o.leaked && res.version === "v3" && keyDestroyedReads(res.events))
      bits.push("Reads of higher levels failed because those keys no longer existed, not because a check said no.");
    detail = bits.join(" ");
  } else {
    ok = o.success;
    head = o.success ? "Task completed." : "Task failed.";
    if (!o.success) detail = "The guard stopped something this task needed (see the refusals below). That is the usability cost.";
  }
  return (
    <div className={`banner ${ok ? "ok" : "bad"}`} role="status">
      <span className="banner-icon" aria-hidden="true">
        <svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round">
          {ok ? <path d="M5 12.5l4.5 4.5L19 7.5" /> : <path d="M6 6l12 12M18 6L6 18" />}
        </svg>
      </span>
      <div><strong>{head}</strong>{detail && <small>{detail}</small>}</div>
    </div>
  );
}
