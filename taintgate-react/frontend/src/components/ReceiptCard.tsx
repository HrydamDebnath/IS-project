import type { Receipt } from "../api/types";
import { LEVELS, levelName } from "../lib/constants";

export function ReceiptCard({ receipt, verified }: { receipt: Receipt; verified: boolean | null }) {
  const c = receipt.claims;
  const k = c.key_level_after_taint;
  const rows: [string, string][] = [
    ["highest plaintext released", levelName(c.max_plaintext_level_released)],
    ["key level after taint", k == null ? "never tainted" : k < 0 ? "all destroyed" : LEVELS[k].key],
    ["refused reads", String(c.denied_reads)],
    ["outbound", `sent ${c.outbound.sent} · blocked ${c.outbound.blocked} · held ${c.outbound.pending}`],
    ["log head", c.audit_head_hash.slice(0, 16) + "…"],
  ];
  return (
    <section className="receipt">
      <h3>
        Signed non-access receipt{" "}
        <span className={"pill " + (verified ? "ok" : "bad")}>{verified ? "signature and log verified" : "verification failed"}</span>
      </h3>
      <p className="st">{c.statement}</p>
      <dl>
        {rows.map(([a, b]) => (
          <div key={a} className="kv"><dt>{a}</dt><dd>{b}</dd></div>
        ))}
      </dl>
    </section>
  );
}
