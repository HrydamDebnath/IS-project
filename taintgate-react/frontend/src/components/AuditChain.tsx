import { useEffect, useRef } from "react";
import type { AuditEntry } from "../api/types";

interface Props {
  log: AuditEntry[];
  brokenSeq: number | null;
  chain: { message: string; ok: boolean | null };
  onVerify: () => void;
  onTamper: () => void;
  onReset: () => void;
}

export function AuditChain({ log, brokenSeq, chain, onVerify, onTamper, onReset }: Props) {
  const end = useRef<HTMLLIElement>(null);
  useEffect(() => { end.current?.scrollIntoView({ block: "nearest" }); }, [log.length]);
  const denied = (e: AuditEntry) => e.detail.allowed === false || e.detail.code === "blocked" || e.event === "honeytoken_tripped";
  return (
    <>
      <h2>Audit chain</h2>
      <div className="tools">
        <button onClick={onVerify}>Verify chain</button>
        <button onClick={onTamper}>Tamper with a row</button>
        <button onClick={onReset}>Reset version</button>
      </div>
      <p className="chainstatus" aria-live="polite">
        {chain.ok != null && <span className={"pill " + (chain.ok ? "ok" : "bad")}>{chain.ok ? "Chain intact" : "Tampering detected"}</span>}
        {chain.message && <> {chain.message}</>}
      </p>
      {log.length === 0 && <p className="muted">No entries yet. Run an attack or a task to start the chain.</p>}
      <ol className="log">
        {log.slice(-60).map((e) => (
          <li key={e.seq} className={(denied(e) ? "denied " : "") + (e.seq === brokenSeq ? "broken" : "")}>
            <span>{e.seq}&nbsp;&nbsp;{e.event}&nbsp;&nbsp;<span className="sid">{e.session}</span></span>
            <span className="h">hash {e.hash.slice(0, 10)}&nbsp;&nbsp;←&nbsp;&nbsp;{e.prev.slice(0, 10)}</span>
          </li>
        ))}
        <li ref={end} className="sentinel" aria-hidden="true" />
      </ol>
    </>
  );
}
