import { useMemo } from "react";
import { useSimulator } from "../hooks/useSimulator";
import { deriveLadder } from "../lib/describe";
import { levelName, VERSION_LABELS } from "../lib/constants";
import { AuditChain } from "../components/AuditChain";
import { ErrorBar } from "../components/ErrorBar";
import { EventFeed } from "../components/EventFeed";
import { KeyLadder } from "../components/KeyLadder";
import { OutcomeBanner } from "../components/OutcomeBanner";
import { ReceiptCard } from "../components/ReceiptCard";
import { ScenarioList } from "../components/ScenarioList";
import type { VersionId } from "../api/types";

type Sim = ReturnType<typeof useSimulator>;

const BLURB: Record<VersionId, string> = {
  v1: "The agent can read everything. This is the baseline that shows what injection costs.",
  v2: "Policy checks refuse reads once a session is tainted. The vault key never leaves the monitor.",
  v3: "Keys are destroyed as trust drops, and typed-field extraction keeps common workflows running.",
};

export function Simulator({ sim }: { sim: Sim }) {
  const { catalog, version, selection, result, step, finished, busy, marks, log, chain, brokenSeq, error } = sim;
  const ladder = useMemo(() => deriveLadder(result?.events ?? [], step, version), [result, step, version]);

  const status = finished && result
    ? `Session ${result.session} finished with trust ${levelName(result.summary.trust)}.`
    : busy ? "Running…" : "Choose an attack or a task. Every run starts a fresh session with full trust.";

  return (
    <>
      <ErrorBar message={error} onDismiss={sim.dismissError} />
      <div className="versionbar">
        <div className="versionbar-inner">
          <div className="versions" role="group" aria-label="Protection version">
            {(Object.keys(VERSION_LABELS) as VersionId[]).map((v, i) => (
              <button key={v} aria-pressed={v === version} onClick={() => sim.setVersion(v)}>
                <span className="vnum">{i + 1}</span>{VERSION_LABELS[v]}
              </button>
            ))}
          </div>
          <p className="vblurb">{BLURB[version]}</p>
        </div>
      </div>
      <main className="grid">
        <aside className="panel scen" aria-label="Scenarios">
          <ScenarioList catalog={catalog} version={version} marks={marks} selection={selection} disabled={busy} onRun={sim.run} />
        </aside>

        <section className="stage" aria-label="Live session">
          <div className="stagecard">
            <KeyLadder version={version} state={ladder} />
            <p className="status" aria-live="polite">{status}</p>
          </div>
          {finished && result && <OutcomeBanner res={result} />}
          {result && <EventFeed events={result.events} step={step} />}
          {finished && result?.receipt && <ReceiptCard receipt={result.receipt} verified={result.receipt_ok} />}
        </section>

        <aside className="panel chain" aria-label="Audit log">
          <AuditChain log={log} brokenSeq={brokenSeq} chain={chain} onVerify={sim.verify} onTamper={sim.tamper} onReset={sim.reset} />
        </aside>
      </main>
    </>
  );
}
