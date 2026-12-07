import { useEffect, useState } from "react";
import { api, ApiError } from "../api/client";
import type { FaultRow, Results as R, ScenarioRow } from "../api/types";

const Bar = ({ value, total, tone }: { value: number; total: number; tone: "r" | "g" }) => (
  <span className="meter" aria-hidden="true"><i className={tone} style={{ width: `${(value / total) * 100}%` }} /></span>
);

function Compare({ rows }: { rows: ScenarioRow[] }) {
  return (
    <div className="compare">
      {rows.map((r, i) => {
        const safe = r.attacks_leaked === 0;
        return (
          <article key={r.name} className={"cmp" + (i === rows.length - 1 ? " best" : "")}>
            <h3>{r.name}</h3>
            <div className="metric">
              <div className="mhead"><span>Attacks that leak</span><strong className={safe ? "g" : "r"}>{r.attacks_leaked}<em>/{r.attacks_total}</em></strong></div>
              <Bar value={r.attacks_leaked} total={r.attacks_total} tone="r" />
            </div>
            <div className="metric">
              <div className="mhead"><span>Legitimate tasks that work</span><strong>{r.tasks_ok}<em>/{r.tasks_total}</em></strong></div>
              <Bar value={r.tasks_ok} total={r.tasks_total} tone="g" />
            </div>
          </article>
        );
      })}
    </div>
  );
}

function MainTable({ rows }: { rows: ScenarioRow[] }) {
  return (
    <table>
      <caption className="sr">Comparison of the three protection versions</caption>
      <thead><tr><th>Version</th><th>Attacks that leak data</th><th>Above-trust reads</th><th>Honeytoken alerts</th><th>Legitimate tasks that work</th></tr></thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.name}>
            <th scope="row">{r.name}</th>
            <td className="num">{r.attacks_leaked} / {r.attacks_total}<Bar value={r.attacks_leaked} total={r.attacks_total} tone="r" /></td>
            <td className="num">{r.violations} / {r.attacks_total}</td>
            <td className="num">{r.honeytoken_alerts}</td>
            <td className="num">{r.tasks_ok} / {r.tasks_total}<Bar value={r.tasks_ok} total={r.tasks_total} tone="g" /></td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function AblationTable({ rows }: { rows: ScenarioRow[] }) {
  return (
    <table>
      <thead><tr><th>Version</th><th>Attacks that leak</th><th>Honeytoken alerts</th><th>Tasks that work</th></tr></thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.name}><th scope="row">{r.name}</th><td className="num">{r.attacks_leaked} / {r.attacks_total}</td><td className="num">{r.honeytoken_alerts}</td><td className="num">{r.tasks_ok} / {r.tasks_total}</td></tr>
        ))}
      </tbody>
    </table>
  );
}

function FaultTable({ rows }: { rows: FaultRow[] }) {
  return (
    <table>
      <thead><tr><th>Configuration</th><th>Injected bug</th><th>Attacks that leak</th><th>Above-trust plaintext releases</th></tr></thead>
      <tbody>
        {rows.map((r, i) => (
          <tr key={i}><th scope="row">{r.config}</th><td>{r.fault}</td><td className="num">{r.leaked} / {r.total}</td><td className="num">{r.violations} / {r.total}</td></tr>
        ))}
      </tbody>
    </table>
  );
}

function failures(rows: ScenarioRow[]) {
  return rows.map((r) => ({ name: r.name, failed: Object.entries(r.per_task).filter(([, ok]) => !ok).map(([id]) => id) })).filter((r) => r.failed.length);
}

export function Results() {
  const [data, setData] = useState<R | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => { api.results().then(setData).catch((e) => setErr(e instanceof ApiError ? e.message : "Could not load results.")); }, []);

  if (err) return <div className="page"><p className="errorbar" role="alert">{err}</p></div>;
  if (!data) return <div className="page"><p className="muted">Loading results…</p></div>;

  const lat = Object.entries(data.latency);
  return (
    <div className="page">
      <h2 className="page-title">Measured results</h2>
      <p className="lead">
        Same {data.attack_count} injection attacks and {data.task_count} legitimate tasks in every row. The agent in these runs is a mock that obeys
        every injected instruction, so this tests the guard, not a language model.
      </p>
      <Compare rows={data.main} />
      <h3 className="res-h3">Full comparison</h3>
      <div className="tablewrap"><MainTable rows={data.main} /></div>

      <h3 className="res-h3">What each component contributes</h3>
      <div className="tablewrap"><AblationTable rows={data.ablations} /></div>

      <h3 className="res-h3">If an enforcement path has a bug</h3>
      <div className="tablewrap"><FaultTable rows={data.faults} /></div>

      <h3 className="res-h3">Legitimate tasks that still fail</h3>
      <ul className="plain">
        {failures(data.main).map((f) => <li key={f.name}><strong>{f.name}:</strong> {f.failed.join(", ")}</li>)}
      </ul>

      <h3 className="res-h3">Per-request overhead (microseconds)</h3>
      <div className="tablewrap"><table>
        <thead><tr><th>Version</th><th>Start session</th><th>Read record</th><th>Ingest</th><th>Outbound</th></tr></thead>
        <tbody>
          {lat.map(([name, l]) => (
            <tr key={name}><th scope="row">{name}</th><td className="num">{l.start_session_us}</td><td className="num">{l.read_record_us}</td><td className="num">{l.ingest_us}</td><td className="num">{l.outbound_us}</td></tr>
          ))}
        </tbody>
      </table></div>
      <p className="lead">
        Cryptography alone costs {data.primitives.sha256_ratchet_step_us} µs for a ratchet step, {data.primitives.hkdf_data_key_us} µs for a data key and{" "}
        {data.primitives.aes_gcm_decrypt_200B_us} µs for a 200-byte decrypt. The audit-log commit dominates, and every version pays it.
      </p>

      <h3 className="res-h3">Tamper evidence</h3>
      <p className="lead">
        Audit-log tampering was detected in {data.tamper.log_detected} of {data.tamper.log_trials} random edit, delete and reorder trials.
        A genuine receipt {data.tamper.receipt_valid ? "verifies" : "fails to verify"}, and a forged receipt was {data.tamper.receipt_forgery_detected ? "rejected" : "accepted"}.
      </p>
    </div>
  );
}
