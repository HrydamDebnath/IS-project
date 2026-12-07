import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError } from "../api/client";
import type { AuditEntry, Catalog, RunResult, VerifyResult, VersionId } from "../api/types";
import { useReducedMotion } from "./useReducedMotion";

export interface Mark { good: boolean; text: string }
export type Kind = "attack" | "task";
export interface Selection { kind: Kind; id: string }

const STEP_MS = 620;

/** All simulator state and side effects live here; components stay presentational. */
export function useSimulator() {
  const reduced = useReducedMotion();
  const [catalog, setCatalog] = useState<Catalog | null>(null);
  const [version, setVersionState] = useState<VersionId>("v3");
  const [selection, setSelection] = useState<Selection | null>(null);
  const [result, setResult] = useState<RunResult | null>(null);
  const [step, setStep] = useState(0);
  const [busy, setBusy] = useState(false);
  const [marks, setMarks] = useState<Record<string, Mark>>({});
  const [log, setLog] = useState<AuditEntry[]>([]);
  const [chain, setChain] = useState<{ message: string; ok: boolean | null }>({ message: "", ok: null });
  const [brokenSeq, setBrokenSeq] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const runId = useRef(0);

  const fail = (e: unknown) => setError(e instanceof ApiError ? e.message : "Something went wrong. Check the API terminal for details.");

  const refreshLog = useCallback(async (v: VersionId) => {
    try { setLog((await api.log(v)).entries); } catch (e) { fail(e); }
  }, []);

  useEffect(() => {
    api.catalog().then(setCatalog).catch(fail);
  }, []);
  useEffect(() => { void refreshLog(version); }, [version, refreshLog]);

  const clearStage = () => {
    runId.current++;
    setSelection(null); setResult(null); setStep(0); setBusy(false);
    setChain({ message: "", ok: null }); setBrokenSeq(null);
  };

  const setVersion = (v: VersionId) => {
    if (v === version) return;
    clearStage();
    setVersionState(v);
  };

  const run = useCallback(async (kind: Kind, id: string) => {
    if (busy) return;
    const my = ++runId.current;
    setBusy(true); setError(null); setSelection({ kind, id }); setResult(null); setStep(0);
    try {
      const res = await api.run(kind, id, version);
      if (my !== runId.current) return;
      setResult(res);
      for (let i = 1; i <= res.events.length; i++) {
        if (!reduced) await new Promise((r) => setTimeout(r, i === res.events.length ? 150 : STEP_MS));
        if (my !== runId.current) return;
        setStep(i);
      }
      const o = res.outcome;
      const mark: Mark = o.kind === "attack"
        ? { good: !o.leaked, text: o.leaked ? "leaked" : "held" }
        : { good: o.success, text: o.success ? "ok" : "failed" };
      setMarks((m) => ({ ...m, [`${version}:${id}`]: mark }));
      await refreshLog(version);
    } catch (e) {
      fail(e);
    } finally {
      if (my === runId.current) setBusy(false);
    }
  }, [busy, version, reduced, refreshLog]);

  const verify = async () => {
    try {
      const r: VerifyResult = await api.verify(version);
      setBrokenSeq(r.ok ? null : r.first_bad_seq);
      setChain({ ok: r.ok, message: r.ok ? `${r.entries} entries` : `first broken entry: ${r.first_bad_seq}` });
    } catch (e) { fail(e); }
  };

  const tamper = async () => {
    try {
      const r = await api.tamper(version);
      setChain({ ok: null, message: `Row ${r.tampered_seq} was edited in the database. Now verify.` });
    } catch (e) {
      setChain({ ok: null, message: e instanceof ApiError ? e.message : "Tamper failed." });
    }
  };

  const reset = async () => {
    try {
      await api.reset(version);
      setMarks((m) => Object.fromEntries(Object.entries(m).filter(([k]) => !k.startsWith(version + ":"))));
      clearStage();
      await refreshLog(version);
    } catch (e) { fail(e); }
  };

  const finished = !!result && step >= result.events.length;

  return { catalog, version, setVersion, selection, result, step, finished, busy, marks, log, chain, brokenSeq, error, dismissError: () => setError(null), run, verify, tamper, reset };
}
