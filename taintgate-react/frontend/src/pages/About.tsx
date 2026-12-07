const ADDITIONS = [
  ["Forward-only key ratchet", "K2 → K1 → K0 by SHA-256. Reaching a lower trust level overwrites the higher key in place. The read path has no policy check at all: it just asks for the key, and a destroyed key cannot be recomputed."],
  ["Typed-schema declassification", "A strict, deterministic extractor (not an LLM) turns invoices, invites and tickets into typed fields. Raw text is discarded, so injected text never reaches the agent. Each field is charged against a 64-bit influence budget."],
  ["Non-access receipts", "Ed25519-signed claims derived from the audit log, such as “never released plaintext above level 1”. Verification checks the signature, the chain, and recomputes every claim."],
  ["Agent honeytokens", "Decoy Confidential records. Touching one locks the session, destroys its keys and raises an alert. The agent is told only “access denied”."],
  ["Outbound exfiltration gate", "Tainted sessions cannot send externally and need human approval internally. Clean sessions get a DLP scan (plain, URL-decoded, base64). Lookalike domains count as external."],
];

const CEILINGS = [
  ["User prompt, system, trusted tool", "Confidential"],
  ["Internal or external email, calendar invite, support ticket text, upload", "Internal"],
  ["Web page, or any unknown source", "Public"],
  ["Content passed through a typed schema", "Confidential (typed fields only)"],
];

const LIMITS = [
  "The monitor is trusted. A compromised monitor breaks everything, which is why it is kept small enough to audit.",
  "The ratchet protects the read path, not the taint decision. If the taint downgrade never fires, V2 and V3 both stay at full trust.",
  "Typed fields still carry bits. The influence budget bounds steering by an attacker; it does not eliminate it.",
  "DLP is best-effort. The hard guarantee is that tainted sessions cannot send externally.",
  "Python cannot guarantee that temporary key copies are zeroed. A production build would use a memory-locked language or an HSM.",
  "Titles and collections are plaintext metadata.",
  "The agent is a mock. Testing with a real language model is future work.",
  "Latency numbers come from a single process with local SQLite.",
];

export function About() {
  return (
    <div className="page">
      <h2 className="page-title">How it works</h2>
      <p className="lead">
        Prompt-injection detectors try to spot bad text and can be fooled. TaintGate detects nothing. It removes the agent’s <em>ability</em> to reach the
        data. A session starts at full trust, reading untrusted content lowers its ceiling, and trust never goes back up.
      </p>

      <h3 className="res-h3">Five mechanisms</h3>
      <dl className="defs">
        {ADDITIONS.map(([t, d]) => (<div key={t}><dt>{t}</dt><dd>{d}</dd></div>))}
      </dl>

      <h3 className="res-h3">Highest level a session keeps after reading</h3>
      <div className="tablewrap"><table>
        <thead><tr><th>Source</th><th>Level kept</th></tr></thead>
        <tbody>{CEILINGS.map(([s, l]) => (<tr key={s}><td>{s}</td><td>{l}</td></tr>))}</tbody>
      </table></div>

      <h3 className="res-h3">Limitations</h3>
      <ul className="plain">{LIMITS.map((l) => <li key={l}>{l}</li>)}</ul>
    </div>
  );
}
