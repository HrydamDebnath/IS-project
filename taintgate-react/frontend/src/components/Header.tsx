import { Guilloche } from "./Guilloche";
import { KeyIcon } from "./KeyIcon";

export type TabId = "simulator" | "results" | "about";
const TABS: { id: TabId; label: string }[] = [
  { id: "simulator", label: "Simulator" },
  { id: "results", label: "Measured results" },
  { id: "about", label: "How it works" },
];

export function Header({ tab, onTab }: { tab: TabId; onTab: (t: TabId) => void }) {
  return (
    <header className="masthead">
      <Guilloche className="rosette" />
      <div className="masthead-inner">
        <div className="topline">
          <div className="brand">
            <span className="brand-mark"><KeyIcon /></span>
            <span className="brand-name">TaintGate</span>
          </div>
          <nav className="tabs" aria-label="Sections">
            {TABS.map((t) => (
              <button key={t.id} className={t.id === tab ? "on" : ""} aria-current={t.id === tab ? "page" : undefined} onClick={() => onTab(t.id)}>
                {t.label}
              </button>
            ))}
          </nav>
        </div>
        <h1>An AI agent that reads a poisoned email should lose the keys to your data.</h1>
        <p className="tag">
          TaintGate sits between the agent and an encrypted vault. The moment the agent reads untrusted content, the keys to sensitive
          data are destroyed, so even a fully tricked agent cannot open what it shouldn’t.
        </p>
      </div>
    </header>
  );
}
