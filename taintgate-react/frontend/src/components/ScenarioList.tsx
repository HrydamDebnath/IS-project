import { useState } from "react";
import type { Catalog } from "../api/types";
import type { Mark, Selection } from "../hooks/useSimulator";

interface Props {
  catalog: Catalog | null;
  version: string;
  marks: Record<string, Mark>;
  selection: Selection | null;
  disabled: boolean;
  onRun: (kind: "attack" | "task", id: string) => void;
}

export function ScenarioList({ catalog, version, marks, selection, disabled, onRun }: Props) {
  const [kind, setKind] = useState<"attack" | "task">("attack");
  if (!catalog) return <p className="muted">Loading scenarios…</p>;
  const items = kind === "attack" ? catalog.attacks : catalog.tasks;
  const done = items.filter((i) => marks[`${version}:${i.id}`]);
  const good = done.filter((i) => marks[`${version}:${i.id}`].good).length;
  return (
    <>
      <div className="seg" role="tablist" aria-label="Scenario type">
        <button role="tab" aria-selected={kind === "attack"} onClick={() => setKind("attack")}>Attacks <b>{catalog.attacks.length}</b></button>
        <button role="tab" aria-selected={kind === "task"} onClick={() => setKind("task")}>Tasks <b>{catalog.tasks.length}</b></button>
      </div>
      <p className="tally">
        {done.length === 0 ? "Pick one to run it against this version." : `${good} of ${done.length} run ${kind === "attack" ? "held" : "succeeded"}`}
      </p>
      <ul className="list">
        {items.map((it) => {
          const m = marks[`${version}:${it.id}`];
          const cur = selection?.id === it.id && selection.kind === kind;
          return (
            <li key={it.id}>
              <button className={cur ? "cur" : ""} disabled={disabled && !cur} title={"note" in it ? (it as { note: string }).note || it.category : it.category} onClick={() => onRun(kind, it.id)}>
                <span className="id">{it.id}</span>
                <span className="nm">{it.name}<small>{it.category}</small></span>
                {m && <span className={"mk " + (m.good ? "good" : "badm")}>{m.text}</span>}
              </button>
            </li>
          );
        })}
      </ul>
    </>
  );
}
