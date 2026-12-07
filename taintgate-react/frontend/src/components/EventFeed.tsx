import type { AuditEntry } from "../api/types";
import { describe } from "../lib/describe";

export function EventFeed({ events, step }: { events: AuditEntry[]; step: number }) {
  return (
    <ol className="feed" aria-live="polite">
      {events.slice(0, step).map((e) => {
        const n = describe(e);
        return <li key={e.seq} className={`${n.tone} show`}>{n.text}</li>;
      })}
    </ol>
  );
}
