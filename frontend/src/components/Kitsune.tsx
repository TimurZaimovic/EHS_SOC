import { Link } from "react-router-dom";

import type { KitsuneStatus } from "../api/types";
import { kitsuneStateText, relativeTime } from "../lib/format";

export function KitsuneTag() {
  return (
    <span className="kitsune-tag">
      <svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true">
        <path d="M2 2l4 4h4l4-4v7a6 6 0 01-12 0z" fill="currentColor" />
      </svg>
      KITSUNE
    </span>
  );
}

export function KitsuneStateLine({ status }: { status: KitsuneStatus }) {
  const s = kitsuneStateText[status.state];
  return (
    <div className="kitsune-state">
      <span className="state-dot" data-state={status.state} aria-hidden="true" />
      <strong>{s.label}</strong>
      <span className="muted">{s.explain}</span>
    </div>
  );
}

/** Compact status for the overview. */
export function KitsuneStrip({ status }: { status: KitsuneStatus }) {
  const s = kitsuneStateText[status.state];
  const next = status.next_scheduled_analysis;
  return (
    <section className="kitsune" aria-label="KITSUNE status">
      <div className="kitsune-strip">
        <div>
          <KitsuneTag />
          <div className="kitsune-state">
            <span className="state-dot" data-state={status.state} aria-hidden="true" />
            <strong>{s.label}</strong>
            <span>
              {status.queue_size} item{status.queue_size === 1 ? "" : "s"} queued
              {next && status.state !== "active_analysis" ? `, next window ${relativeTime(next)}` : ""}
            </span>
          </div>
        </div>
        <Link to="/kitsune">Schedule and controls</Link>
      </div>
      <p className="kitsune-note">{status.note}</p>
    </section>
  );
}
