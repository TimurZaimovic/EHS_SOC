import { useState } from "react";
import { Link } from "react-router-dom";

import { ApiError } from "../api/client";
import { useReviewFinding } from "../api/hooks";
import { isFinding, type KitsuneDisposition, type KitsuneRun } from "../api/types";
import { relativeTime } from "../lib/format";
import { useTenant } from "../tenant/TenantContext";
import { KitsuneTag } from "./Kitsune";
import { SeverityBadge } from "./Severity";

const DISPOSITION_TEXT: Record<KitsuneDisposition, string> = {
  accepted: "Accepted",
  rejected: "Rejected",
  escalated: "Escalated",
};

const CONFIDENCE_TEXT = { low: "Low confidence", medium: "Medium confidence", high: "High confidence" };

/** Links to the events a statement rests on. */
function Evidence({ ids, current }: { ids: string[]; current?: string }) {
  return (
    <span className="evidence">
      {ids.map((id, i) => (
        <span key={id}>
          {i > 0 && " "}
          {id === current ? (
            <span className="evidence-ref">this event</span>
          ) : (
            <Link className="evidence-ref" to={`/events/${id}`} title={id}>
              event …{id.slice(-6)}
            </Link>
          )}
        </span>
      ))}
    </span>
  );
}

function Review({ run }: { run: KitsuneRun }) {
  const { can, me } = useTenant();
  const review = useReviewFinding();
  const [note, setNote] = useState("");
  const [open, setOpen] = useState(false);

  const decided = run.disposition && (
    <p className="finding-decision">
      <strong>{DISPOSITION_TEXT[run.disposition]}</strong>
      {run.disposition_by === me.id ? " by you" : ""} {relativeTime(run.disposition_at)}
    </p>
  );

  if (!can("kitsune:review")) return decided || <p className="muted">Not reviewed yet.</p>;

  const decide = (disposition: KitsuneDisposition) =>
    review.mutate(
      { runId: run.id, disposition, note: note.trim() || null },
      { onSuccess: () => { setOpen(false); setNote(""); } },
    );

  return (
    <div className="finding-review">
      {decided}
      {!open ? (
        <button type="button" className="btn btn-quiet" onClick={() => setOpen(true)}>
          {run.disposition ? "Change review" : "Review this finding"}
        </button>
      ) : (
        <div className="finding-review-form">
          <div className="field">
            <label htmlFor={`note-${run.id}`}>Note (optional, kept in the audit log)</label>
            <textarea id={`note-${run.id}`} value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} />
          </div>
          {review.isError && (
            <p className="form-error" role="alert">
              {review.error instanceof ApiError ? review.error.detail : "The review didn't save. Try again."}
            </p>
          )}
          <div className="button-row">
            <button type="button" className="btn btn-kitsune" disabled={review.isPending} onClick={() => decide("accepted")}>
              Accept
            </button>
            <button type="button" className="btn btn-quiet" disabled={review.isPending} onClick={() => decide("rejected")}>
              Reject
            </button>
            <button type="button" className="btn btn-quiet" disabled={review.isPending} onClick={() => decide("escalated")}>
              Escalate
            </button>
            <button type="button" className="link-button" onClick={() => setOpen(false)}>
              Cancel
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

export function FindingCard({ run, currentEventId }: { run: KitsuneRun; currentEventId?: string }) {
  const f = run.output;
  if (!isFinding(f)) return null;
  const refused = run.tool_calls.filter((c) => c.outcome === "refused").length;
  return (
    <article className="kitsune finding" aria-label="KITSUNE finding">
      <div className="finding-head">
        <KitsuneTag />
        <span className="muted">{relativeTime(run.finished_at ?? run.started_at)}</span>
      </div>
      <p className="finding-summary">{f.summary}</p>
      <p className="finding-sev">
        KITSUNE's severity assessment: <SeverityBadge severity={f.assessed_severity} />
      </p>

      <h3>What the data shows</h3>
      <ul className="finding-list">
        {f.facts.map((x, i) => (
          <li key={i}>
            {x.statement} <Evidence ids={x.evidence} current={currentEventId} />
          </li>
        ))}
      </ul>

      {f.hypotheses.length > 0 && (
        <>
          <h3>Possible explanations</h3>
          <ul className="finding-list">
            {f.hypotheses.map((x, i) => (
              <li key={i}>
                {x.statement} <span className="confidence">{CONFIDENCE_TEXT[x.confidence]}</span>{" "}
                <Evidence ids={x.evidence} current={currentEventId} />
              </li>
            ))}
          </ul>
        </>
      )}

      {f.recommendations.length > 0 && (
        <>
          <h3>Suggested next steps</h3>
          <ul className="finding-list">
            {f.recommendations.map((x, i) => (
              <li key={i}>
                {x.action} <span className="muted">{x.rationale}</span>
              </li>
            ))}
          </ul>
        </>
      )}

      <Review run={run} />

      <p className="finding-meta">
        {run.model_provider === "mock" ? "Test provider (no AI model)" : `Model ${run.model_id}`}, template{" "}
        {run.prompt_template_version}, {run.tool_calls.length} data lookups
        {refused ? `, ${refused} refused` : ""}
      </p>
    </article>
  );
}
