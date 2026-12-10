import { useState, type FormEvent } from "react";

import { ApiError } from "../api/client";
import { useAccessGrants, useGrantAction, useRequestAccess, type GrantAction } from "../api/hooks";
import type { AccessGrant, GrantScope, GrantState } from "../api/types";
import { Empty, ErrorState, Loading, NoPermission } from "../components/States";
import { dateTime, relativeTime } from "../lib/format";
import { useTenant } from "../tenant/TenantContext";

export const SCOPE_TEXT: Record<GrantScope, string> = {
  view: "View events, assets and KITSUNE",
  enrollment: "View, and enrol monitoring agents",
};

const STATE_TEXT: Record<GrantState, string> = {
  requested: "Waiting for approval",
  active: "Active",
  expired: "Ended",
  rejected: "Rejected",
  revoked: "Ended early",
  cancelled: "Withdrawn",
};

const DURATIONS = [
  [60, "1 hour"],
  [120, "2 hours"],
  [240, "4 hours"],
  [480, "8 hours"],
  [1440, "24 hours"],
] as const;

function durationText(min: number): string {
  return min % 60 === 0 ? `${min / 60} h` : `${min} min`;
}

function errorText(e: unknown, fallback: string): string {
  return e instanceof ApiError ? e.detail : fallback;
}

/** Approve / reject / end, with an optional note that goes to the audit log. */
function Decide({ grant, actions }: { grant: AccessGrant; actions: { action: GrantAction; label: string; primary?: boolean }[] }) {
  const act = useGrantAction();
  const [note, setNote] = useState("");
  const [open, setOpen] = useState(false);
  if (!open) {
    return (
      <div className="button-row">
        {actions.map((a) => (
          <button key={a.action} type="button" className={a.primary ? "btn" : "btn btn-quiet"} onClick={() => setOpen(true)}>
            {a.label}
          </button>
        ))}
      </div>
    );
  }
  return (
    <div className="decide">
      <div className="field">
        <label htmlFor={`note-${grant.id}`}>Note (optional, kept in the audit log)</label>
        <textarea id={`note-${grant.id}`} value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} />
      </div>
      {act.isError && (
        <p className="form-error" role="alert">
          {errorText(act.error, "That didn't save. Try again.")}
        </p>
      )}
      <div className="button-row">
        {actions.map((a) => (
          <button
            key={a.action}
            type="button"
            className={a.primary ? "btn" : "btn btn-quiet"}
            disabled={act.isPending}
            onClick={() => act.mutate({ id: grant.id, action: a.action, note: note.trim() || null }, { onSuccess: () => setOpen(false) })}
          >
            {a.label}
          </button>
        ))}
        <button type="button" className="link-button" onClick={() => setOpen(false)}>
          Cancel
        </button>
      </div>
    </div>
  );
}

function GrantCard({ g, mode }: { g: AccessGrant; mode: "admin" | "own" | "readonly" }) {
  const { me } = useTenant();
  const who = g.grantee_user_id === me.id ? "You" : (g.grantee_name ?? "EHS support engineer");
  let actions: { action: GrantAction; label: string; primary?: boolean }[] = [];
  if (mode === "admin" && g.state === "requested") {
    actions = [
      { action: "approve", label: `Approve for ${durationText(g.duration_minutes)}`, primary: true },
      { action: "reject", label: "Reject" },
    ];
  } else if ((mode === "admin" || mode === "own") && g.state === "active") {
    actions = [{ action: "revoke", label: mode === "own" ? "End my access now" : "End access now" }];
  } else if (mode === "own" && g.state === "requested") {
    actions = [{ action: "revoke", label: "Withdraw request" }];
  }
  return (
    <article className="panel panel-pad grant" aria-label={`Support access for ${who}`} data-state={g.state}>
      <div className="grant-head">
        <h3>{who}</h3>
        <span className={`grant-state state-${g.state}`}>{STATE_TEXT[g.state]}</span>
      </div>
      <p className="grant-reason">{g.reason}</p>
      <dl className="facts">
        <dt>Access</dt>
        <dd>{SCOPE_TEXT[g.scope]}</dd>
        <dt>{g.state === "requested" ? "For" : "Length"}</dt>
        <dd>{durationText(g.duration_minutes)}</dd>
        {g.ticket_ref && (
          <>
            <dt>Ticket</dt>
            <dd className="mono">{g.ticket_ref}</dd>
          </>
        )}
        <dt>Requested</dt>
        <dd>{relativeTime(g.requested_at)}</dd>
        {g.state === "active" && g.expires_at && (
          <>
            <dt>Ends</dt>
            <dd>
              <strong>{relativeTime(g.expires_at)}</strong> <span className="muted">({dateTime(g.expires_at)})</span>
            </dd>
          </>
        )}
        {g.decision_note && (
          <>
            <dt>Note</dt>
            <dd>{g.decision_note}</dd>
          </>
        )}
      </dl>
      {actions.length > 0 && <Decide grant={g} actions={actions} />}
    </article>
  );
}

function RequestForm() {
  const req = useRequestAccess();
  const [scope, setScope] = useState<GrantScope>("view");
  const [duration, setDuration] = useState(120);
  const [reason, setReason] = useState("");
  const [ticket, setTicket] = useState("");

  const submit = (e: FormEvent) => {
    e.preventDefault();
    req.mutate(
      { scope, duration_minutes: duration, reason: reason.trim(), ticket_ref: ticket.trim() || null },
      { onSuccess: () => { setReason(""); setTicket(""); } },
    );
  };

  return (
    <form className="panel panel-pad" onSubmit={submit} aria-labelledby="req-title">
      <h2 id="req-title">Ask for access</h2>
      <p className="muted" style={{ margin: "0.35rem 0 1rem" }}>
        The tenant's administrator decides. Access starts when they approve it and ends on its own.
      </p>
      <fieldset className="field" style={{ border: 0, padding: 0, margin: "0 0 1rem" }}>
        <legend>What you need</legend>
        {(Object.keys(SCOPE_TEXT) as GrantScope[]).map((s) => (
          <label key={s} className="radio">
            <input type="radio" name="scope" value={s} checked={scope === s} onChange={() => setScope(s)} /> {SCOPE_TEXT[s]}
          </label>
        ))}
      </fieldset>
      <div className="filters">
        <div className="field">
          <label htmlFor="req-duration">For how long</label>
          <select id="req-duration" value={duration} onChange={(e) => setDuration(Number(e.target.value))}>
            {DURATIONS.map(([v, t]) => (
              <option key={v} value={v}>
                {t}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="req-ticket">Ticket (optional)</label>
          <input id="req-ticket" type="text" value={ticket} maxLength={100} onChange={(e) => setTicket(e.target.value)} />
        </div>
      </div>
      <div className="field">
        <label htmlFor="req-reason">Why (shown to the administrator and kept in the audit log)</label>
        <textarea id="req-reason" value={reason} minLength={10} maxLength={500} required onChange={(e) => setReason(e.target.value)} />
      </div>
      {req.isError && (
        <p className="form-error" role="alert">
          {errorText(req.error, "The request didn't send. Try again.")}
        </p>
      )}
      <p style={{ marginTop: "0.75rem" }}>
        <button type="submit" className="btn" disabled={req.isPending || reason.trim().length < 10}>
          {req.isPending ? "Sending…" : "Send request"}
        </button>
      </p>
    </form>
  );
}

export function AccessPage() {
  const { can } = useTenant();
  const isAdmin = can("access:approve");
  const isEngineer = can("access:request");
  const allowed = isAdmin || isEngineer || can("audit:read");
  const q = useAccessGrants(allowed);
  if (!allowed) return <NoPermission what="support access" />;

  const mode = isAdmin ? "admin" : isEngineer ? "own" : "readonly";
  const grants = q.data ?? [];
  const open = grants.filter((g) => g.state === "requested" || g.state === "active");
  const past = grants.filter((g) => !open.includes(g));
  const hasOpenOwn = isEngineer && open.length > 0;

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Support access</h1>
          <p>
            {isAdmin
              ? "EHS engineers can only see your events with your approval, for a limited time. Everything they open is logged."
              : isEngineer
                ? "Ask this tenant for time-limited access when you need to look at their events or enrol agents."
                : "Time-limited access given to EHS support engineers, and what happened to each request."}
          </p>
        </div>
      </div>

      {q.isPending ? (
        <Loading what="support access" />
      ) : q.isError ? (
        <ErrorState error={q.error} what="support access" />
      ) : (
        <div className={isEngineer && !hasOpenOwn ? "two-col" : undefined}>
          <section aria-labelledby="open-title">
            <h2 id="open-title" style={{ marginBottom: "0.75rem" }}>
              {isAdmin ? "Needs your attention" : "Open"}
            </h2>
            {open.length === 0 ? (
              <div className="panel">
                <Empty title={isAdmin ? "No requests waiting and no one has access" : "Nothing open"} />
              </div>
            ) : (
              <div className="grant-list">
                {open.map((g) => (
                  <GrantCard key={g.id} g={g} mode={mode} />
                ))}
              </div>
            )}
          </section>
          {isEngineer && !hasOpenOwn && <RequestForm />}
        </div>
      )}

      {past.length > 0 && (
        <section className="section" aria-labelledby="past-title">
          <h2 id="past-title">History</h2>
          <div className="panel table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>Who</th>
                  <th>Access</th>
                  <th>Outcome</th>
                  <th className="hide-narrow">Reason</th>
                  <th>Requested</th>
                </tr>
              </thead>
              <tbody>
                {past.map((g) => (
                  <tr key={g.id}>
                    <td>{g.grantee_name ?? "EHS support engineer"}</td>
                    <td>
                      {SCOPE_TEXT[g.scope]}, {durationText(g.duration_minutes)}
                    </td>
                    <td className="nowrap">{STATE_TEXT[g.state]}</td>
                    <td className="hide-narrow">{g.reason}</td>
                    <td className="nowrap muted">{dateTime(g.requested_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  );
}
