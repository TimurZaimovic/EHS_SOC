import { useState, type FormEvent } from "react";

import { ApiError } from "../api/client";
import { Link } from "react-router-dom";

import { useFindings, useKitsunePause, useKitsuneSchedule, useKitsuneStatus } from "../api/hooks";
import { isFinding, type KitsuneStatus, type KitsuneWindow } from "../api/types";
import { SeverityBadge } from "../components/Severity";
import { KitsuneStateLine, KitsuneTag } from "../components/Kitsune";
import { ErrorState, Loading, NoPermission } from "../components/States";
import { DAY_NAMES, dateTime, dayRange, relativeTime } from "../lib/format";
import { useTenant } from "../tenant/TenantContext";

function errorText(e: unknown): string {
  return e instanceof ApiError ? e.detail : "The change didn't save. Try again.";
}

/** Checks a schedule the same way the API does, so mistakes show before saving. */
export function validateWindows(windows: KitsuneWindow[]): string | null {
  for (const [i, w] of windows.entries()) {
    const n = i + 1;
    if (w.days.length === 0) return `Window ${n}: pick at least one day.`;
    if (!/^\d\d:\d\d$/.test(w.start) || !/^\d\d:\d\d$/.test(w.end)) return `Window ${n}: enter a start and end time.`;
    if (w.end <= w.start) return `Window ${n}: the end must be after the start. Split overnight windows in two.`;
  }
  return null;
}

function PauseControl({ status }: { status: KitsuneStatus }) {
  const [reason, setReason] = useState("");
  const pause = useKitsunePause();
  const pausing = !status.paused;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    pause.mutate(
      { paused: pausing, reason: reason.trim() || null },
      { onSuccess: () => setReason("") },
    );
  };

  return (
    <form onSubmit={submit} className="panel panel-pad" aria-labelledby="pause-title">
      <h2 id="pause-title">{pausing ? "Pause KITSUNE" : "Resume KITSUNE"}</h2>
      <p className="muted" style={{ margin: "0.35rem 0 0.75rem" }}>
        {pausing
          ? "Stops AI analysis for this tenant until someone resumes it. Detection and alerting keep running."
          : "Analysis restarts at the next scheduled window."}
      </p>
      <div className="field">
        <label htmlFor="pause-reason">Reason {pausing ? "(required, kept in the audit log)" : "(optional)"}</label>
        <textarea
          id="pause-reason"
          value={reason}
          maxLength={300}
          required={pausing}
          onChange={(e) => setReason(e.target.value)}
        />
      </div>
      {pause.isError && <p className="form-error" role="alert">{errorText(pause.error)}</p>}
      <p style={{ marginTop: "0.75rem" }}>
        <button type="submit" className="btn btn-kitsune" disabled={pause.isPending || (pausing && !reason.trim())}>
          {pause.isPending ? "Saving…" : pausing ? "Pause KITSUNE" : "Resume KITSUNE"}
        </button>
      </p>
    </form>
  );
}

function timezones(current: string): string[] {
  const all = typeof Intl.supportedValuesOf === "function" ? Intl.supportedValuesOf("timeZone") : [];
  return all.includes(current) ? all : [current, ...all];
}

function ScheduleEditor({ status, onDone }: { status: KitsuneStatus; onDone: () => void }) {
  const [timezone, setTimezone] = useState(status.timezone);
  const [windows, setWindows] = useState<KitsuneWindow[]>(() => status.windows.map((w) => ({ ...w, days: [...w.days] })));
  const [problem, setProblem] = useState<string | null>(null);
  const save = useKitsuneSchedule();

  const update = (i: number, patch: Partial<KitsuneWindow>) =>
    setWindows((ws) => ws.map((w, j) => (j === i ? { ...w, ...patch } : w)));
  const toggleDay = (i: number, d: number) => {
    const days = windows[i]!.days;
    update(i, { days: days.includes(d) ? days.filter((x) => x !== d) : [...days, d].sort((a, b) => a - b) });
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const p = validateWindows(windows);
    setProblem(p);
    if (p) return;
    save.mutate({ timezone, windows }, { onSuccess: onDone });
  };

  return (
    <form onSubmit={submit} aria-label="Edit analysis schedule">
      <div className="field" style={{ maxWidth: "20rem" }}>
        <label htmlFor="tz">Timezone</label>
        <select id="tz" value={timezone} onChange={(e) => setTimezone(e.target.value)}>
          {timezones(status.timezone).map((z) => (
            <option key={z} value={z}>
              {z}
            </option>
          ))}
        </select>
      </div>
      {windows.map((w, i) => (
        <div className="window-row" key={i}>
          <fieldset className="field" style={{ border: 0, padding: 0, margin: 0 }}>
            <legend>Window {i + 1} days</legend>
            <div className="day-picks">
              {DAY_NAMES.map((name, d) => (
                <label key={name}>
                  <input type="checkbox" checked={w.days.includes(d)} onChange={() => toggleDay(i, d)} />
                  <span>{name}</span>
                </label>
              ))}
            </div>
          </fieldset>
          <div className="field">
            <label htmlFor={`start-${i}`}>From</label>
            <input id={`start-${i}`} type="time" value={w.start} onChange={(e) => update(i, { start: e.target.value })} />
          </div>
          <div className="field">
            <label htmlFor={`end-${i}`}>Until</label>
            <input id={`end-${i}`} type="time" value={w.end} onChange={(e) => update(i, { end: e.target.value })} />
          </div>
          <button type="button" className="btn btn-quiet" onClick={() => setWindows((ws) => ws.filter((_, j) => j !== i))}>
            Remove window {i + 1}
          </button>
        </div>
      ))}
      <p style={{ margin: "0.75rem 0" }}>
        <button
          type="button"
          className="btn btn-quiet"
          onClick={() => setWindows((ws) => [...ws, { days: [0, 1, 2, 3, 4], start: "08:00", end: "12:00" }])}
        >
          Add a window
        </button>
      </p>
      {windows.length === 0 && (
        <p className="notice" style={{ marginBottom: "0.75rem" }}>
          With no windows KITSUNE never runs. Detection and alerting are not affected.
        </p>
      )}
      {(problem || save.isError) && (
        <p className="form-error" role="alert">
          {problem ?? errorText(save.error)}
        </p>
      )}
      <p style={{ display: "flex", gap: "0.5rem", marginTop: "0.5rem" }}>
        <button type="submit" className="btn btn-kitsune" disabled={save.isPending}>
          {save.isPending ? "Saving…" : "Save schedule"}
        </button>
        <button type="button" className="btn btn-quiet" onClick={onDone}>
          Cancel
        </button>
      </p>
    </form>
  );
}

function Schedule({ status, canEdit }: { status: KitsuneStatus; canEdit: boolean }) {
  const [editing, setEditing] = useState(false);
  return (
    <section className="panel panel-pad" aria-labelledby="schedule-title">
      <div className="detail-head" style={{ marginBottom: "0.75rem" }}>
        <div>
          <h2 id="schedule-title">Analysis windows</h2>
          <p className="muted">KITSUNE only analyses inside these windows. Times are in {status.timezone}.</p>
        </div>
        {canEdit && !editing && (
          <button type="button" className="btn btn-quiet" onClick={() => setEditing(true)}>
            Edit schedule
          </button>
        )}
      </div>
      {editing ? (
        <ScheduleEditor status={status} onDone={() => setEditing(false)} />
      ) : status.windows.length === 0 ? (
        <p>No windows set, so KITSUNE never runs.</p>
      ) : (
        <ul className="window-list">
          {status.windows.map((w, i) => (
            <li key={i}>
              <strong>{dayRange(w.days)}</strong> {w.start}–{w.end}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

const REVIEW_TEXT = { accepted: "Accepted", rejected: "Rejected", escalated: "Escalated" } as const;

function RecentFindings() {
  const q = useFindings(undefined, 20);
  return (
    <section className="section" aria-labelledby="findings-title">
      <h2 id="findings-title">Recent findings</h2>
      <div className="panel">
        {q.isPending ? (
          <div className="panel-pad">
            <Loading what="findings" />
          </div>
        ) : q.isError ? (
          <ErrorState error={q.error} what="findings" />
        ) : q.data.length === 0 ? (
          <div className="state-box">
            <h2>No findings yet</h2>
            <p className="muted">Findings appear here after KITSUNE's next analysis window.</p>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>Assessed</th>
                  <th>Finding</th>
                  <th>Review</th>
                  <th>When</th>
                </tr>
              </thead>
              <tbody>
                {q.data.map((run) =>
                  isFinding(run.output) ? (
                    <tr key={run.id} data-sev={run.output.assessed_severity}>
                      <td>
                        <SeverityBadge severity={run.output.assessed_severity} />
                      </td>
                      <td className="cell-title">
                        <Link to={`/events/${run.input_refs[0]}`} className="finding-row-summary">
                          {run.output.summary}
                        </Link>
                      </td>
                      <td className="nowrap">{run.disposition ? REVIEW_TEXT[run.disposition] : <span className="muted">Not reviewed</span>}</td>
                      <td className="nowrap muted">{relativeTime(run.finished_at ?? run.started_at)}</td>
                    </tr>
                  ) : null,
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}

export function KitsunePage() {
  const { can } = useTenant();
  const status = useKitsuneStatus();
  if (!can("kitsune:read")) return <NoPermission what="KITSUNE" />;

  return (
    <>
      <div className="page-head">
        <div>
          <h1>KITSUNE</h1>
          <p>The AI analyst that reviews telemetry on a schedule. It suggests; people decide.</p>
        </div>
      </div>

      {status.isPending ? (
        <Loading what="KITSUNE status" />
      ) : status.isError ? (
        <ErrorState error={status.error} what="KITSUNE status" />
      ) : (
        <>
          <section className="kitsune" aria-labelledby="k-status">
            <KitsuneTag />
            <h2 id="k-status" className="visually-hidden">
              Current status
            </h2>
            <KitsuneStateLine status={status.data} />
            {status.data.paused && status.data.paused_reason && (
              <p style={{ marginTop: "0.5rem" }}>Paused because: {status.data.paused_reason}</p>
            )}
            <dl className="facts kitsune-facts">
              <dt>Queued for analysis</dt>
              <dd className="num">{status.data.queue_size}</dd>
              <dt>Last finished analysis</dt>
              <dd>
                {status.data.last_successful_analysis
                  ? `${relativeTime(status.data.last_successful_analysis)} (${dateTime(status.data.last_successful_analysis)})`
                  : "None yet"}
              </dd>
              <dt>Next window starts</dt>
              <dd>
                {status.data.next_scheduled_analysis
                  ? `${relativeTime(status.data.next_scheduled_analysis)} (${dateTime(status.data.next_scheduled_analysis, status.data.timezone)})`
                  : status.data.paused
                    ? "Not while paused"
                    : "No upcoming window"}
              </dd>
              <dt>Analysis provider</dt>
              <dd>{status.data.provider === "mock" ? "Test provider (no real AI model connected)" : status.data.provider}</dd>
            </dl>
            <p className="kitsune-note">{status.data.note}</p>
          </section>

          <RecentFindings />

          <div className="section two-col">
            <Schedule status={status.data} canEdit={can("kitsune:control")} />
            {can("kitsune:control") && <PauseControl status={status.data} />}
          </div>
        </>
      )}
    </>
  );
}
