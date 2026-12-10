import { useMemo } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";

import { EVENT_LIMIT, useAssets, useEvent, useEvents, useFindings, useSites } from "../api/hooks";
import { SEVERITIES, type Asset, type SecurityEvent, type Severity, type Site } from "../api/types";
import { FindingCard } from "../components/Finding";
import { SeverityBadge } from "../components/Severity";
import { Empty, ErrorState, Loading, NoPermission } from "../components/States";
import { dateTime, relativeTime, severityLabel, sinceHours } from "../lib/format";
import { useTenant } from "../tenant/TenantContext";

const RANGES = { "24h": 24, "7d": 24 * 7, "30d": 24 * 30, all: null } as const;
type Range = keyof typeof RANGES;
const RANGE_LABEL: Record<Range, string> = { "24h": "Last 24 hours", "7d": "Last 7 days", "30d": "Last 30 days", all: "Any time" };

const SOURCE_LABEL: Record<string, string> = {
  wazuh: "Wazuh",
  suricata: "Suricata",
  firebox: "Firebox",
  firewall: "Firewall",
  greenbone: "Greenbone",
  platform: "EHS platform",
};

function sourceName(s: string) {
  return SOURCE_LABEL[s] ?? s;
}

function EventFindings({ eventId }: { eventId: string }) {
  const q = useFindings(eventId, 5);
  if (q.isPending || q.isError) return null;
  return (
    <div style={{ marginTop: "1.25rem" }}>
      {q.data.length === 0 ? (
        <p className="muted" style={{ fontSize: "var(--step--1)" }}>
          KITSUNE hasn't analysed this event yet. It works through queued events during its analysis windows.
        </p>
      ) : (
        q.data.map((run) => <FindingCard key={run.id} run={run} currentEventId={eventId} />)
      )}
    </div>
  );
}

function EventDetail({ eventId, assets, sites, onClose }: {
  eventId: string;
  assets: Map<string, Asset>;
  sites: Map<string, Site>;
  onClose: () => void;
}) {
  const q = useEvent(eventId);
  const { can } = useTenant();
  if (q.isPending) return <Loading what="event" />;
  if (q.isError) return <ErrorState error={q.error} what="event" />;
  const e = q.data;
  const asset = e.asset_id ? assets.get(e.asset_id) : undefined;
  const site = sites.get(e.site_id);
  return (
    <section className="panel panel-pad detail" aria-labelledby="event-title">
      <div className="detail-head">
        <div>
          <SeverityBadge severity={e.severity} />
          <h2 id="event-title" style={{ marginTop: "0.5rem" }}>
            {e.title ?? e.category}
          </h2>
        </div>
        <button type="button" className="btn btn-quiet" onClick={onClose}>
          Close
        </button>
      </div>
      <dl className="facts">
        <dt>Happened</dt>
        <dd>
          {dateTime(e.event_time)} <span className="muted">({relativeTime(e.event_time)})</span>
        </dd>
        <dt>Received</dt>
        <dd>{dateTime(e.ingest_time)}</dd>
        <dt>Asset</dt>
        <dd>{asset ? <Link to={`/assets/${asset.id}`}>{asset.hostname}</Link> : e.asset_id ? "Unknown asset" : "None (network event)"}</dd>
        <dt>Site</dt>
        <dd>{site?.name ?? "–"}</dd>
        <dt>Category</dt>
        <dd>{e.category}</dd>
        <dt>Source</dt>
        <dd>{sourceName(e.source_type)}</dd>
        <dt>Rule</dt>
        <dd className="mono">{e.rule_id ?? "–"}</dd>
        <dt>Source severity</dt>
        <dd>{e.original_severity ?? "–"}</dd>
        <dt>From</dt>
        <dd className="mono">{e.src_ip ?? "–"}</dd>
        <dt>To</dt>
        <dd className="mono">{e.dst_ip ?? "–"}</dd>
        <dt>Raw record</dt>
        <dd className="mono">{e.raw_reference}</dd>
        <dt>Event ID</dt>
        <dd className="mono">{e.event_id}</dd>
      </dl>
      <p className="muted" style={{ marginTop: "1rem", fontSize: "var(--step--1)" }}>
        Only security metadata is stored. Message text from the source is dropped so that clinical content never reaches the portal.
      </p>
      {can("kitsune:read") && <EventFindings eventId={e.event_id} />}
    </section>
  );
}

function EventTable({ events, assets, selected, onSelect, hrefFor }: {
  events: SecurityEvent[];
  assets: Map<string, Asset>;
  selected?: string;
  onSelect: (id: string) => void;
  hrefFor: (id: string) => string;
}) {
  return (
    <div className="table-wrap">
      <table className="data">
        <thead>
          <tr>
            <th>Severity</th>
            <th>Event</th>
            <th>Asset</th>
            <th className="hide-narrow">Source</th>
            <th>When</th>
          </tr>
        </thead>
        <tbody>
          {events.map((e) => (
            <tr
              key={e.event_id}
              data-sev={e.severity}
              className={`clickable${selected === e.event_id ? " selected" : ""}`}
              onClick={() => onSelect(e.event_id)}
            >
              <td>
                <SeverityBadge severity={e.severity} />
              </td>
              <td className="cell-title">
                <Link to={hrefFor(e.event_id)} onClick={(ev) => ev.stopPropagation()}>
                  {e.title ?? e.category}
                </Link>
                <div className="muted" style={{ fontSize: "var(--step--1)" }}>
                  {e.category}
                  {e.src_ip ? <> from <span className="mono">{e.src_ip}</span></> : null}
                </div>
              </td>
              <td className="host">{e.asset_id ? (assets.get(e.asset_id)?.hostname ?? "Unknown asset") : <span className="muted">Network</span>}</td>
              <td className="hide-narrow">{sourceName(e.source_type)}</td>
              <td className="nowrap" title={dateTime(e.event_time)}>
                {relativeTime(e.event_time)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function EventsPage() {
  const { can } = useTenant();
  const { eventId } = useParams();
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();

  const sevParam = params.get("severity");
  const severity = SEVERITIES.includes(sevParam as Severity) ? (sevParam as Severity) : undefined;
  const rangeParam = params.get("range") as Range | null;
  const range: Range = rangeParam && rangeParam in RANGES ? rangeParam : "7d";
  const hours = RANGES[range];
  const since = useMemo(
    () => (hours === null ? undefined : sinceHours(hours, Math.floor(Date.now() / 60_000) * 60_000)),
    [hours],
  );

  const events = useEvents({ severity, since });
  const assets = useAssets();
  const sites = useSites();
  const assetMap = useMemo(() => new Map((assets.data ?? []).map((a) => [a.id, a])), [assets.data]);
  const siteMap = useMemo(() => new Map((sites.data ?? []).map((s) => [s.id, s])), [sites.data]);

  if (!can("events:read")) return <NoPermission what="events" />;

  const setParam = (key: string, value: string | null) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true });
  };
  const qs = params.toString() ? `?${params}` : "";
  const hrefFor = (id: string) => `/events/${encodeURIComponent(id)}${qs}`;
  const select = (id: string) => navigate(hrefFor(id));

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Events</h1>
          <p>Security events from Wazuh, Suricata and the firewall, plus monitoring alerts from the EHS platform. Newest first.</p>
        </div>
      </div>

      <div className="filters">
        <div className="field">
          <label htmlFor="f-sev">Severity</label>
          <select id="f-sev" value={severity ?? ""} onChange={(e) => setParam("severity", e.target.value || null)}>
            <option value="">All severities</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {severityLabel[s]}
              </option>
            ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="f-range">Time</label>
          <select id="f-range" value={range} onChange={(e) => setParam("range", e.target.value)}>
            {(Object.keys(RANGES) as Range[]).map((r) => (
              <option key={r} value={r}>
                {RANGE_LABEL[r]}
              </option>
            ))}
          </select>
        </div>
        {events.data && (
          <p className="muted" role="status">
            {events.data.length >= EVENT_LIMIT ? `Latest ${EVENT_LIMIT} events` : `${events.data.length} events`}
          </p>
        )}
      </div>

      <div className={eventId ? "two-col" : undefined}>
        <div className="panel">
          {events.isPending ? (
            <div className="panel-pad">
              <Loading what="events" />
            </div>
          ) : events.isError ? (
            <ErrorState error={events.error} what="events" />
          ) : events.data.length === 0 ? (
            <Empty title="No events match these filters">Widen the time range or clear the severity filter.</Empty>
          ) : (
            <EventTable events={events.data} assets={assetMap} selected={eventId} onSelect={select} hrefFor={hrefFor} />
          )}
        </div>
        {eventId && (
          <EventDetail eventId={eventId} assets={assetMap} sites={siteMap} onClose={() => navigate(`/events${qs}`)} />
        )}
      </div>
    </>
  );
}
