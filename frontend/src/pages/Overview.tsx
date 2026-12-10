import { useMemo } from "react";
import { Link } from "react-router-dom";

import { EVENT_LIMIT, useAssets, useEvents, useKitsuneStatus } from "../api/hooks";
import { SEVERITIES, type Asset, type SecurityEvent, type Severity } from "../api/types";
import { KitsuneStrip } from "../components/Kitsune";
import { SeverityBadge } from "../components/Severity";
import { Empty, ErrorState, Loading } from "../components/States";
import { relativeTime, reporting, severityLabel, sinceHours } from "../lib/format";
import { useTenant } from "../tenant/TenantContext";

export function countBySeverity(events: SecurityEvent[]): Record<Severity, number> {
  const c: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const e of events) c[e.severity] += 1;
  return c;
}

function SeverityStrip({ events }: { events: SecurityEvent[] }) {
  const counts = countBySeverity(events);
  const total = events.length;
  const capped = total >= EVENT_LIMIT;
  return (
    <section className="panel panel-pad sev-strip" aria-labelledby="sev-strip-title">
      <div className="sev-strip-head">
        <span className="sev-strip-total num">
          {total}
          {capped ? "+" : ""}
        </span>
        <h2 id="sev-strip-title">security events in the last 24 hours</h2>
      </div>
      {total > 0 && (
        <div className="sev-bar" aria-hidden="true">
          {SEVERITIES.filter((s) => counts[s] > 0).map((s) => (
            <span key={s} className={`b-${s}`} style={{ flexGrow: counts[s] }} />
          ))}
        </div>
      )}
      <ul className="sev-legend">
        {SEVERITIES.map((s) => (
          <li key={s}>
            <Link to={`/events?severity=${s}&range=24h`}>
              <span className="sev-count num">{counts[s]}</span>
              <span>{severityLabel[s]}</span>
            </Link>
          </li>
        ))}
      </ul>
      {capped && <p className="muted">Showing the latest {EVENT_LIMIT}. Open Events to filter.</p>}
    </section>
  );
}

function hostOf(e: SecurityEvent, assets: Map<string, Asset>): string {
  return e.asset_id ? (assets.get(e.asset_id)?.hostname ?? "Unknown asset") : "Network";
}

function UrgentEvents({ events, assets }: { events: SecurityEvent[]; assets: Map<string, Asset> }) {
  const urgent = events.filter((e) => e.severity === "critical" || e.severity === "high").slice(0, 8);
  return (
    <section className="panel" aria-labelledby="urgent-title">
      <div className="panel-pad" style={{ paddingBottom: 0 }}>
        <h2 id="urgent-title">Critical and high, last 24 hours</h2>
      </div>
      {urgent.length === 0 ? (
        <Empty title="Nothing critical or high">Medium and low events are still listed under Events.</Empty>
      ) : (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Event</th>
                <th className="hide-narrow">Asset</th>
                <th>When</th>
              </tr>
            </thead>
            <tbody>
              {urgent.map((e) => (
                <tr key={e.event_id} data-sev={e.severity}>
                  <td>
                    <SeverityBadge severity={e.severity} />
                  </td>
                  <td className="cell-title">
                    <Link to={`/events/${e.event_id}`}>{e.title ?? e.category}</Link>
                    <div className="show-narrow muted">{hostOf(e, assets)}</div>
                  </td>
                  <td className="hide-narrow host">{hostOf(e, assets)}</td>
                  <td className="nowrap muted">{relativeTime(e.event_time)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function SilentAssets({ assets }: { assets: Asset[] }) {
  const silent = assets.filter((a) => a.status === "active" && reporting(a) === "not_reporting");
  return (
    <section className="panel" aria-labelledby="silent-title">
      <div className="panel-pad" style={{ paddingBottom: 0 }}>
        <h2 id="silent-title">Assets not reporting</h2>
        <p className="muted">Their monitoring agent has stopped sending data.</p>
      </div>
      {silent.length === 0 ? (
        <Empty title={`All ${assets.length} assets are reporting`} />
      ) : (
        <div className="table-wrap">
          <table className="data">
            <thead>
              <tr>
                <th>Asset</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {silent.map((a) => (
                <tr key={a.id}>
                  <td className="cell-title">
                    <Link to={`/assets/${a.id}`}>{a.hostname}</Link>
                  </td>
                  <td className="stale nowrap">{relativeTime(a.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export function OverviewPage() {
  const { membership, can } = useTenant();
  // Round to the minute so the query key (and cache) stays stable between renders.
  const since = useMemo(() => sinceHours(24, Math.floor(Date.now() / 60_000) * 60_000), []);
  const events = useEvents({ since });
  const assets = useAssets();
  const kitsune = useKitsuneStatus();

  const assetMap = useMemo(() => new Map((assets.data ?? []).map((a) => [a.id, a])), [assets.data]);

  return (
    <>
      <div className="page-head">
        <div>
          <h1>{membership.tenant_name}</h1>
          <p>Detection and alerting run around the clock, independently of KITSUNE.</p>
        </div>
      </div>

      {can("events:read") &&
        (events.isPending ? (
          <Loading what="events" />
        ) : events.isError ? (
          <ErrorState error={events.error} what="events" />
        ) : (
          <SeverityStrip events={events.data} />
        ))}

      {can("kitsune:read") && kitsune.data && (
        <div className="section">
          <KitsuneStrip status={kitsune.data} />
        </div>
      )}

      <div className="section two-col">
        {can("events:read") && events.data && <UrgentEvents events={events.data} assets={assetMap} />}
        {can("assets:read") &&
          (assets.isPending ? (
            <Loading what="assets" />
          ) : assets.isError ? (
            <ErrorState error={assets.error} what="assets" />
          ) : (
            <SilentAssets assets={assets.data} />
          ))}
      </div>
    </>
  );
}
