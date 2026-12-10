import { useMemo } from "react";
import { Link, useParams } from "react-router-dom";

import { EVENT_LIMIT, useAsset, useEvents, useSites } from "../api/hooks";
import { SeverityBadge } from "../components/Severity";
import { Empty, ErrorState, Loading, NoPermission } from "../components/States";
import { dateTime, relativeTime, reporting } from "../lib/format";
import { useTenant } from "../tenant/TenantContext";

export function AssetDetailPage() {
  const { assetId = "" } = useParams();
  const { can } = useTenant();
  const asset = useAsset(assetId);
  const sites = useSites();
  const events = useEvents();
  const forAsset = useMemo(() => (events.data ?? []).filter((e) => e.asset_id === assetId), [events.data, assetId]);

  if (!can("assets:read")) return <NoPermission what="assets" />;
  if (asset.isPending) return <Loading what="asset" />;
  if (asset.isError) return <ErrorState error={asset.error} what="asset" />;

  const a = asset.data;
  const site = sites.data?.find((s) => s.id === a.site_id);
  const state = reporting(a);
  const stale = state === "not_reporting";

  return (
    <>
      <p style={{ marginBottom: "0.75rem" }}>
        <Link to="/assets">All assets</Link>
      </p>
      <div className="page-head">
        <div>
          <h1>{a.hostname}</h1>
          <p>
            {a.asset_type === "server" ? "Server" : "Endpoint"}
            {site ? ` at ${site.name}` : ""}
          </p>
        </div>
      </div>

      <div className="two-col">
        <section className="panel" aria-labelledby="asset-events">
          <div className="panel-pad" style={{ paddingBottom: 0 }}>
            <h2 id="asset-events">Recent events on this asset</h2>
            <p className="muted">From the latest {EVENT_LIMIT} events in this tenant.</p>
          </div>
          {!can("events:read") ? (
            <Empty title="Your role doesn't include events" />
          ) : events.isPending ? (
            <div className="panel-pad">
              <Loading what="events" />
            </div>
          ) : forAsset.length === 0 ? (
            <Empty title="No recent events on this asset" />
          ) : (
            <div className="table-wrap">
              <table className="data">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Event</th>
                    <th>When</th>
                  </tr>
                </thead>
                <tbody>
                  {forAsset.map((e) => (
                    <tr key={e.event_id} data-sev={e.severity}>
                      <td>
                        <SeverityBadge severity={e.severity} />
                      </td>
                      <td className="cell-title">
                        <Link to={`/events/${e.event_id}`}>{e.title ?? e.category}</Link>
                      </td>
                      <td className="nowrap muted">{relativeTime(e.event_time)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="panel panel-pad" aria-label="Asset details">
          <dl className="facts">
            <dt>Last seen</dt>
            <dd className={stale ? "stale" : undefined}>
              {relativeTime(a.last_seen)}
              {stale ? " (not reporting)" : ""}
              <div className="muted" style={{ fontWeight: 400 }}>{dateTime(a.last_seen)}</div>
            </dd>
            <dt>Monitoring agent</dt>
            <dd>
              {a.agent_status === null
                ? "None enrolled"
                : state === "awaiting_first_contact"
                  ? "Enrolled, waiting for first contact"
                  : stale
                    ? "Stopped reporting"
                    : "Reporting"}
            </dd>
            <dt>Operating system</dt>
            <dd>{[a.os_name, a.os_version].filter(Boolean).join(" ") || "–"}</dd>
            <dt>Criticality</dt>
            <dd>{a.criticality}</dd>
            <dt>Status</dt>
            <dd>{a.status}</dd>
            <dt>Site</dt>
            <dd>{site ? `${site.name}${site.location_label ? `, ${site.location_label}` : ""}` : "–"}</dd>
            <dt>Asset ID</dt>
            <dd className="mono">{a.id}</dd>
          </dl>
        </section>
      </div>
    </>
  );
}
