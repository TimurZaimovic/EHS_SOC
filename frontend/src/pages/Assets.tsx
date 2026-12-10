import { useMemo } from "react";
import { Link, useSearchParams } from "react-router-dom";

import { useAssets, useSites } from "../api/hooks";
import { Empty, ErrorState, Loading, NoPermission } from "../components/States";
import { dateTime, relativeTime, reporting } from "../lib/format";
import { useTenant } from "../tenant/TenantContext";

export function AssetsPage() {
  const { can } = useTenant();
  const [params, setParams] = useSearchParams();
  const siteId = params.get("site") ?? undefined;
  const onlySilent = params.get("silent") === "1";
  const sites = useSites();
  const assets = useAssets(siteId);
  const siteName = useMemo(() => new Map((sites.data ?? []).map((s) => [s.id, s.name])), [sites.data]);

  if (!can("assets:read")) return <NoPermission what="assets" />;

  const setParam = (key: string, value: string | null) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true });
  };

  const rows = (assets.data ?? []).filter((a) => !onlySilent || reporting(a) === "not_reporting");

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Assets</h1>
          <p>Servers and endpoints with an enrolled monitoring agent.</p>
        </div>
      </div>

      <div className="filters">
        <div className="field">
          <label htmlFor="f-site">Site</label>
          <select id="f-site" value={siteId ?? ""} onChange={(e) => setParam("site", e.target.value || null)}>
            <option value="">All sites</option>
            {(sites.data ?? []).map((s) => (
              <option key={s.id} value={s.id}>
                {s.name}
              </option>
            ))}
          </select>
        </div>
        <label style={{ display: "inline-flex", gap: "0.4rem", alignItems: "center", paddingBottom: "0.45rem" }}>
          <input type="checkbox" checked={onlySilent} onChange={(e) => setParam("silent", e.target.checked ? "1" : null)} />
          Only assets not reporting
        </label>
      </div>

      <div className="panel">
        {assets.isPending ? (
          <div className="panel-pad">
            <Loading what="assets" />
          </div>
        ) : assets.isError ? (
          <ErrorState error={assets.error} what="assets" />
        ) : rows.length === 0 ? (
          onlySilent ? (
            <Empty title="Every asset is reporting" />
          ) : (
            <Empty title="No assets yet">Assets appear here once a Wazuh agent is enrolled for this tenant.</Empty>
          )
        ) : (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>Host</th>
                  <th>Type</th>
                  <th className="hide-narrow">Operating system</th>
                  <th className="hide-narrow">Site</th>
                  <th>Criticality</th>
                  <th>Last seen</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((a) => {
                  const state = reporting(a);
                  const stale = state === "not_reporting";
                  return (
                    <tr key={a.id}>
                      <td className="cell-title">
                        <Link to={`/assets/${a.id}`}>{a.hostname}</Link>
                      </td>
                      <td>{a.asset_type === "server" ? "Server" : "Endpoint"}</td>
                      <td className="hide-narrow">{[a.os_name, a.os_version].filter(Boolean).join(" ") || "–"}</td>
                      <td className="hide-narrow">{siteName.get(a.site_id) ?? "–"}</td>
                      <td>{a.criticality}</td>
                      <td className={`nowrap${stale ? " stale" : ""}`} title={dateTime(a.last_seen)}>
                        {stale && <span className="visually-hidden">Not reporting: </span>}
                        {state === "awaiting_first_contact" ? (
                          <span className="muted">Waiting for first contact</span>
                        ) : (
                          relativeTime(a.last_seen)
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
