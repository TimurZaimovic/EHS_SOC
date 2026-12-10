import { useAudit } from "../api/hooks";
import { Empty, ErrorState, Loading, NoPermission } from "../components/States";
import { dateTime } from "../lib/format";
import { useTenant } from "../tenant/TenantContext";

const ACTION_TEXT: Record<string, string> = {
  "site.create": "Created a site",
  "tenant.create": "Created the tenant",
  "tenant.provisioned": "Provisioned the tenant",
  "kitsune.pause": "Paused KITSUNE",
  "kitsune.resume": "Resumed KITSUNE",
  "kitsune.schedule.update": "Changed the KITSUNE schedule",
  "enrollment_token.create": "Created an enrollment token",
  "enrollment_token.revoke": "Revoked an enrollment token",
  "agent.enroll": "Enrolled an agent",
  "agent.status_change": "Monitoring agent status changed",
  "kitsune.run": "KITSUNE analysed an event",
  "kitsune.tool_call": "KITSUNE looked up data",
  "kitsune.finding.review": "Reviewed a KITSUNE finding",
  "access_grant.request": "Asked for support access",
  "access_grant.approve": "Approved support access",
  "access_grant.reject": "Rejected support access",
  "access_grant.revoke": "Ended support access",
  "access_grant.cancel": "Withdrew a support access request",
  "access_grant.used": "Used support access",
};

export function actionText(action: string): string {
  return ACTION_TEXT[action] ?? action;
}

export function AuditPage() {
  const { can, me } = useTenant();
  const allowed = can("audit:read");
  const audit = useAudit(allowed);

  if (!allowed) return <NoPermission what="the audit log" />;

  return (
    <>
      <div className="page-head">
        <div>
          <h1>Audit log</h1>
          <p>Every change made in this tenant, by people and by the platform. Records can't be edited or deleted.</p>
        </div>
      </div>
      <div className="panel">
        {audit.isPending ? (
          <div className="panel-pad">
            <Loading what="the audit log" />
          </div>
        ) : audit.isError ? (
          <ErrorState error={audit.error} what="the audit log" />
        ) : audit.data.length === 0 ? (
          <Empty title="No audit records yet" />
        ) : (
          <div className="table-wrap">
            <table className="data">
              <thead>
                <tr>
                  <th>When</th>
                  <th>Who</th>
                  <th>What</th>
                  <th>Outcome</th>
                  <th className="hide-narrow">Reason</th>
                  <th className="hide-narrow">Correlation ID</th>
                </tr>
              </thead>
              <tbody>
                {audit.data.map((r) => (
                  <tr key={r.id}>
                    <td className="nowrap">{dateTime(r.occurred_at)}</td>
                    <td>
                      {r.actor_type === "user" && r.actor_id === me.id ? (
                        "You"
                      ) : (
                        <>
                          {r.actor_type === "user" ? "User " : r.actor_type === "system" ? "System " : `${r.actor_type} `}
                          <span className="mono">{r.actor_id}</span>
                        </>
                      )}
                    </td>
                    <td>
                      {actionText(r.action)}
                      {r.target_id && (
                        <div className="muted mono" style={{ fontSize: "var(--step--1)" }}>
                          {r.target_type} {r.target_id}
                        </div>
                      )}
                    </td>
                    <td>{r.outcome}</td>
                    <td className="hide-narrow">{r.reason ?? <span className="muted">–</span>}</td>
                    <td className="hide-narrow mono">{r.correlation_id ?? "–"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
