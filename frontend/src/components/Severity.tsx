import type { Severity } from "../api/types";
import { severityLabel } from "../lib/format";

export function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`sev sev-${severity}`}>{severityLabel[severity]}</span>;
}
