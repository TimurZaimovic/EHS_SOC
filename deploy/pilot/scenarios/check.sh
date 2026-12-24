#!/usr/bin/env bash
# EHS-SOC-04: read-only result check for a test scenario (deploy/pilot/scenarios/README.md).
#
#   sudo ./check.sh --minutes 20 --host APPSTAGE --rule 60204 --min-severity medium
#   sudo ./check.sh --minutes 20 --ip 10.50.30.80 --min-severity high
#
# Shows, for the time window: the events (by rule) from the host and/or with the IP as source or destination, what was
# queued for KITSUNE, and each KITSUNE run on those events with its assessed severity and
# summary. Ends with a verdict:
#   PASS            expected rule seen (any rule if --rule is not given) and a KITSUNE run
#                   succeeded with at least --min-severity
#   DETECTION GAP   no matching event at all
#   KITSUNE PENDING detection OK but no finished KITSUNE run yet (it runs about once a minute,
#                   only inside the tenant's schedule window, once per asset and rule per hour)
#   FAIL            detection OK, but KITSUNE failed or rated it below --min-severity
# Reads security metadata only; changes nothing.
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "run as root (docker)"; exit 1; }
MINUTES=30 HOST='' SRC='' RULE='' MINSEV=medium
while [[ $# -gt 0 ]]; do
  case $1 in
    --minutes) MINUTES=$2; shift 2 ;;
    --host) HOST=$2; shift 2 ;;
    --ip|--src-ip) SRC=$2; shift 2 ;;
    --rule) RULE=$2; shift 2 ;;
    --min-severity) MINSEV=$2; shift 2 ;;
    *) echo "unknown option $1"; exit 2 ;;
  esac
done
[[ -n $HOST || -n $SRC ]] || { echo "give --host and/or --ip"; exit 2; }
[[ $MINUTES =~ ^[0-9]+$ ]] || { echo "--minutes must be a number"; exit 2; }
case $MINSEV in low|medium|high|critical) ;; *) echo "--min-severity: low|medium|high|critical"; exit 2 ;; esac

D=${EHS_PLATFORM_DIR:-/opt/ehs/src/deploy/pilot/soc-04-platform}
docker compose --env-file /etc/ehs/platform.env -f "$D/compose.yaml" --profile wazuh exec -T postgres \
  psql -U postgres -d ehs -X -q -P pager=off -v ON_ERROR_STOP=1 \
  -v minutes="$MINUTES" -v host="$HOST" -v src="$SRC" -v rules="$RULE" -v minsev="$MINSEV" <<'SQL'
CREATE TEMP TABLE sev(name text PRIMARY KEY, rank int);
INSERT INTO sev VALUES ('low',1),('medium',2),('high',3),('critical',4);
CREATE TEMP TABLE ev AS
  SELECT e.event_id, e.event_time, e.severity, e.rule_id, e.src_ip, e.title, a.hostname
  FROM security_events e LEFT JOIN assets a ON a.id = e.asset_id
  WHERE e.event_time > now() - make_interval(mins => :minutes)
    AND (:'host' = '' OR a.hostname ILIKE :'host' || '%')
    AND (:'src' = '' OR cast(nullif(:'src', '') AS inet) IN (e.src_ip, e.dst_ip));
CREATE TEMP TABLE runs AS
  SELECT r.id, r.started_at, r.status, r.model_id, r.output->>'assessed_severity' AS assessed,
         r.output->>'summary' AS summary, r.input_refs->>0 AS event_id
  FROM kitsune_runs r
  WHERE r.started_at > now() - make_interval(mins => :minutes)
    AND r.input_refs ?| (SELECT coalesce(array_agg(event_id), '{}') FROM ev);

\echo '== events in the window, by rule'
SELECT hostname, rule_id, severity, left(title, 60) AS title, src_ip, count(*) AS n,
       min(event_time)::time(0) AS first, max(event_time)::time(0) AS last
FROM ev GROUP BY 1, 2, 3, 4, 5 ORDER BY first;
\echo '== queued for KITSUNE'
SELECT ev.rule_id, ev.severity, q.state, count(*) AS n
FROM kitsune_queue q JOIN ev ON ev.event_id = q.event_id GROUP BY 1, 2, 3 ORDER BY 1;
\echo '== KITSUNE runs'
SELECT started_at::time(0) AS started, status, model_id, assessed, ev.rule_id
FROM runs LEFT JOIN ev ON ev.event_id = runs.event_id ORDER BY started_at;
\echo '== latest finding summary'
SELECT summary FROM runs WHERE status = 'succeeded' ORDER BY started_at DESC LIMIT 1;
\echo '== verdict'
SELECT CASE
  WHEN NOT EXISTS (SELECT 1 FROM ev WHERE :'rules' = '' OR rule_id = ANY (string_to_array(:'rules', ',')))
    THEN 'DETECTION GAP: no matching event'
  WHEN EXISTS (SELECT 1 FROM runs JOIN sev ON sev.name = runs.assessed
               WHERE status = 'succeeded' AND sev.rank >= (SELECT rank FROM sev WHERE name = :'minsev'))
    THEN 'PASS'
  WHEN NOT EXISTS (SELECT 1 FROM runs) THEN 'KITSUNE PENDING: detected, no KITSUNE run yet'
  ELSE 'FAIL: KITSUNE run failed or rated below ' || :'minsev'
END AS verdict;
SQL
