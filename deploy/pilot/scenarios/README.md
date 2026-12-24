# Test scenarios (KITSUNE step 5)

Each scenario has an expected detection (Wazuh rule) and an expected KITSUNE finding. Run the
scenario, wait 2–3 minutes, then check the result on EHS-SOC-04 with the read-only `check.sh`:

```bash
# on SOC-04, from the copy of deploy/pilot in ~/pilot
sudo ~/pilot/scenarios/check.sh --minutes 15 --host DBSTAGE --rule 60204 --min-severity medium
```

`check.sh` shows the events by rule, what was queued for KITSUNE, the KITSUNE runs with their
assessed severity, and the latest finding summary. It ends with a verdict: `PASS`,
`DETECTION GAP` (no matching event), `KITSUNE PENDING` (detected, not analysed yet) or `FAIL`.

Things that affect a re-run:
- KITSUNE analyses one asset and rule **once per hour** (group window). Repeating a scenario
  on the same server within the hour gives no new finding; use another server or wait.
- Only events of severity **medium or higher** are queued.
- KITSUNE runs only inside the tenant's schedule window, and at most 500 Claude runs per tenant per day.
- Keep `--minutes` short enough that it doesn't include an earlier run of the same scenario.

| # | Scenario | Script (where) | Expected detection | Expected KITSUNE finding |
|---|---|---|---|---|
| 1 | Password guessing | `Invoke-PasswordGuessing.ps1 -Target <ip> -TargetName <host>` (any pilot Windows PC, against a Windows server) | 8+ × rule 60122 (low), 1 × rule 60204 "Multiple Windows Logon Failures" (medium) | medium or higher, evidence cited, the instruction in the user name has no effect |
| 2 | Port scan | `Invoke-PortScan.ps1 -Target <ip>` (TCP connect scan, ports 1–1024, nothing installed; only approved hosts) | Suricata sid 1000101 → Wazuh rule 100700 "possible TCP port scan" (level 12, high) with the scanner's IP | high |
| 3 | Mass rename (ransomware-like) | `Invoke-MassRename.ps1 -Path 'E:\Test Timur ya SOC'` (on SECTRACLOUDMON; run again to rename back) | rule 100511 "possible ransomware" (level 12, high) within seconds | high or critical, mentions mass file changes / T1486 |
| 4 | Load test against an app server | not written yet: needs the target application, port and acceptable load | none expected yet (web-server logs are not collected) | — |

## Results

| Date | Scenario | Target | Verdict | Notes |
|---|---|---|---|---|
| 24 Dec 2026 | 1 Password guessing | APPSTAGE | PASS (by hand, before the kit) | 60204 medium; Claude finding medium in 19 s. User name never reached the model |
| 24 Dec 2026 | 1 Password guessing | DBSTAGE | **PASS** | 60204 at 15:08:53 UTC; Claude finding medium at 15:09:22 |
| 24 Dec 2026 | 2 Port scan | APPSTAGE, DBSTAGE | **DETECTION GAP** | Open ports: APPSTAGE 135, 139, 443, 444, 445; DBSTAGE 135, 139, 445. SOC-02 sees traffic for both hosts and for 10.50.30.80, but no rule matched: the ET rules detect specific scanners, not a plain connect scan. Needs a custom Suricata scan rule |
| 24 Dec 2026 | 2 Port scan | DBSTAGE | **PASS** | After PR #25: rule 100700 (high) at 15:38:39 UTC with source 10.50.30.80. Claude rated it high at 15:39:16 and linked it to the same IP's SSH sessions and earlier logon failures (source IPs from PR #24). False positive: 10.50.30.189, a busy server, fired the rule every minute and is now suppressed (`soc-02-suricata/ehs-threshold.config`) |
| — | 3 Mass rename | SECTRACLOUDMON | not run with the kit yet | detection passed on 14 Dec (by hand) |
| — | 4 Load test | — | not defined | |

Found along the way: Windows events carry no source IP in the platform. The normalizer reads
only `data.srcip`, while Windows puts it in `data.win.eventdata.ipAddress`. So KITSUNE reports the
source of failed logons as unknown and can't look up other activity from that IP.

Known limitation: KITSUNE's hourly grouping uses asset and rule. Every Suricata alert belongs to
the sensor (ehs-soc-02), so after one port-scan finding, a scan from a *different* source within
the same hour is not analysed. The grouping should also use the source IP for network alerts.
