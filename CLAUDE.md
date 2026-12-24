# EHS Security Center – notes for Claude Code

EHS Security Center (SOC, "Powered by AI KITSUNE") is a multi-tenant security monitoring
platform for healthcare organisations, built on Wazuh, Suricata and Greenbone. This
repository holds the platform (FastAPI backend, React portal) and the scripts for the
internal pilot. Read `README.md`, `docs/acceptance-status.md` and the ADRs in `docs/adr/`
before changing behaviour.

You usually run on `CLAUDE` (10.50.30.80), a Windows Server 2022 machine in the pilot network
where the owner runs Claude Code (`C:\Claude\EHS_SOC`). It can reach the pilot VMs over SSH.
The owner's own laptop is `BERG-WS78` (10.50.10.7); logons from it to `CLAUDE` are the owner's.

## Ground rules

- **Never put secrets in the repo, in commit messages or in chat**: passwords, Wazuh or
  Greenbone credentials, agent client keys, tokens. If a command prints one, don't repeat it;
  tell the owner to put it in the password vault.
- **Ask before anything that changes a VM** (installs, config edits, restarts, firewall,
  agent registration). Read-only checks are fine to run.
- **sudo:** the `ehs` account's sudo needs a password, which you don't have. Use `sudo -n`
  so a command fails immediately instead of hanging; when it needs a password, give the owner
  the exact command to run in their own terminal. Don't change sudoers to avoid this.
- **Vulnerability scans** (Greenbone) only against IP ranges the owner confirms are approved in
  writing. Never start a scan on your own.
- **Git:** work on a branch, open a pull request, and merge only when the owner says so.
  Commit with LF line endings for `*.sh` (enforced by `.gitattributes`); the PC uses
  `core.autocrlf false`.
- Healthcare data: the platform keeps security metadata only. Don't add anything that stores or
  forwards message bodies, file contents or packet payloads.

## Pilot environment (installed 10 December 2026)

| VM | IP | OS | Role |
|---|---|---|---|
| EHS-SOC-01 | 10.50.30.200 | Ubuntu 24.04 | Wazuh 4.14.11 all-in-one. Dashboard https://10.50.30.200 |
| EHS-SOC-02 | 10.50.30.201 | Ubuntu 26.04 | Suricata 8.0.8, mirror NIC `ens192`, Wazuh agent 001 |
| EHS-SOC-03 | 10.50.30.202 | Ubuntu 26.04 | Greenbone CE containers |
| EHS-SOC-04 | 10.50.30.203 | Ubuntu 24.04 | EHS platform (14 Dec): portal https://10.50.30.203, Keycloak :8443, API, workers (`deploy/pilot/soc-04-platform/`, README §6a) |

- Admin account on all VMs: `ehs`, SSH key login only; SSH allowed only from 10.50.30.0/24.
- Pilot settings: `C:\Claude\pilot.env` on the PC (not in git), `/etc/ehs/pilot.env` on each VM
  (root-only, read with `sudo`).
- Wazuh agents: 000 `ehs-soc-01` (the manager itself; it gets no separate agent),
  001 `ehs-soc-02` (Linux), 002 `CLAUDE` (Windows Server 2022, 10.50.30.80), 003 `ehs-soc-03`
  (Linux, added 11 December), 007 `APPSTAGE` (Windows Server 2022, 10.50.30.211) and 008
  `DBSTAGE` (Windows Server 2022, 10.50.30.212), both added 15 December. 001–003, 007 and 008 are
  in group `ehs-internal-pilot` (site pilot in the platform).
- The pilot scripts are copied to `~/pilot/` on each VM (a copy of `deploy/pilot`; compare
  hashes with the repo before running them).
- Greenbone web UI is bound to localhost on SOC-03. From the PC:
  `ssh -L 8443:127.0.0.1:443 ehs@10.50.30.202`, then https://127.0.0.1:8443.
- Full pilot log, problems found and open items: `deploy/pilot/README.md` → "Pilot log".

## Running commands on the VMs

The SSH key has a passphrase. Commands you run can't type it, so the key must be loaded into
the Windows OpenSSH agent first. The owner does this once, in an **elevated** PowerShell:

```powershell
Get-Service ssh-agent | Set-Service -StartupType Automatic
Start-Service ssh-agent
ssh-add $env:USERPROFILE\.ssh\id_ed25519
```

Then use **Windows' own OpenSSH** (it talks to that agent; Git Bash's `ssh` doesn't), with
`BatchMode` so nothing ever waits for input:

```bash
# from Git Bash
/c/Windows/System32/OpenSSH/ssh.exe -o BatchMode=yes ehs@10.50.30.200 'hostname; uptime'
```

```powershell
# from PowerShell
ssh -o BatchMode=yes ehs@10.50.30.200 'hostname; uptime'
```

Useful read-only checks:

```bash
# Wazuh agents (SOC-01)
ssh -o BatchMode=yes ehs@10.50.30.200 'sudo -n /var/ossec/bin/agent_control -l'
# Suricata alert summary (SOC-02)
ssh -o BatchMode=yes ehs@10.50.30.201 "sudo -n jq -r 'select(.event_type==\"alert\") | .alert.signature' /var/log/suricata/eve.json | sort | uniq -c | sort -rn | head"
# Greenbone containers (SOC-03)
ssh -o BatchMode=yes ehs@10.50.30.202 'sudo -n docker compose -f /opt/greenbone-community-container/compose.yaml ps'
```

If these fail with `sudo: a password is required`, hand them to the owner. In the Claude desktop
app, start the command in a Terminal panel tab (`ssh -t ehs@<ip> 'sudo ...'`) so the owner types
the password there, then read the tab's output. Don't read a tab that shows a secret, such as the
`client_key=` printed by `register-agent.sh`.

Copying updated pilot scripts to a VM: `scp -r deploy\pilot ehs@<ip>:~/` from the repo root.

## Lessons from the pilot install (don't repeat these)

- Wazuh lists its server components only up to Ubuntu 24.04: SOC-01 stays on 24.04. Suricata's
  PPA and Docker support 26.04.
- Ubuntu 26.04 server lacks `ufw` and `tcpdump` by default; the scripts install them.
- `register-agent.sh` restarts `wazuh-manager` after adding an agent. Without that the agent stays
  "Unknown" and group assignment fails with "Error 2003".
- Windows PowerShell 5.1's `Set-Content -Encoding UTF8` writes a BOM; Wazuh's XML parser rejects
  it. Write config files without a BOM.
- Unsigned scripts on Windows: `powershell -ExecutionPolicy Bypass -File <script>`.
- Suricata rule 2200121 ("Ethertype unknown") is noise on the VMware mirror; it's disabled.
- On Ubuntu 26.04 (SOC-02/03) Wazuh 4.14 flags every kernel CVE (about 2,400 findings, 15
  Critical) because it has no Ubuntu fix data for 26.04. Not fixable by updating; the owner chose to
  keep 26.04 for the pilot. Don't chase these.
- OS updates: unattended-upgrades is on. Run `sudo apt-get update && sudo apt-get --with-new-pkgs
  upgrade` and check the list before answering Y. Update Docker on SOC-03 only when no Greenbone scan
  is running: the Docker restart restarts the containers and signs users out of Greenbone.
- Greenbone web UI from this machine: `ssh -N -L 8443:127.0.0.1:443 ehs@10.50.30.202` in the
  background, then the app's Browser pane. The owner accepts the certificate warning and signs in.
  Wazuh's dashboard certificate can't be accepted in the pane; query the indexer on SOC-01 with
  the admin certificate (`/etc/wazuh-indexer/certs/admin.pem`) instead.
- testmynids.org is dead. Test alert: `curl -s -o /dev/null "http://example.com/uid=0(root)"`
  from a mirrored host → rule 2100498.

## Open items

Parked 12 December 2026 (owner's decision):
- **Agents over the public internet** (no VPN): not working yet. Tried Firebox NAT
  217.75.199.54:80 → 10.50.30.200:1514; the source arrived un-NATed (217.75.201.59) and ufw blocked
  it, then traffic stopped reaching SOC-01 at all. The NAT has been removed on the Firebox; the
  ufw rule for 217.75.201.59 on SOC-01 is still there and should go. Recommended design: DNS
  name, dedicated public IP, 1514/TCP (not 80), packet-filter policy, source allow-list per customer.
- **Rule 92657 noise**: ~40 Administrator NTLM logons per day from MONSRV on both cloud servers,
  plus ANONYMOUS LOGON. Confirm MONSRV, then tune.

Cloud-production (added 12 December): SectraSBKMON (004, 192.168.189.142) and SECTRACLOUDMON
(005, 192.168.189.143) connect over the site-to-site VPN to SOC-01's second NIC `ens192`
10.50.10.234 (route 192.168.189.0/24 via 10.50.10.1; ufw 1514 from 192.168.189.0/24 on ens192;
`arp_ignore=1`/`arp_announce=2` so the Firebox doesn't see SOC-01 on two interfaces). Windows bundle:
`New-AgentBundle.ps1 -Group cloud-production -Manager 10.50.10.234`.

- CLAUDE: turn off TLS 1.0/1.1 for RDP (Greenbone 4.3 Medium); needs a reboot.
- SOC VMs: remove weak SSH MAC algorithms (Greenbone 2.6 Low).
- SOC-03: `greenbone-community` systemd unit is inactive; Docker restarts the containers anyway.
- WatchGuard Firebox syslog is live (14 Dec):
  - Path: BERGFireB1 (192.168.189.1) → 10.50.10.234:514/UDP over the VPN. ufw allows it on ens192
    from that IP only. About 4,400 messages per minute.
  - Rules: EHS decoders and rules 100600–100625 in `deploy/pilot/soc-01-wazuh/firebox/`. Allowed
    traffic is not alerted.
  - To do: tune the IPS/AV/APT message patterns when real events arrive. They were written from
    the Fireware docs and tested with sample lines only.
- EHS platform on SOC-04 is live (14 Dec): tenant "EHS Group", sites pilot + cloud-production, all
  agents imported (000–008 since 15 Dec), alerts flow (ingest + agent-health workers, verified TLS to SOC-01). Alerts
  quarantined before the import were not replayed.
- KITSUNE step 4 (live 24 Dec): Claude provider (`backend/app/kitsune/anthropic_provider.py`,
  Claude Haiku 5.5, owner's choice for cost) with queue cost controls (min severity medium,
  one run per asset+rule per hour, 24 h max age; paid-run cap 500/tenant/day by default, 10,000 on
  SOC-04 since 24 Dec; mock runs not counted). EHS Group schedule: 24/7 since 24 Dec (owner). Key set by the owner with `soc-04-platform/set-kitsune-key.sh` (hidden prompt; SOC-04
  has no editor, so `sudoedit` fails). First run: about $0.003 and 19 s. Never ask for the key in
  chat. Switch back: `EHS_KITSUNE_PROVIDER=mock` (README §6a).
- Syslog devices are registered with `app.admin add-syslog-source`; the Firebox is one, in
  cloud-production. 35 Firebox events from before that stay in site pilot.
- Anomaly worker (`backend/app/anomaly/`, KITSUNE step 3): deterministic per-asset baselines
  (volume per category, new logon source) → platform events queued for KITSUNE.
  - Volume checks start 48 hours after an asset was imported, new-source checks after 7 days.
    For the pilot assets (imported 14 Dec) that is 16 Dec and 21 Dec.
  - There is no traffic volume baseline: allowed Firebox traffic isn't stored, only alerts.
- FIM ransomware test passed (14 Dec): renaming 700 files in `E:\Test Timur ya SOC` on SECTRACLOUDMON
  fired rule 100511 (level 12, T1486) within a second, with user and process (whodata); events reach
  the portal (high). Tune later: one 100511 per incident instead of one per 50 files.
- Keycloak: realm ehs uses flow "ehs loa browser" (level 1 password, level 2 OTP = acr "mfa", kept
  10 h) from `keycloak-mfa.sh`; without it reloads and token refresh lose MFA (acr=0).
- SOC-01 indexer now also listens on 10.50.30.200:9200 (ufw: SOC-04 only); certificates reissued with
  the IP (backups `*.pre-ip-*`). The `wazuh-wui` API password was shown on screen once: rotate it.
- Production: replace self-signed certificates; DNS names for agents.
- Platform backlog: alerts when the Wazuh manager/indexer itself is down; notifications for
  support-access requests; enrollment and site admin pages; criteria 8, 11, 12, 13.

## Development

- Frontend (`frontend/`): `npm install`, then `npm run demo` (sample data, no backend),
  `npm test`, `npm run typecheck`, `npm run build`. Works on this PC.
- Backend (`backend/`): tests need PostgreSQL 16 (`EHS_TEST_DB_ADMIN_URL`); not installed on this
  PC, so rely on CI for them or run them where PostgreSQL is available.
- CI (`.github/workflows/ci.yml`): backend, frontend, portal-image, scripts. All four must pass
  before a merge.
