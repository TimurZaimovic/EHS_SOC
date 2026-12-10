# ADR-0002: Version pins for the internal pilot

- Status: Accepted for pilot
- Date: 2026-12-09
- Verified against vendor sources on 2026-12-09

## Decision

| Component | Pin |
|---|---|
| Wazuh | 4.14.11 (release notes dated 2026-11-25) |
| Suricata | 8.0.8 (released 2026-10-30) |
| Greenbone CE | Official community containers via Docker Compose |
| OS | Ubuntu Server 24.04 LTS |

## Why Wazuh 4.14 and not 5.0

- 5.0 is a release candidate; 5.x packages are served from Wazuh's staging repository.
  A security pilot should not run on pre-release software.
- 5.0 changes the architecture (manager path `/var/wazuh-manager`, built-in indexer
  connector instead of Filebeat, every server a cluster node, HTTPS agent channel on
  1517/TCP with token enrollment). Install scripts and the integration will need rework.
- 5.0 managers accept 4.x agents on the legacy channel, so a later migration does not
  strand pilot agents.

## Ports for the pinned release (4.14.x)

| Port | Direction | Purpose | Exposure |
|---|---|---|---|
| 1514/TCP | agents → manager | agent communication | endpoint networks only |
| 1515/TCP | agents → manager | enrollment (authd) | **disabled in our design** – enrollment goes via the EHS API (ADR-0004) |
| 55000/TCP | EHS API → manager | Wazuh server API | EHS API host only, never public |
| 9200/TCP | EHS worker → indexer | alert retrieval | EHS worker host only, never public |
| 443/TCP | admins → dashboard | Wazuh dashboard | management network only |

## Revisit when

Wazuh 5.0 reaches GA and its first patch release. Then: lab test, update ADR-0004 to use
native 5.x enrollment tokens, update firewall rules to 1517/TCP.

## Documentation correction

System Design v1.2 §10.1 and §11.1 describe Wazuh 5.x as "current". It is pre-release;
update both sections to reference the 4.14.x pin.


## Addendum 2026-12-10: Ubuntu 26.04

The pilot VMs were delivered with Ubuntu 26.04 LTS. Checked against vendor documentation:

- **Wazuh 4.14 central components (EHS-SOC-01): Ubuntu 24.04.** Wazuh's recommended operating
  systems list Ubuntu 16.04 to 24.04; 26.04 is not listed (some 4.14.x release notes fix
  issues on Ubuntu 26, but that is not a support statement). EHS-SOC-01 is reinstalled on
  24.04 and the install script refuses other versions.
- **Suricata 8.0 (EHS-SOC-02): 24.04 or 26.04.** The OISF PPA publishes 8.0.x packages for 26.04.
- **Greenbone CE containers (EHS-SOC-03): 24.04 or 26.04.** Docker Engine supports 26.04.
- Wazuh agents on endpoints are unaffected.
