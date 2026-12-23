"""Worker entrypoints.

    python -m app.workers ingest-wazuh     # poll the Wazuh indexer and ingest alerts
    python -m app.workers agent-health     # agent keep-alives -> status + offline events
    python -m app.workers kitsune          # analyse queued events inside KITSUNE windows
    python -m app.workers anomaly          # per-asset baselines -> anomaly events (every 5 min)
"""
import logging
import sys
import time
from datetime import timedelta

from app.anomaly.baselines import run_once as anomaly_once
from app.config import get_settings
from app.db import make_session
from app.health.agents import run_once as agent_health_once
from app.integrations.wazuh.client import WazuhApiClient, WazuhIndexerClient
from app.kitsune.providers import get_provider
from app.kitsune.worker import run_cycle as kitsune_cycle
from app.integrations.wazuh.ingest import poll_once

log = logging.getLogger("ehs.workers")


def ingest_wazuh(interval_seconds: int = 15) -> None:
    source = WazuhIndexerClient(get_settings())
    backoff = interval_seconds
    while True:
        session = make_session()
        try:
            stats = poll_once(session, source)
            session.commit()
            log.info("wazuh ingest stored=%s dup=%s quarantined=%s invalid=%s",
                     stats.stored, stats.duplicates, stats.quarantined, stats.invalid)
            backoff = interval_seconds
        except Exception:  # keep the worker alive; back off on repeated failure
            session.rollback()
            log.exception("wazuh ingest cycle failed")
            backoff = min(backoff * 2, 300)
        finally:
            session.close()
        time.sleep(backoff)


def agent_health() -> None:
    settings = get_settings()
    source = WazuhApiClient(settings)
    offline_after = timedelta(seconds=settings.agent_offline_after_seconds)
    never_after = timedelta(seconds=settings.agent_never_connected_after_seconds)
    while True:
        session = make_session()
        try:
            stats = agent_health_once(session, source, offline_after=offline_after,
                                      never_connected_after=never_after)
            session.commit()
            log.info("agent health manager_reachable=%s heartbeats=%s checked=%s changes=%s",
                     stats.manager_reachable, stats.heartbeats, stats.checked, stats.changes)
        except Exception:
            session.rollback()
            log.exception("agent health cycle failed")
        finally:
            session.close()
        time.sleep(settings.agent_health_interval_seconds)


def kitsune(interval_seconds: int = 30) -> None:
    s = get_settings()
    provider = get_provider(s.kitsune_provider, s)
    if provider is None:
        log.warning("KITSUNE provider %r not configured (or its API key is missing): nothing will be analysed",
                    s.kitsune_provider)
    else:
        log.info("KITSUNE provider %s model %s; queue: min severity %s, group window %s min, max age %s h, "
                 "daily limit %s runs per tenant", provider.name, provider.model_id, s.kitsune_min_severity,
                 s.kitsune_group_window_minutes, s.kitsune_max_age_hours, s.kitsune_daily_run_limit)
    while True:
        session = make_session()
        try:
            stats = kitsune_cycle(session, provider)
            if stats.runs or stats.limited:
                log.info("kitsune tenants_with_work=%s analysed=%s limited=%s runs=%s",
                         stats.tenants_with_work, stats.tenants_analysed, stats.limited, stats.runs)
        except Exception:
            session.rollback()
            log.exception("kitsune cycle failed")
        finally:
            session.close()
        time.sleep(interval_seconds)


def anomaly(interval_seconds: int = 300) -> None:
    while True:
        session = make_session()
        try:
            stats = anomaly_once(session)
            session.commit()
            log.info("anomaly tenants=%s assets=%s found=%s", stats.tenants, stats.assets, stats.found)
        except Exception:
            session.rollback()
            log.exception("anomaly cycle failed")
        finally:
            session.close()
        time.sleep(interval_seconds)


COMMANDS = {"ingest-wazuh": ingest_wazuh, "agent-health": agent_health, "kitsune": kitsune,
            "anomaly": anomaly}

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd not in COMMANDS:
        sys.exit("usage: python -m app.workers {" + "|".join(COMMANDS) + "}")
    COMMANDS[cmd]()
