"""Worker entrypoints.

    python -m app.workers ingest-wazuh     # poll the Wazuh indexer and ingest alerts
"""
import logging
import sys
import time

from app.config import get_settings
from app.db import make_session
from app.integrations.wazuh.client import WazuhIndexerClient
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


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "ingest-wazuh":
        ingest_wazuh()
    else:
        sys.exit("usage: python -m app.workers ingest-wazuh")
