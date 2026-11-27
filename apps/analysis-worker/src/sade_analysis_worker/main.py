import logging
import signal
import sys
import threading
import urllib.error

import psycopg

from sade_common import db
from sade_analysis_worker.log_analysis import run as log_analysis
from sade_analysis_worker.mapping.worker import process_one
from sade_analysis_worker.log_analysis.path_counts import count_calls_by_path
from sade_common import mapping_jobs

log = logging.getLogger("sade_analysis_worker")
# backend sends NOTIFY on this channel when the user applies an upload.
CHANNEL = "sade_log_analysis"


def analyze(conn) -> None:
    try:
        with conn.transaction():
            if log_analysis.run(conn) is not None:
                mapping_jobs.request(conn)
    except (urllib.error.URLError, TimeoutError, ConnectionError) as error:
        log.error("ClickHouse is not reachable: %s", error)
    except psycopg.Error as error:
        log.error("storing the analysis failed: %s", error)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    try:
        conn = db.connect(autocommit=True)
    except (psycopg.Error, RuntimeError) as error:
        log.error("PostgreSQL connection failed: %s", error)
        sys.exit(1)
    log.info("connected to PostgreSQL")
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    run_forever(stop, conn)
    log.info("stopped")


def run_forever(stop, conn=None):
    """Existing log notifications and the mapping queue share this worker."""
    conn = conn or db.connect(autocommit=True)
    with conn, db.connect(autocommit=True) as work, db.connect(autocommit=True) as heartbeat:
        conn.execute(f"LISTEN {CHANNEL}")
        conn.execute("LISTEN jobs_ready")
        while not stop.is_set():
            notifications = list(conn.notifies(timeout=1.0, stop_after=1))
            if notifications:
                notifications.extend(conn.notifies(timeout=0.2))
            if any(item.channel == CHANNEL for item in notifications):
                analyze(conn)
            process_one(work, heartbeat_conn=heartbeat, count_calls=count_calls_by_path)


if __name__ == "__main__":
    main()
