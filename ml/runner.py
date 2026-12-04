"""Periodic ML job for docker compose: waits for enough sessions, runs the full analysis,
then repeats every ML_INTERVAL_HOURS (or immediately when the number of sessions grows by 10%)."""
from __future__ import annotations

import logging
import subprocess
import sys
import time

from common.config import env
from common.db import connect, ensure_schema

log = logging.getLogger("ml.runner")


def count_sessions(conn) -> int:
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM sessions WHERE login_success AND n_commands > 0")
        n = cur.fetchone()[0]
    conn.commit()
    return n


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    min_sessions = int(env("ML_MIN_SESSIONS", "50"))
    interval = float(env("ML_INTERVAL_HOURS", "6")) * 3600
    conn = connect()
    ensure_schema(conn)
    last_n, last_run = 0, 0.0
    while True:
        n = count_sessions(conn)
        stable = n == count_sessions(conn) if n else False
        due = time.time() - last_run > interval or (last_n and n > last_n * 1.1)
        if n >= min_sessions and (last_run == 0 or due):
            time.sleep(20)  # let the parser finish its current pass
            if n == count_sessions(conn) or stable:
                log.info("running analysis on %d sessions", n)
                rc = subprocess.call([sys.executable, "-m", "ml.run_analysis", "--all"])
                log.info("analysis finished rc=%s", rc)
                last_n, last_run = n, time.time()
        else:
            log.info("sessions with commands: %d (min %d) — waiting", n, min_sessions)
        time.sleep(60)


if __name__ == "__main__":
    main()
