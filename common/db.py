"""PostgreSQL helpers (psycopg 3)."""
from __future__ import annotations

import time

import pandas as pd
import psycopg

from common.config import ROOT, database_url

INIT_SQL = ROOT / "db" / "init.sql"


def connect(retries: int = 30, delay: float = 2.0, timeout: int = 10) -> psycopg.Connection:
    last: Exception | None = None
    for _ in range(retries):
        try:
            return psycopg.connect(database_url(), autocommit=False, connect_timeout=timeout)
        except psycopg.OperationalError as exc:  # DB still starting
            last = exc
            time.sleep(delay)
    raise RuntimeError(f"PostgreSQL is not reachable: {last}")


def ensure_schema(conn: psycopg.Connection) -> None:
    """Apply db/init.sql (idempotent: CREATE ... IF NOT EXISTS)."""
    with conn.cursor() as cur:
        cur.execute(INIT_SQL.read_text(encoding="utf-8"))
    conn.commit()


def read_df(conn: psycopg.Connection, sql: str, params: tuple | dict | None = None) -> pd.DataFrame:
    with conn.cursor() as cur:
        cur.execute(sql, params)
        if cur.description is None:
            return pd.DataFrame()
        cols = [d.name for d in cur.description]
        return pd.DataFrame(cur.fetchall(), columns=cols)
