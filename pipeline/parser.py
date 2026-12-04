"""Incremental Cowrie JSON log parser -> PostgreSQL.

* reads every file matching COWRIE_LOG_GLOBS (cowrie.json and rotated cowrie.json.YYYY-MM-DD)
* remembers byte offset per file in `ingest_state` (rotation / truncation is detected)
* raw events go to `events` (deduplicated by a unique index)
* touched sessions are rebuilt from their events: geo, logins, commands (+ normalization),
  downloads, LLM responses, A/B group, "aborted after check" flag

Usage:  python -m pipeline.parser            # one pass
        python -m pipeline.parser --loop     # every PARSER_INTERVAL_SEC (<= 3600)
"""
from __future__ import annotations

import argparse
import glob
import json
import logging
import os
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from psycopg.types.json import Jsonb

from common.ab import assign_group
from common.checks import aborted_after_check
from common.config import DATA_DIR, env
from common.db import connect, ensure_schema
from common.normalize import normalize_command
from pipeline.geo import GeoResolver, anonymize_ip

log = logging.getLogger("parser")

DEFAULT_GLOBS = f"/cowrie-var/log/cowrie/cowrie.json*,{DATA_DIR / 'mock' / 'cowrie.json*'}"
BATCH = 2000


def log_files() -> list[str]:
    files: set[str] = set()
    for pattern in env("COWRIE_LOG_GLOBS", DEFAULT_GLOBS).split(","):
        pattern = pattern.strip()
        if pattern:
            files.update(f for f in glob.glob(pattern) if os.path.isfile(f))
    return sorted(files, key=os.path.getmtime)


def parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


# --------------------------------------------------------------------------- ingest
def ingest_file(conn, path: str) -> set[str]:
    st = os.stat(path)
    file_id = f"{st.st_dev}:{st.st_ino}" if st.st_ino else f"ctime:{st.st_ctime}"
    with conn.cursor() as cur:
        cur.execute("SELECT file_id, offset_b FROM ingest_state WHERE path=%s", (path,))
        row = cur.fetchone()
    offset = 0
    if row and row[0] == file_id and row[1] <= st.st_size:
        offset = row[1]
    if offset == st.st_size:
        return set()

    touched: set[str] = set()
    rows: list[tuple] = []
    with open(path, "rb") as fh:
        fh.seek(offset)
        while True:
            pos = fh.tell()
            line = fh.readline()
            if not line:
                break
            if not line.endswith(b"\n"):  # partial line still being written
                fh.seek(pos)
                break
            try:
                ev = json.loads(line)
                sid, ts, eid = ev["session"], parse_ts(ev["timestamp"]), ev["eventid"]
            except (ValueError, KeyError, TypeError):
                continue
            rows.append((sid, ts, eid, ev.get("src_ip"), Jsonb(ev)))
            touched.add(sid)
            if len(rows) >= BATCH:
                _insert_events(conn, rows)
                rows.clear()
        new_offset = fh.tell()
    if rows:
        _insert_events(conn, rows)
    with conn.cursor() as cur:
        cur.execute(
            """INSERT INTO ingest_state(path, file_id, offset_b, updated_at) VALUES (%s,%s,%s,now())
               ON CONFLICT (path) DO UPDATE SET file_id=EXCLUDED.file_id, offset_b=EXCLUDED.offset_b, updated_at=now()""",
            (path, file_id, new_offset),
        )
    conn.commit()
    log.info("%s: +%d bytes, %d sessions touched", path, new_offset - offset, len(touched))
    return touched


def _insert_events(conn, rows: list[tuple]) -> None:
    with conn.cursor() as cur:
        cur.executemany(
            "INSERT INTO events(session, ts, eventid, src_ip, data) VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING",
            rows,
        )


# --------------------------------------------------------------------------- sessions
def build_session(sid: str, events: list[tuple], geo: GeoResolver) -> dict:
    s: dict = {
        "session": sid, "src_ip": None, "start_ts": None, "end_ts": None, "duration_s": None,
        "client_version": None, "hassh": None, "login_success": False, "username": None,
        "password": None,
    }
    auths, cmds, dls, llms = [], [], [], []
    closed_duration = None
    for ts, eid, src_ip, d in events:
        s["src_ip"] = s["src_ip"] or src_ip
        s["start_ts"] = ts if s["start_ts"] is None else min(s["start_ts"], ts)
        s["end_ts"] = ts if s["end_ts"] is None else max(s["end_ts"], ts)
        if eid == "cowrie.client.version":
            s["client_version"] = d.get("version")
        elif eid == "cowrie.client.kex":
            s["hassh"] = d.get("hassh")
        elif eid in ("cowrie.login.success", "cowrie.login.failed"):
            ok = eid == "cowrie.login.success"
            auths.append((ts, d.get("username"), d.get("password"), ok))
            if ok:
                s.update(login_success=True, username=d.get("username"), password=d.get("password"))
        elif eid == "cowrie.command.input":
            cmds.append({"ts": ts, "input": d.get("input", ""), "known": True, "llm": False})
        elif eid == "cowrie.command.failed":
            if cmds:
                cmds[-1]["known"] = False
                cmds[-1]["n_failed"] = cmds[-1].get("n_failed", 0) + 1
        elif eid == "cowrie.llm.response":
            if cmds:
                cmds[-1]["llm"] = True
            llms.append((ts, d.get("command"), d.get("latency_ms"), bool(d.get("cached")),
                         bool(d.get("blocked")), bool(d.get("fallback"))))
        elif eid in ("cowrie.session.file_download", "cowrie.session.file_upload"):
            url = d.get("url") or d.get("filename") or ""
            dls.append((ts, normalize_command(url), d.get("shasum"), d.get("outfile"),
                        "download" if eid.endswith("download") else "upload"))
        elif eid == "cowrie.session.closed":
            closed_duration = d.get("duration")

    if closed_duration is not None:
        s["duration_s"] = float(closed_duration)
    elif s["start_ts"] and s["end_ts"]:
        s["duration_s"] = (s["end_ts"] - s["start_ts"]).total_seconds()

    g = geo.lookup(s["src_ip"] or "")
    raw_cmds = [c["input"] for c in cmds]
    norm = [normalize_command(c) for c in raw_cmds]
    s.update(
        src_ip_anon=anonymize_ip(s["src_ip"]),
        country=g["country"], country_code=g["country_code"], city=g["city"], lat=g["lat"], lon=g["lon"],
        n_login_attempts=len(auths),
        n_commands=len(cmds),
        n_unique_commands=len(set(norm)),
        n_unknown_commands=sum(c.get("n_failed", 0) for c in cmds) + sum(1 for c in cmds if c["llm"]),
        n_llm_responses=len(llms),
        n_downloads=len(dls),
        ab_group=assign_group(sid),
        aborted_after_check=aborted_after_check(raw_cmds),
        commands_norm=" ; ".join(norm),
    )
    s["_auths"], s["_cmds"], s["_norm"], s["_dls"], s["_llms"] = auths, cmds, norm, dls, llms
    return s


SESSION_COLS = [
    "session", "src_ip", "src_ip_anon", "country", "country_code", "city", "lat", "lon", "start_ts",
    "end_ts", "duration_s", "client_version", "hassh", "login_success", "username", "password",
    "n_login_attempts", "n_commands", "n_unique_commands", "n_unknown_commands", "n_llm_responses",
    "n_downloads", "ab_group", "aborted_after_check", "commands_norm",
]
_UPSERT = "INSERT INTO sessions({cols}, updated_at) VALUES ({ph}, now()) ON CONFLICT (session) DO UPDATE SET {upd}, updated_at=now()".format(
    cols=", ".join(SESSION_COLS),
    ph=", ".join(["%s"] * len(SESSION_COLS)),
    upd=", ".join(f"{c}=EXCLUDED.{c}" for c in SESSION_COLS[1:]),
)


def rebuild_sessions(conn, session_ids: set[str], geo: GeoResolver) -> int:
    ids = sorted(session_ids)
    for i in range(0, len(ids), 500):
        chunk = ids[i : i + 500]
        grouped: dict[str, list] = defaultdict(list)
        with conn.cursor() as cur:
            cur.execute(
                "SELECT session, ts, eventid, src_ip, data FROM events WHERE session = ANY(%s) ORDER BY session, ts, id",
                (chunk,),
            )
            for sid, ts, eid, ip, data in cur:
                grouped[sid].append((ts, eid, ip, data))
        with conn.cursor() as cur:
            for sid, evs in grouped.items():
                s = build_session(sid, evs, geo)
                cur.execute(_UPSERT, [s[c] for c in SESSION_COLS])
                for tbl in ("auth_attempts", "commands", "downloads", "llm_responses"):
                    cur.execute(f"DELETE FROM {tbl} WHERE session=%s", (sid,))
                cur.executemany(
                    "INSERT INTO auth_attempts(session, ts, username, password, success) VALUES (%s,%s,%s,%s,%s)",
                    [(sid, *a) for a in s["_auths"]],
                )
                cur.executemany(
                    "INSERT INTO commands(session, ts, seq, input, input_norm, known, llm) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                    [(sid, c["ts"], n, c["input"], s["_norm"][n], c["known"], c["llm"]) for n, c in enumerate(s["_cmds"])],
                )
                cur.executemany(
                    "INSERT INTO downloads(session, ts, url_norm, shasum, outfile, kind) VALUES (%s,%s,%s,%s,%s,%s)",
                    [(sid, *d) for d in s["_dls"]],
                )
                cur.executemany(
                    "INSERT INTO llm_responses(session, ts, command, latency_ms, cached, blocked, fallback) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                    [(sid, *x) for x in s["_llms"]],
                )
        conn.commit()
    return len(ids)


# --------------------------------------------------------------------------- main
def run_once(conn, geo: GeoResolver) -> int:
    touched: set[str] = set()
    for path in log_files():
        try:
            touched |= ingest_file(conn, path)
        except Exception:
            conn.rollback()
            log.exception("failed to ingest %s", path)
    n = rebuild_sessions(conn, touched, geo) if touched else 0
    log.info("pass done: %d sessions rebuilt", n)
    return n


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    ap = argparse.ArgumentParser()
    ap.add_argument("--loop", action="store_true")
    args = ap.parse_args()
    interval = min(int(env("PARSER_INTERVAL_SEC", "300")), 3600)  # ТЗ: не реже раза в час

    conn = connect()
    ensure_schema(conn)
    geo = GeoResolver()
    while True:
        changed = run_once(conn, geo)
        # side jobs of student A's pipeline
        try:
            from pipeline import quarantine

            quarantine.run(conn)
        except Exception:
            conn.rollback()
            log.exception("quarantine failed")
        if changed or not (DATA_DIR / "export" / "sessions.csv").exists():
            try:
                from pipeline import export_dataset

                export_dataset.export(conn)
            except Exception:
                conn.rollback()
                log.exception("export failed")
        Path(DATA_DIR / "state").mkdir(parents=True, exist_ok=True)
        (DATA_DIR / "state" / "parser_last_run").write_text(datetime.now(timezone.utc).isoformat())
        if not args.loop:
            break
        time.sleep(interval)


if __name__ == "__main__":
    main()
