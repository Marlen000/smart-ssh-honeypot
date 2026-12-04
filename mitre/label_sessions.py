"""Automatic ATT&CK labeling of all sessions: rule dictionary first, LLM for uncovered commands.

python -m mitre.label_sessions [--no-llm]
"""
from __future__ import annotations

import argparse
import logging
from collections import defaultdict

import requests

from common.config import env, env_bool
from common.db import connect, ensure_schema, read_df
from mitre.rules import TECHNIQUES, label_command

log = logging.getLogger("mitre.label")

TRIVIAL = {"", "exit", "logout", "cd", "clear", "cd ~", "cd /", "cd /tmp", "pwd", "bash", "sh", "enable", "system", "shell"}


def llm_label(conn, commands: list[str]) -> dict[str, set[str]]:
    """Label uncovered normalized commands via llm-responder /classify, cached in command_llm_labels."""
    if not commands:
        return {}
    cached = read_df(conn, "SELECT command_norm, techniques FROM command_llm_labels WHERE command_norm = ANY(%s)", (commands,))
    result = {r.command_norm: set(filter(None, (r.techniques or "").split(";"))) for r in cached.itertuples()}
    todo = [c for c in commands if c not in result]
    url = env("LLM_RESPONDER_URL", "http://llm-responder:8000").rstrip("/") + "/classify"
    for i in range(0, len(todo), 50):
        batch = todo[i : i + 50]
        try:
            r = requests.post(url, json={"commands": batch, "techniques": TECHNIQUES}, timeout=600)
            r.raise_for_status()
            labels = r.json().get("labels", {})
        except requests.RequestException as exc:
            log.warning("LLM labeling unavailable (%s) — uncovered commands stay unlabeled", exc)
            break
        with conn.cursor() as cur:
            for cmd in batch:
                ids = set(labels.get(cmd, []))
                result[cmd] = ids
                cur.execute(
                    "INSERT INTO command_llm_labels(command_norm, techniques) VALUES (%s,%s) ON CONFLICT (command_norm) DO UPDATE SET techniques=EXCLUDED.techniques",
                    (cmd, ";".join(sorted(ids))),
                )
        conn.commit()
    return result


def run(conn=None, use_llm: bool | None = None) -> dict:
    own = conn is None
    conn = conn or connect()
    ensure_schema(conn)
    use_llm = env_bool("LLM_LABELING", True) if use_llm is None else use_llm

    sessions = read_df(conn, """SELECT session, login_success, n_login_attempts FROM sessions""")
    cmds = read_df(conn, "SELECT session, input_norm FROM commands ORDER BY session, seq")

    labels: dict[str, dict[str, tuple[str, str]]] = defaultdict(dict)  # session -> tid -> (source, evidence)
    for s in sessions.itertuples():
        failed = int(s.n_login_attempts) - (1 if s.login_success else 0)
        if s.login_success:
            labels[s.session]["T1078"] = ("auth", "successful login")
        if failed >= 2:
            labels[s.session]["T1110.001"] = ("auth", f"{failed} failed logins")

    uncovered: set[str] = set()
    for row in cmds.itertuples():
        ids = label_command(row.input_norm)
        for t in ids:
            labels[row.session].setdefault(t, ("rule", row.input_norm[:200]))
        if not ids and row.input_norm.strip().lower() not in TRIVIAL:
            uncovered.add(row.input_norm)

    n_llm = 0
    if use_llm and uncovered:
        llm = llm_label(conn, sorted(uncovered))
        for row in cmds.itertuples():
            for t in llm.get(row.input_norm, ()):
                if t not in labels[row.session]:
                    labels[row.session][t] = ("llm", row.input_norm[:200])
                    n_llm += 1

    with conn.cursor() as cur:
        cur.execute("DELETE FROM attack_labels")
        cur.executemany(
            "INSERT INTO attack_labels(session, technique_id, source, evidence) VALUES (%s,%s,%s,%s)",
            [(sid, t, src, ev) for sid, d in labels.items() for t, (src, ev) in d.items()],
        )
    conn.commit()
    total_cmds = cmds["input_norm"].nunique() if len(cmds) else 0
    stats = {
        "sessions_labeled": len(labels),
        "labels_total": sum(len(d) for d in labels.values()),
        "unique_commands": int(total_cmds),
        "uncovered_unique_commands": len(uncovered),
        "rule_coverage": 1 - len(uncovered) / total_cmds if total_cmds else None,
        "llm_labels_added": n_llm,
    }
    log.info("ATT&CK labeling: %s", stats)
    if own:
        conn.close()
    return stats


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-llm", action="store_true")
    a = ap.parse_args()
    run(use_llm=False if a.no_llm else None)
