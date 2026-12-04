"""Anonymized dataset export (CSV + Parquet) with a field description file.

Raw IPs, raw commands (which may contain attacker infrastructure) and city are NOT exported.
"""
from __future__ import annotations

import logging

from common.config import DATA_DIR
from common.db import connect, read_df

log = logging.getLogger("export")

SESSION_FIELDS = {
    "session": "ID сессии Cowrie (случайный hex, не связан с IP)",
    "src_ip_anon": "HMAC-SHA256(ANON_SALT, IP)[:16] — псевдоним источника",
    "country": "Страна источника (GeoLite2)",
    "country_code": "ISO-код страны",
    "start_ts": "Начало сессии (UTC)",
    "end_ts": "Конец сессии (UTC)",
    "duration_s": "Длительность, с",
    "client_version": "SSH-баннер клиента",
    "hassh": "HASSH-отпечаток клиента",
    "login_success": "Был ли успешный вход",
    "username": "Логин успешного входа",
    "password": "Пароль успешного входа",
    "n_login_attempts": "Число попыток входа",
    "n_commands": "Число введённых строк команд",
    "n_unique_commands": "Число уникальных нормализованных команд",
    "n_unknown_commands": "Число команд, незнакомых Cowrie",
    "n_llm_responses": "Число ответов LLM-модуля (только группа B)",
    "n_downloads": "Число загрузок/выгрузок файлов",
    "ab_group": "A — стандартный Cowrie, B — Cowrie + LLM",
    "aborted_after_check": "Сессия закончилась сразу после проверочной команды",
    "commands_norm": "Команды через ' ; ' после нормализации (<IP>, <URL>, <HASH>, <KEY>)",
}


def export(conn=None) -> None:
    own = conn is None
    conn = conn or connect()
    out = DATA_DIR / "export"
    out.mkdir(parents=True, exist_ok=True)

    sessions = read_df(conn, f"SELECT {', '.join(SESSION_FIELDS)} FROM sessions ORDER BY start_ts")
    commands = read_df(
        conn,
        "SELECT session, ts, seq, input_norm AS command_norm, known, llm FROM commands ORDER BY session, seq",
    )
    labels = read_df(conn, "SELECT session, technique_id, source FROM attack_labels ORDER BY session")
    for name, df in (("sessions", sessions), ("commands", commands), ("attack_labels", labels)):
        for col in df.select_dtypes(include=["datetimetz"]).columns:
            df[col] = df[col].dt.tz_convert("UTC")
        df.to_csv(out / f"{name}.csv", index=False)
        try:
            df.to_parquet(out / f"{name}.parquet", index=False)
        except Exception as exc:  # pyarrow missing
            log.warning("parquet export skipped: %s", exc)

    lines = ["# Анонимизированный датасет сессий SSH-honeypot", "", "## sessions.csv / sessions.parquet", "",
             "| поле | описание |", "|---|---|"]
    lines += [f"| `{k}` | {v} |" for k, v in SESSION_FIELDS.items()]
    lines += ["", "## commands.csv — по строке на команду: session, ts, seq, command_norm, known, llm",
              "", "## attack_labels.csv — техники MITRE ATT&CK по сессиям: session, technique_id, source (rule|llm|auth)",
              "", "Сырые IP-адреса и ненормализованные команды не экспортируются."]
    (out / "DATASET.md").write_text("\n".join(lines), encoding="utf-8")
    log.info("exported %d sessions, %d commands -> %s", len(sessions), len(commands), out)
    if own:
        conn.close()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    export()
