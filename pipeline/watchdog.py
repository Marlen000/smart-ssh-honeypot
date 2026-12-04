"""Health watchdog: Telegram alert if Cowrie logs were not written for > WATCHDOG_STALE_HOURS (6h)
or the honeypot port stops accepting connections. Sends a recovery message when it is back."""
from __future__ import annotations

import glob
import logging
import os
import socket
import time

import requests

from common.config import env

log = logging.getLogger("watchdog")


def send_telegram(text: str) -> bool:
    token, chat = env("TELEGRAM_BOT_TOKEN"), env("TELEGRAM_CHAT_ID")
    if not token or not chat:
        log.warning("Telegram not configured, alert: %s", text)
        return False
    try:
        r = requests.post(f"https://api.telegram.org/bot{token}/sendMessage",
                          json={"chat_id": chat, "text": text}, timeout=10)
        r.raise_for_status()
        return True
    except requests.RequestException as exc:
        log.error("telegram send failed: %s", exc)
        return False


def last_log_write() -> float | None:
    files = glob.glob(env("WATCHDOG_LOG_GLOB", "/cowrie-var/log/cowrie/cowrie.json*"))
    return max((os.path.getmtime(f) for f in files), default=None)


def port_alive(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=5):
            return True
    except OSError:
        return False


def check(state: dict) -> dict:
    stale_h = float(env("WATCHDOG_STALE_HOURS", "6"))
    host = env("COWRIE_HOSTNAME", "db-backup-02")
    problems = []
    mtime = last_log_write()
    if mtime is None:
        problems.append("лог cowrie.json не найден")
    elif time.time() - mtime > stale_h * 3600:
        problems.append(f"логи не пишутся {(time.time() - mtime) / 3600:.1f} ч (> {stale_h:g} ч)")
    if not port_alive(env("COWRIE_HOST", "cowrie"), int(env("COWRIE_PORT", "2222"))):
        problems.append("порт ловушки не отвечает")

    if problems and not state.get("alerting"):
        send_telegram(f"⚠️ Honeypot {host}: " + "; ".join(problems))
        state["alerting"] = True
    elif not problems and state.get("alerting"):
        send_telegram(f"✅ Honeypot {host}: снова работает")
        state["alerting"] = False
    log.info("check: %s", problems or "ok")
    return state


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    interval = int(env("WATCHDOG_INTERVAL_SEC", "600"))
    state: dict = {}
    time.sleep(60)  # let cowrie start
    while True:
        state = check(state)
        time.sleep(interval)


if __name__ == "__main__":
    main()
