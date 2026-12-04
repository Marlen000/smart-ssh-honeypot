"""'Verification' commands that bots use to detect honeypots / fingerprint the host.

A session is considered "aborted after a check" if its last meaningful command
(ignoring exit/logout) is one of these.
"""
from __future__ import annotations

import re

CHECK_PATTERNS = [
    r"^uname(\s|$)",
    r"^cat\s+/proc/(cpuinfo|meminfo|version|1/cgroup|mounts)",
    r"^lscpu\b",
    r"^nproc\b",
    r"^free(\s|$)",
    r"^dmidecode\b",
    r"^lspci\b",
    r"^lsblk\b",
    r"^hostnamectl\b",
    r"^systemd-detect-virt\b",
    r"^echo\s+(-e\s+)?['\"]?(\\x[0-9a-fA-F]{2})+",
    r"^echo\s+['\"]?(ok|test|1)['\"]?$",
    r"^which\s+",
    r"^ls\s+-la?\s+/dev/(shm|null)",
    r"^df(\s|$)",
    r"^uptime\b",
    r"^w$",
    r"^top\b",
]
_CHECK_RES = [re.compile(p) for p in CHECK_PATTERNS]
_EXIT_RE = re.compile(r"^(exit|logout|quit)\b")


def is_check_command(cmd: str) -> bool:
    c = (cmd or "").strip()
    return any(r.search(c) for r in _CHECK_RES)


def aborted_after_check(commands: list[str]) -> bool:
    meaningful = [c for c in commands if c.strip() and not _EXIT_RE.match(c.strip())]
    return bool(meaningful) and is_check_command(meaningful[-1])
