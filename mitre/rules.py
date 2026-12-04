"""Rule dictionary "command -> ATT&CK technique" (MITRE ATT&CK Enterprise, IDs checked against STIX
with `python -m mitre.fetch_stix`). 28 techniques; rules match normalized commands (<IP>, <URL>, ...).
"""
from __future__ import annotations

import re

TECHNIQUES: dict[str, str] = {
    "T1078": "Valid Accounts",
    "T1110.001": "Brute Force: Password Guessing",
    "T1082": "System Information Discovery",
    "T1033": "System Owner/User Discovery",
    "T1057": "Process Discovery",
    "T1016": "System Network Configuration Discovery",
    "T1049": "System Network Connections Discovery",
    "T1083": "File and Directory Discovery",
    "T1087.001": "Account Discovery: Local Account",
    "T1018": "Remote System Discovery",
    "T1046": "Network Service Discovery",
    "T1497.001": "Virtualization/Sandbox Evasion: System Checks",
    "T1105": "Ingress Tool Transfer",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1222.002": "File and Directory Permissions Modification: Linux",
    "T1098.004": "Account Manipulation: SSH Authorized Keys",
    "T1098": "Account Manipulation",
    "T1136.001": "Create Account: Local Account",
    "T1053.003": "Scheduled Task/Job: Cron",
    "T1543.002": "Create or Modify System Process: Systemd Service",
    "T1037.004": "Boot or Logon Initialization Scripts: RC Scripts",
    "T1070.003": "Indicator Removal: Clear Command History",
    "T1070.004": "Indicator Removal: File Deletion",
    "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1489": "Service Stop",
    "T1496": "Resource Hijacking",
    "T1003.008": "OS Credential Dumping: /etc/passwd and /etc/shadow",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
}

# (regex on a single normalized simple command, technique)
RULES: list[tuple[str, str]] = [
    (r"^(uname|lscpu|nproc|free|df|hostnamectl|lsb_release|dmidecode|lspci|lsblk|uptime)\b", "T1082"),
    (r"^cat\s+/proc/(cpuinfo|meminfo|version)|^cat\s+/etc/(os-release|issue|lsb-release)", "T1082"),
    (r"^(whoami|id|w|who|last|lastlog|groups)\b", "T1033"),
    (r"^(ps|top|htop|pgrep|pidof)\b", "T1057"),
    (r"^(ifconfig|ip\s+(a|addr|r|route|link)|route|arp|cat\s+/etc/resolv\.conf|iptables\s+-[lL])", "T1016"),
    (r"^(netstat|ss|lsof\s+-i)\b", "T1049"),
    (r"^(ls|find|locate|tree|du)\b", "T1083"),
    (r"^cat\s+/etc/(passwd|group)|^getent\s+passwd", "T1087.001"),
    (r"^cat\s+/etc/shadow|^unshadow\b", "T1003.008"),
    (r"^cat\s+/etc/hosts|^ping\b|^cat\s+~?/?\.ssh/known_hosts|known_hosts", "T1018"),
    (r"^(nmap|masscan|zmap|nc\s+-z|zgrab)\b", "T1046"),
    (r"^cat\s+/proc/1/cgroup|^systemd-detect-virt|^echo\s+(-e\s+)?['\"]?(\\x[0-9a-fA-F]{2})+|dmesg.*(hypervisor|vmware|virtual)|^ls\s+-la?\s+/dev/(shm|null)", "T1497.001"),
    (r"^(wget|curl|tftp|ftpget|scp|rsync)\b|<URL>", "T1105"),
    (r"^(sh|bash|dash|busybox)\s+\S+|^\./\S+|^/tmp/\S+|^source\s+", "T1059.004"),
    (r"^(chmod|chattr|chown)\b", "T1222.002"),
    (r"authorized_keys", "T1098.004"),
    (r"chpasswd|^passwd\b|^usermod\b", "T1098"),
    (r"^(useradd|adduser)\b", "T1136.001"),
    (r"crontab|/etc/cron", "T1053.003"),
    (r"systemctl\s+(enable|daemon-reload)|/etc/systemd/system/", "T1543.002"),
    (r"/etc/rc\.local|/etc/init\.d/", "T1037.004"),
    (r"history\s+-c|unset\s+HISTFILE|HISTSIZE=0|HISTFILE=/dev/null|\.bash_history", "T1070.003"),
    (r"^rm\s+(-\w+\s+)*(/tmp|/var/tmp|/dev/shm|/var/log|\S*\.(sh|log))", "T1070.004"),
    (r"^(ufw\s+disable|setenforce\s+0|iptables\s+-F|service\s+\S+\s+stop|systemctl\s+(stop|disable)\s+(firewalld|apparmor|ufw|auditd))", "T1562.001"),
    (r"^(pkill|killall|kill\s+-9)\b", "T1489"),
    (r"xmrig|minerd|cpuminer|stratum\+|cryptonight|--donate-level|nicehash|\bpool\.", "T1496"),
    (r"\.pgpass|\.aws/credentials|\.bash_history|grep\s+-ri?\s+pass|id_rsa\b|\.docker/config\.json", "T1552.001"),
]
_COMPILED = [(re.compile(p, re.I), t) for p, t in RULES]

# rules on the whole line (pipes into shell etc.)
LINE_RULES = [(re.compile(r"\|\s*(sh|bash)\b"), "T1059.004")]

_SPLIT = re.compile(r"\s*(?:;|&&|\|\||\|)\s*")


def label_command(cmd_norm: str) -> set[str]:
    out: set[str] = set()
    for part in _SPLIT.split(cmd_norm or ""):
        part = part.strip()
        if part.startswith("sudo "):
            part = part[5:]
        for rx, tid in _COMPILED:
            if rx.search(part):
                out.add(tid)
    for rx, tid in LINE_RULES:
        if rx.search(cmd_norm or ""):
            out.add(tid)
    return out


def is_covered(cmd_norm: str) -> bool:
    return bool(label_command(cmd_norm))
