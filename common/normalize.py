"""Command normalization: replace volatile artefacts with tokens <IP>, <URL>, <HASH>, <KEY>.

Order matters: keys and URLs are replaced first, because they may contain IPs and hashes.
"""
from __future__ import annotations

import re

_PEM_RE = re.compile(r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", re.S)
_SSH_KEY_RE = re.compile(
    r"\b(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+)\s+AAAA[0-9A-Za-z+/=]+(?:[ \t]+[^\s'\"<>|;&]+)?"
)
_URL_RE = re.compile(r"\b(?:https?|ftp|tftp|stratum\+tcp|stratum\+ssl)://[^\s'\"`;|&<>()]+", re.I)
# host.tld/path without scheme (wget example.com/x.sh)
_BARE_URL_RE = re.compile(r"(?<![\w/.~-])(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?/[^\s'\"`;|&<>()]*", re.I)
_HASH_RE = re.compile(r"\b(?:[a-fA-F0-9]{128}|[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b")
_B64_KEY_RE = re.compile(r"(?<![\w/])[A-Za-z0-9+/]{40,}={0,2}(?![\w/])")
_IPV4_RE = re.compile(
    r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?::\d{1,5})?(?![\d.])"
)
_IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){4,7}[0-9a-fA-F]{1,4}(?![\w:])")
_WS_RE = re.compile(r"\s+")

TOKENS = ("<IP>", "<URL>", "<HASH>", "<KEY>")


def normalize_command(cmd: str | None) -> str:
    if not cmd:
        return ""
    s = str(cmd)
    s = _PEM_RE.sub("<KEY>", s)
    s = _SSH_KEY_RE.sub("<KEY>", s)
    s = _URL_RE.sub("<URL>", s)
    s = _BARE_URL_RE.sub("<URL>", s)
    s = _HASH_RE.sub("<HASH>", s)
    s = _B64_KEY_RE.sub("<KEY>", s)
    s = _IPV4_RE.sub("<IP>", s)
    s = _IPV6_RE.sub("<IP>", s)
    return _WS_RE.sub(" ", s).strip()


_SPLIT_RE = re.compile(r"\s*(?:;|&&|\|\||\|)\s*")


def split_commands(line: str) -> list[str]:
    """Split a shell line into simple commands (on ; && || |)."""
    return [p for p in _SPLIT_RE.split(line or "") if p.strip()]


def command_tokens(line: str) -> list[str]:
    """Tokens for TF-IDF: program names + arguments of normalized commands."""
    toks: list[str] = []
    for part in split_commands(normalize_command(line)):
        toks.extend(t for t in part.split() if t)
    return toks
