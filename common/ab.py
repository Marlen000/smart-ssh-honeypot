"""Deterministic 50/50 A/B assignment by Cowrie session id.

A = standard Cowrie (unknown command -> "command not found")
B = Cowrie + LLM responder for unknown commands

!!! Keep in sync with cowrie/plugins/llmhook.py::ab_group !!!
"""
from __future__ import annotations

import hashlib
import os


def assign_group(session_id: str, salt: str | None = None) -> str:
    salt = os.environ.get("AB_SALT", "honeypot-ab-v1") if salt is None else salt
    digest = hashlib.sha256(f"{salt}:{session_id}".encode()).hexdigest()
    return "B" if int(digest, 16) % 2 else "A"
