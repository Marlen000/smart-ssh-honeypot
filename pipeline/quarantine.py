"""Quarantine of files downloaded/uploaded by attackers.

Cowrie stores each file under var/lib/cowrie/downloads/<sha256> and NEVER executes it.
Here every new sample is moved into an AES-256 password-protected zip; only its hash and size
are kept in the DB together with a VirusTotal link (lookup by hash, the file is never uploaded).
"""
from __future__ import annotations

import hashlib
import logging
import os
from pathlib import Path

from common.config import DATA_DIR, env

log = logging.getLogger("quarantine")


def run(conn) -> int:
    src = Path(env("COWRIE_DOWNLOADS_DIR", "/cowrie-var/lib/cowrie/downloads"))
    if not src.is_dir():
        return 0
    files = [p for p in src.iterdir() if p.is_file() and not p.name.startswith(".")]
    if not files:
        return 0
    import pyzipper

    archive = DATA_DIR / "quarantine" / "samples.zip"
    archive.parent.mkdir(parents=True, exist_ok=True)
    password = env("QUARANTINE_ZIP_PASSWORD", "infected").encode()
    n = 0
    with pyzipper.AESZipFile(archive, "a", compression=pyzipper.ZIP_LZMA, encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(password)
        existing = set(zf.namelist())
        for p in files:
            data = p.read_bytes()
            sha = hashlib.sha256(data).hexdigest()
            if sha not in existing:
                zf.writestr(sha, data)  # stored as data only, never with exec bits, never run
                existing.add(sha)
            with conn.cursor() as cur:
                cur.execute(
                    """INSERT INTO quarantine(shasum, size_bytes, archive, vt_link) VALUES (%s,%s,%s,%s)
                       ON CONFLICT (shasum) DO NOTHING""",
                    (sha, len(data), str(archive), f"https://www.virustotal.com/gui/file/{sha}"),
                )
            try:
                os.remove(p)
            except OSError as exc:
                log.warning("cannot remove %s: %s", p, exc)
            n += 1
    conn.commit()
    if n:
        log.info("quarantined %d samples into %s", n, archive)
    return n
