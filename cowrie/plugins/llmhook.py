"""
Cowrie integration of the LLM responder + legend filesystem (students A & B).

Cowrie loads this module as an *output plugin* because cowrie.cfg contains
`[output_llmhook] enabled = true`. On import it installs two monkey-patches:

1. HoneyPotBaseProtocol.getCommand — if Cowrie has no implementation for a command
   and the session belongs to A/B group "B", a LLMCommand is returned that asks the
   llm-responder service (HTTP, timeout ~2 s) for a terminal-like answer. Group "A"
   keeps the standard "command not found". Nothing is ever executed: the LLM only
   returns text (+ list of files to show in the fake FS, so `ls` stays consistent).
2. CowrieServer.initFileSystem — adds the "db-backup-02" legend files (scripts,
   .pgpass, backups, cron, history) to every session's fake filesystem.

Only the standard library and Cowrie/Twisted APIs are used (distroless image).
Every patch is wrapped in try/except: a failure here must never break the honeypot.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.request

from twisted.internet import threads
from twisted.python import log

import cowrie.core.output
from cowrie.core.config import CowrieConfig

LLM_URL = os.environ.get("LLM_RESPONDER_URL") or CowrieConfig.get(
    "output_llmhook", "url", fallback="http://llm-responder:8000")
LLM_TIMEOUT = float(CowrieConfig.get("output_llmhook", "timeout", fallback="2.5"))
LEGEND_DIR = CowrieConfig.get("output_llmhook", "legend_dir", fallback="/cowrie/legend")
AB_SALT = os.environ.get("AB_SALT", "honeypot-ab-v1")
AB_ENABLED = os.environ.get("AB_ENABLED", "true").lower() in ("1", "true", "yes")
HOSTNAME = CowrieConfig.get("honeypot", "hostname", fallback="db-backup-02")


def ab_group(session_id: str) -> str:
    """!!! Must stay identical to common/ab.py::assign_group !!!"""
    digest = hashlib.sha256(f"{AB_SALT}:{session_id}".encode()).hexdigest()
    return "B" if int(digest, 16) % 2 else "A"


def _session_id(proto) -> str:
    try:
        return proto.getProtocolTransport().transportId
    except Exception:
        return str(id(proto))


def _post(payload: dict) -> dict:
    req = urllib.request.Request(
        LLM_URL.rstrip("/") + "/respond",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=LLM_TIMEOUT) as r:  # noqa: S310 (internal URL)
        return json.loads(r.read().decode())


# --------------------------------------------------------------------------- LLM command
try:
    from cowrie.shell.command import HoneyPotCommand

    class LLMCommand(HoneyPotCommand):
        cmd_name = ""

        def start(self) -> None:
            self._t0 = time.time()
            line = " ".join([self.cmd_name, *[str(a) for a in self.args]]).strip()
            self._line = line
            proto = self.protocol
            payload = {
                "session_id": _session_id(proto),
                "command": line,
                "cwd": getattr(proto, "cwd", "/root"),
                "username": getattr(getattr(proto, "user", None), "username", "root"),
                "hostname": HOSTNAME,
                "group": "B",
            }
            d = threads.deferToThread(_post, payload)
            d.addCallbacks(self._done, self._fail)

        def _done(self, resp: dict) -> None:
            try:
                out = resp.get("output", "")
                if out:
                    self.write(out if out.endswith("\n") else out + "\n")
                self._create_files(resp.get("files") or [])
                self._log(resp)
            finally:
                self.exit()

        def _fail(self, err) -> None:
            try:
                self.write(f"-bash: {self.cmd_name}: command not found\n")
                self._log({"fallback": True, "error": str(err.value)[:200]})
            finally:
                self.exit()

        def _create_files(self, files: list) -> None:
            fs = self.fs
            user = getattr(self.protocol, "user", None)
            uid = getattr(user, "uid", 0) or 0
            gid = getattr(user, "gid", 0) or 0
            for f in files[:10]:
                try:
                    path = fs.resolve_path(str(f.get("path", "")), self.protocol.cwd)
                    if not path or fs.exists(path):
                        continue
                    parent = os.path.dirname(path)
                    if not fs.exists(parent):
                        continue
                    fs.mkfile(path, uid, gid, int(f.get("size", 0) or 0), 33188)
                except Exception as exc:  # never break the session
                    log.msg(f"llmhook: cannot create {f}: {exc}")

        def _log(self, resp: dict) -> None:
            fields = dict(
                eventid="cowrie.llm.response",
                command=self._line,
                latency_ms=round((time.time() - self._t0) * 1000, 1),
                cached=bool(resp.get("cached")),
                blocked=bool(resp.get("blocked")),
                fallback=bool(resp.get("fallback")),
                format="LLM response to %(command)s (%(latency_ms)s ms)",
            )
            try:
                self.protocol.logDispatch(**fields)
            except Exception:
                log.msg(**fields)

        def lineReceived(self, line) -> None:  # interactive input is ignored
            pass

        def handle_CTRL_C(self) -> None:
            self.write("^C\n")
            self.exit()

except Exception as exc:  # pragma: no cover
    LLMCommand = None
    log.msg(f"llmhook: LLMCommand unavailable: {exc}")


def _install_command_hook() -> None:
    from cowrie.shell import protocol as cproto

    original = cproto.HoneyPotBaseProtocol.getCommand
    if getattr(original, "_llmhook", False):
        return

    def getCommand(self, cmd, paths):
        found = original(self, cmd, paths)
        if found is not None or LLMCommand is None or not cmd or not AB_ENABLED:
            return found
        try:
            if ab_group(_session_id(self)) != "B":
                return None
            return type("LLMCommand_" + "".join(ch for ch in cmd if ch.isalnum())[:20],
                        (LLMCommand,), {"cmd_name": cmd})
        except Exception as exc:
            log.msg(f"llmhook: getCommand hook error: {exc}")
            return None

    getCommand._llmhook = True
    cproto.HoneyPotBaseProtocol.getCommand = getCommand


# --------------------------------------------------------------------------- legend FS
LEGEND = [
    # virtual path, legend file (None = empty file), size, mode
    ("/etc/hostname", "hostname", None, 0o100644),
    ("/etc/issue", "issue", None, 0o100644),
    ("/etc/os-release", "os-release", None, 0o100644),
    ("/etc/motd", "motd", None, 0o100644),
    ("/etc/hosts", "hosts", None, 0o100644),
    ("/opt/backup/db_backup.sh", "db_backup.sh", None, 0o100750),
    ("/root/.pgpass", "pgpass", None, 0o100600),
    ("/root/.aws/credentials", "aws_credentials", None, 0o100600),
    ("/root/.bash_history", "bash_history", None, 0o100600),
    ("/etc/cron.d/db-backup", "cron_backup", None, 0o100644),
    ("/var/log/db_backup.log", "backup_log", None, 0o100640),
    ("/var/backups/postgres/billing_2026-12-03.dump", None, 2254857830, 0o100640),
    ("/var/backups/postgres/crm_2026-12-03.dump", None, 880803840, 0o100640),
    ("/var/backups/postgres/analytics_2026-12-03.dump", None, 3650722201, 0o100640),
]


def _mkdirs(fs, path: str) -> None:
    parts = [p for p in path.split("/") if p]
    cur = ""
    for p in parts:
        cur += "/" + p
        if not fs.exists(cur):
            fs.mkdir(cur, 0, 0, 4096, 0o40755)


def install_legend(fs) -> None:
    from cowrie.shell.fs import A_REALFILE, A_SIZE

    for vpath, lfile, size, mode in LEGEND:
        try:
            real = os.path.join(LEGEND_DIR, lfile) if lfile else None
            fsize = size if size is not None else (os.path.getsize(real) if real and os.path.exists(real) else 0)
            _mkdirs(fs, os.path.dirname(vpath))
            if not fs.exists(vpath):
                fs.mkfile(vpath, 0, 0, fsize, mode)
            f = fs.getfile(vpath)
            if f is not None:
                if real and os.path.exists(real):
                    f[A_REALFILE] = real
                f[A_SIZE] = fsize
        except Exception as exc:
            log.msg(f"llmhook: legend {vpath} failed: {exc}")


def _install_fs_hook() -> None:
    from cowrie.shell import server as cserver

    original = cserver.CowrieServer.initFileSystem
    if getattr(original, "_llmhook", False):
        return

    def initFileSystem(self, *args, **kwargs):
        result = original(self, *args, **kwargs)
        try:
            install_legend(self.fs)
        except Exception as exc:
            log.msg(f"llmhook: legend install error: {exc}")
        return result

    initFileSystem._llmhook = True
    cserver.CowrieServer.initFileSystem = initFileSystem


for _hook in (_install_command_hook, _install_fs_hook):
    try:
        _hook()
    except Exception as _exc:  # pragma: no cover
        log.msg(f"llmhook: {_hook.__name__} failed: {_exc}")


class Output(cowrie.core.output.Output):
    """Dummy output plugin — exists only so Cowrie imports this module at startup."""

    def start(self) -> None:
        log.msg(f"llmhook: installed (url={LLM_URL}, ab_enabled={AB_ENABLED})")

    def stop(self) -> None:
        pass

    def write(self, event) -> None:
        pass
