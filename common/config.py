"""Central configuration read from environment variables (.env in docker compose)."""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def env_bool(name: str, default: bool = False) -> bool:
    return env(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def database_url() -> str:
    if env("DATABASE_URL"):
        return env("DATABASE_URL")
    return "postgresql://{u}:{p}@{h}:{port}/{db}".format(
        u=env("POSTGRES_USER", "honeypot"),
        p=env("POSTGRES_PASSWORD", "honeypot"),
        h=env("POSTGRES_HOST", "localhost"),
        port=env("POSTGRES_PORT", "5432"),
        db=env("POSTGRES_DB", "honeypot"),
    )


DATA_DIR = Path(env("DATA_DIR", str(ROOT / "data")))
REPORTS_DIR = Path(env("REPORTS_DIR", str(ROOT / "reports")))
RANDOM_STATE = 42
