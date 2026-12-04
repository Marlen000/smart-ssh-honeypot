"""IP geolocation: GeoLite2/DB-IP City mmdb if present, else optional fallback CSV (used by mock data)."""
from __future__ import annotations

import csv
import hashlib
import hmac
import logging
import os
from functools import lru_cache
from pathlib import Path

from common.config import DATA_DIR

log = logging.getLogger(__name__)
UNKNOWN = {"country": "Unknown", "country_code": None, "city": None, "lat": None, "lon": None}


class GeoResolver:
    def __init__(self, mmdb_path: str | None = None, fallback_csv: str | None = None):
        self.reader = None
        mmdb_path = mmdb_path or os.environ.get("GEOIP_DB_PATH", "")
        if mmdb_path and Path(mmdb_path).exists():
            try:
                import geoip2.database

                self.reader = geoip2.database.Reader(mmdb_path)
                log.info("GeoIP database: %s", mmdb_path)
            except Exception as exc:  # pragma: no cover
                log.warning("Cannot open GeoIP db %s: %s", mmdb_path, exc)
        self.fallback: dict[str, dict] = {}
        fb = Path(fallback_csv or os.environ.get("GEO_FALLBACK_CSV", str(DATA_DIR / "mock" / "geo_fallback.csv")))
        if fb.exists():
            with fb.open(encoding="utf-8") as fh:
                for row in csv.DictReader(fh):
                    self.fallback[row["ip"]] = {
                        "country": row["country"],
                        "country_code": row["country_code"],
                        "city": row.get("city") or None,
                        "lat": float(row["lat"]),
                        "lon": float(row["lon"]),
                    }
            log.info("Geo fallback CSV: %s (%d IPs)", fb, len(self.fallback))

    @lru_cache(maxsize=65536)
    def lookup(self, ip: str) -> dict:
        if not ip:
            return dict(UNKNOWN)
        if self.reader is not None:
            try:
                r = self.reader.city(ip)
                return {
                    "country": r.country.name or "Unknown",
                    "country_code": r.country.iso_code,
                    "city": r.city.name,
                    "lat": r.location.latitude,
                    "lon": r.location.longitude,
                }
            except Exception:
                pass
        return dict(self.fallback.get(ip, UNKNOWN))


def anonymize_ip(ip: str | None, salt: str | None = None) -> str | None:
    if not ip:
        return None
    key = (salt or os.environ.get("ANON_SALT", "change_me_anon_salt")).encode()
    return hmac.new(key, ip.encode(), hashlib.sha256).hexdigest()[:16]
