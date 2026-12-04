"""Validate the rule dictionary against the official MITRE ATT&CK Enterprise STIX bundle.

python -m mitre.fetch_stix      -> reports/attack_stix_check.json
"""
from __future__ import annotations

import json

import requests

from common.config import REPORTS_DIR
from mitre.rules import TECHNIQUES

STIX_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"


def main() -> None:
    bundle = requests.get(STIX_URL, timeout=120).json()
    names = {}
    for o in bundle["objects"]:
        if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            for ref in o.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    names[ref["external_id"]] = o["name"]
    report = {tid: {"ours": name, "stix": names.get(tid), "valid": tid in names} for tid, name in TECHNIQUES.items()}
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    (REPORTS_DIR / "attack_stix_check.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    bad = [t for t, r in report.items() if not r["valid"]]
    print(f"{len(TECHNIQUES)} techniques checked, invalid: {bad or 'none'}")


if __name__ == "__main__":
    main()
