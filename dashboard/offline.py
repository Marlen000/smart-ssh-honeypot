"""Offline data source for the dashboard (no PostgreSQL needed).

The dashboard runs the same SQL on these tables through DuckDB. Sources, in order:
1. data/sessions_anonymized.parquet + data/dashboard_snapshot/<table>.parquet — a saved snapshot
   (make one from a running DB with `python -m dashboard.offline --from-db`, e.g. before the VPS is deleted);
2. otherwise demo tables are built and cached in data/dashboard_snapshot/: mock Cowrie logs
   (scripts/generate_mock_cowrie.py) -> parser's session builder -> ATT&CK rules -> light clustering
   (TF-IDF + K-Means/HDBSCAN, UMAP if installed, else PCA) -> A/B tests -> labeling evaluation.

python -m dashboard.offline --demo      # (re)build demo snapshot
python -m dashboard.offline --from-db   # dump the current DB (anonymized: no raw IPs)
"""
from __future__ import annotations

import argparse
import json
import logging
import subprocess
import sys
import uuid
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from common.config import DATA_DIR, RANDOM_STATE  # noqa: E402

log = logging.getLogger("dashboard.offline")
SNAP = DATA_DIR / "dashboard_snapshot"
SESSIONS_FILE = DATA_DIR / "sessions_anonymized.parquet"
TABLES = ["sessions", "auth_attempts", "session_clusters", "attack_labels", "ml_metrics", "label_eval", "ab_results", "llm_responses"]


# --------------------------------------------------------------------------- loading
def load_tables(build_if_missing: bool = True) -> tuple[dict[str, pd.DataFrame], str]:
    """Returns (tables, human-readable source)."""
    if SESSIONS_FILE.exists() or (SNAP / "sessions.parquet").exists():
        tables = {}
        for t in TABLES:
            f = SESSIONS_FILE if t == "sessions" and SESSIONS_FILE.exists() else SNAP / f"{t}.parquet"
            tables[t] = pd.read_parquet(f) if f.exists() else pd.DataFrame()
        meta = SNAP / "meta.json"
        src = json.loads(meta.read_text(encoding="utf-8")).get("source", "снимок") if meta.exists() else "снимок"
        return _ensure_columns(tables), f"{src} ({SESSIONS_FILE.name if SESSIONS_FILE.exists() else SNAP.name})"
    if not build_if_missing:
        raise FileNotFoundError("no offline snapshot")
    build_demo()
    return load_tables(build_if_missing=False)


EMPTY = {
    "auth_attempts": ["session", "ts", "username", "password", "success"],
    "session_clusters": ["session", "run_id", "representation", "algorithm", "cluster", "cluster_name", "umap_x", "umap_y"],
    "attack_labels": ["session", "technique_id", "source", "evidence"],
    "ml_metrics": ["run_id", "representation", "algorithm", "n_clusters", "noise_frac", "silhouette", "davies_bouldin", "params", "is_best"],
    "label_eval": ["run_id", "metric", "value"],
    "ab_results": ["run_id", "metric", "n_a", "n_b", "median_a", "median_b", "mean_a", "mean_b", "statistic", "p_value", "effect_size", "test", "significant"],
    "llm_responses": ["session", "ts", "command", "latency_ms", "cached", "blocked", "fallback"],
}


def _ensure_columns(tables: dict) -> dict:
    for t, cols in EMPTY.items():
        if tables.get(t) is None or tables[t].empty:
            tables[t] = pd.DataFrame(columns=cols)
    return tables


def _save(tables: dict, source: str) -> None:
    SNAP.mkdir(parents=True, exist_ok=True)
    for t, df in tables.items():
        if t == "sessions":
            df = df.drop(columns=[c for c in ("src_ip", "city") if c in df.columns])
            df.to_parquet(SESSIONS_FILE, index=False)
        df.to_parquet(SNAP / f"{t}.parquet", index=False)
    (SNAP / "meta.json").write_text(json.dumps({"source": source, "created": datetime.now().isoformat(timespec="seconds")},
                                               ensure_ascii=False), encoding="utf-8")


# --------------------------------------------------------------------------- export from DB
def export_from_db() -> None:
    from common.db import connect, read_df

    conn = connect(retries=3, delay=1)
    tables = {t: read_df(conn, f"SELECT * FROM {t}") for t in TABLES}
    _save(tables, "снимок базы")
    log.info("snapshot of %d sessions -> %s", len(tables["sessions"]), SNAP)


# --------------------------------------------------------------------------- demo build
def build_demo() -> None:
    from mitre.evaluate import compute_metrics
    from mitre.rules import label_command
    from pipeline.geo import GeoResolver
    from pipeline.parser import build_session, parse_ts

    mock = DATA_DIR / "mock" / "cowrie.json"
    labels_csv = DATA_DIR / "labels" / "manual_labels.csv"
    if not mock.exists() or not labels_csv.exists():
        log.info("generating mock Cowrie logs ...")
        subprocess.run([sys.executable, str(ROOT / "scripts" / "generate_mock_cowrie.py")], check=True, cwd=ROOT)

    grouped: dict[str, list] = defaultdict(list)
    with mock.open(encoding="utf-8") as fh:
        for line in fh:
            ev = json.loads(line)
            grouped[ev["session"]].append((parse_ts(ev["timestamp"]), ev["eventid"], ev.get("src_ip"), ev))
    geo = GeoResolver(mmdb_path="", fallback_csv=str(DATA_DIR / "mock" / "geo_fallback.csv"))
    rows, auths, llms, cmds = [], [], [], []
    for sid, evs in grouped.items():
        evs.sort(key=lambda e: e[0])
        s = build_session(sid, evs, geo)
        auths += [(sid, *a) for a in s["_auths"]]
        llms += [(sid, *x) for x in s["_llms"]]
        cmds += [(sid, n) for n in s["_norm"]]
        rows.append({k: v for k, v in s.items() if not k.startswith("_")})
    sessions = pd.DataFrame(rows)
    auth = pd.DataFrame(auths, columns=EMPTY["auth_attempts"][:1] + ["ts", "username", "password", "success"])
    llm = pd.DataFrame(llms, columns=EMPTY["llm_responses"])

    # ATT&CK: rule dictionary + auth techniques (same logic as mitre.label_sessions, without LLM)
    lab: dict[str, dict] = defaultdict(dict)
    for s in sessions.itertuples():
        failed = int(s.n_login_attempts) - (1 if s.login_success else 0)
        if s.login_success:
            lab[s.session]["T1078"] = ("auth", "successful login")
        if failed >= 2:
            lab[s.session]["T1110.001"] = ("auth", f"{failed} failed logins")
    for sid, cmd in cmds:
        for t in label_command(cmd):
            lab[sid].setdefault(t, ("rule", cmd[:200]))
    attack = pd.DataFrame([(sid, t, src, ev) for sid, d in lab.items() for t, (src, ev) in d.items()],
                          columns=EMPTY["attack_labels"])

    clusters, metrics, ab = _cluster_and_ab(sessions)
    manual = pd.read_csv(labels_csv)
    ev = compute_metrics(manual, attack)
    label_eval = pd.DataFrame([("demo", k, v) for k, v in ev.items() if isinstance(v, float)], columns=EMPTY["label_eval"])

    _save({"sessions": sessions, "auth_attempts": auth, "session_clusters": clusters, "attack_labels": attack,
           "ml_metrics": metrics, "label_eval": label_eval, "ab_results": ab, "llm_responses": llm},
          "демо-данные (синтетические)")
    log.info("demo snapshot: %d sessions, %d clusters -> %s", len(sessions), clusters.cluster.nunique(), SNAP)


def _cluster_and_ab(sessions: pd.DataFrame):
    """Light version of ml.run_analysis: TF-IDF representation only (no model download)."""
    from ml.run_analysis import ab_test, combine, name_clusters, numeric_block, run_hdbscan, run_kmeans, score, tfidf_repr

    run_id = uuid.uuid4().hex[:8]
    df = sessions[sessions.login_success & (sessions.n_commands > 0)].copy().reset_index(drop=True)
    df["duration_s"] = df["duration_s"].fillna(0).astype(float)
    cmd_lists = df["commands_norm"].fillna("").str.split(" ; ")
    df["cmd_len_mean"] = cmd_lists.apply(lambda c: float(np.mean([len(x) for x in c])) if c else 0.0)
    df["has_url"] = df["commands_norm"].str.contains("<URL>", regex=False).astype(float)
    docs = df["commands_norm"].fillna("").tolist()
    X = combine(tfidf_repr(docs)[0], numeric_block(df))

    results, labelings = [], {}
    for name, fn in (("kmeans", run_kmeans), ("hdbscan", run_hdbscan)):
        lab, params = fn(X)
        results.append({"run_id": run_id, "representation": "tfidf", "algorithm": name, **score(X, lab), "params": json.dumps(params)})
        labelings[name] = lab
    metrics = pd.DataFrame(results)
    metrics["score_adj"] = metrics.silhouette.fillna(-1) * (1 - metrics.noise_frac)
    best = metrics.sort_values("score_adj", ascending=False).iloc[0]
    metrics["is_best"] = metrics.algorithm == best.algorithm
    labels = labelings[best.algorithm]
    try:
        import umap

        xy = umap.UMAP(n_components=2, random_state=RANDOM_STATE).fit_transform(X)
    except Exception:
        from sklearn.decomposition import PCA

        xy = PCA(n_components=2, random_state=RANDOM_STATE).fit_transform(X)
    names = name_clusters(docs, labels, X)
    clusters = pd.DataFrame({"session": df.session, "run_id": run_id, "representation": "tfidf", "algorithm": best.algorithm,
                             "cluster": labels.astype(int), "cluster_name": [names.get(int(c), f"cluster {c}") for c in labels],
                             "umap_x": xy[:, 0], "umap_y": xy[:, 1]})
    ab = pd.DataFrame(ab_test(df, run_id))
    return clusters, metrics.drop(columns=["score_adj"]), ab


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--demo", action="store_true", help="build demo snapshot from mock logs")
    g.add_argument("--from-db", action="store_true", help="dump the running PostgreSQL into a snapshot")
    a = ap.parse_args()
    export_from_db() if a.from_db else build_demo()


if __name__ == "__main__":
    main()
