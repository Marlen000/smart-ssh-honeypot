"""Evaluation of ATT&CK labeling on the manually labeled sample (100 random sessions).

Input: data/labels/manual_labels.csv with columns
    session, annotator_1, annotator_2[, gold]      (technique IDs separated by ';')
* inter-annotator agreement: Cohen's kappa (per technique on the binary session×technique
  matrix, macro-averaged, plus pooled kappa over all cells)
* auto-labeling quality vs gold: precision / recall / F1 (micro + macro + per technique)
  gold = adjudicated column `gold` if present, otherwise labels both annotators agree on.

python -m mitre.evaluate [--labels path]
"""
from __future__ import annotations

import argparse
import json
import logging
import uuid

import numpy as np
import pandas as pd
from sklearn.metrics import cohen_kappa_score, precision_recall_fscore_support

from common.config import DATA_DIR, REPORTS_DIR
from common.db import connect, read_df
from mitre.rules import TECHNIQUES

log = logging.getLogger("mitre.eval")


def _split(x) -> set[str]:
    return {t.strip() for t in str(x or "").split(";") if t.strip() and t.strip() != "nan"}


def _matrix(sets: list[set[str]], techs: list[str]) -> np.ndarray:
    return np.array([[int(t in s) for t in techs] for s in sets])


def evaluate(conn=None, labels_path=None) -> dict:
    own = conn is None
    conn = conn or connect()
    path = labels_path or DATA_DIR / "labels" / "manual_labels.csv"
    manual = pd.read_csv(path)
    auto = read_df(conn, "SELECT session, technique_id FROM attack_labels WHERE session = ANY(%s)", (list(manual.session),))
    res = compute_metrics(manual, auto)
    per_tech = res["per_technique"]
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    (REPORTS_DIR / "attack_eval.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    pd.DataFrame(per_tech).to_csv(REPORTS_DIR / "attack_eval_per_technique.csv", index=False)

    run_id = uuid.uuid4().hex[:8]
    with conn.cursor() as cur:
        cur.execute("DELETE FROM label_eval")
        cur.executemany("INSERT INTO label_eval(run_id, metric, value) VALUES (%s,%s,%s)",
                        [(run_id, k, v) for k, v in res.items() if isinstance(v, float)])
    conn.commit()
    log.info("kappa=%.3f (pooled %.3f)  P=%.3f R=%.3f F1=%.3f (micro)", res["kappa_macro"], res["kappa_pooled"],
             res["precision_micro"], res["recall_micro"], res["f1_micro"])
    if own:
        conn.close()
    return res


def compute_metrics(manual: pd.DataFrame, auto: pd.DataFrame) -> dict:
    """Kappa between annotators and precision/recall of auto labels (no DB access).
    manual: session, annotator_1, annotator_2[, gold]; auto: session, technique_id."""
    auto_sets = auto.groupby("session")["technique_id"].apply(set).to_dict() if len(auto) else {}

    a1 = [_split(x) for x in manual.annotator_1]
    a2 = [_split(x) for x in manual.annotator_2]
    gold = [_split(x) for x in manual["gold"]] if "gold" in manual else [x & y for x, y in zip(a1, a2)]
    pred = [auto_sets.get(s, set()) for s in manual.session]

    techs = sorted(set(TECHNIQUES) & set().union(*a1, *a2, *gold, *pred))
    m1, m2, mg, mp = (_matrix(x, techs) for x in (a1, a2, gold, pred))

    per_tech = []
    kappas = []
    for j, t in enumerate(techs):
        k = cohen_kappa_score(m1[:, j], m2[:, j]) if len(set(m1[:, j]) | set(m2[:, j])) > 1 else 1.0
        kappas.append(k)
        p, r, f, _ = precision_recall_fscore_support(mg[:, j], mp[:, j], average="binary", zero_division=0)
        per_tech.append({"technique": t, "name": TECHNIQUES[t], "support": int(mg[:, j].sum()),
                         "predicted": int(mp[:, j].sum()), "kappa_annotators": round(float(k), 3),
                         "precision": round(float(p), 3), "recall": round(float(r), 3), "f1": round(float(f), 3)})

    micro = precision_recall_fscore_support(mg, mp, average="micro", zero_division=0)
    macro = precision_recall_fscore_support(mg, mp, average="macro", zero_division=0)
    res = {
        "n_sessions": len(manual),
        "n_techniques": len(techs),
        "kappa_macro": float(np.nanmean(kappas)) if kappas else None,
        "kappa_pooled": float(cohen_kappa_score(m1.ravel(), m2.ravel())),
        "exact_agreement_sessions": float(np.mean([x == y for x, y in zip(a1, a2)])),
        "precision_micro": float(micro[0]), "recall_micro": float(micro[1]), "f1_micro": float(micro[2]),
        "precision_macro": float(macro[0]), "recall_macro": float(macro[1]), "f1_macro": float(macro[2]),
        "per_technique": per_tech,
    }
    return res


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels")
    evaluate(labels_path=ap.parse_args().labels)
