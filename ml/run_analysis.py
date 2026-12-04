"""ML pipeline (random_state=42 everywhere).

1. Two session representations, both + scaled numeric features:
     tfidf : TF-IDF over normalized command tokens (1-2 grams) -> TruncatedSVD(50)
     sbert : sentence-transformers embeddings of the normalized command sequence
2. Clustering: K-Means (k chosen by silhouette, 2..12) and HDBSCAN, on each representation;
   compared by silhouette score and Davies–Bouldin index (noise excluded for HDBSCAN).
3. UMAP 2D map of the best configuration; readable cluster names via BERTopic (c-TF-IDF).
4. A/B test (group A = Cowrie, B = Cowrie + LLM): Mann–Whitney U on duration and number of
   commands, Fisher exact test on the share of sessions aborted right after a check command.
Results -> PostgreSQL (ml_metrics, session_clusters, ab_results) + reports/ (PNG, JSON, CSV).

python -m ml.run_analysis --all        # ATT&CK labeling + evaluation + clustering + A/B
python -m ml.run_analysis              # clustering + A/B only
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import random
import re
import uuid
import warnings

import numpy as np
import pandas as pd
from scipy import sparse, stats
from sklearn.cluster import KMeans
from sklearn.decomposition import PCA, TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import davies_bouldin_score, silhouette_score
from sklearn.preprocessing import StandardScaler

from common.config import REPORTS_DIR, RANDOM_STATE, env
from common.db import connect, ensure_schema, read_df

warnings.filterwarnings("ignore")
log = logging.getLogger("ml")
random.seed(RANDOM_STATE)
np.random.seed(RANDOM_STATE)
FIG = REPORTS_DIR / "figures"
NUMERIC = ["duration_s", "n_commands", "n_unique_commands", "n_unknown_commands", "n_downloads",
           "n_login_attempts", "cmd_len_mean", "has_url"]


# --------------------------------------------------------------------------- data & features
def load_sessions(conn) -> pd.DataFrame:
    df = read_df(conn, """SELECT session, start_ts, duration_s, n_commands, n_unique_commands, n_unknown_commands,
                                 n_downloads, n_login_attempts, n_llm_responses, ab_group, aborted_after_check,
                                 commands_norm, login_success
                          FROM sessions WHERE login_success AND n_commands > 0 ORDER BY session""")
    df["duration_s"] = df["duration_s"].fillna(0).astype(float)
    cmds = df["commands_norm"].fillna("").str.split(" ; ")
    df["cmd_len_mean"] = cmds.apply(lambda c: float(np.mean([len(x) for x in c])) if c else 0.0)
    df["has_url"] = df["commands_norm"].str.contains("<URL>", regex=False).astype(float)
    return df


def numeric_block(df: pd.DataFrame) -> np.ndarray:
    x = df[NUMERIC].astype(float).copy()
    for c in ["duration_s", "n_commands", "n_unique_commands", "n_unknown_commands", "n_login_attempts", "cmd_len_mean"]:
        x[c] = np.log1p(x[c])
    return StandardScaler().fit_transform(x.values)


def tfidf_repr(docs: list[str]) -> tuple[np.ndarray, TfidfVectorizer, sparse.csr_matrix]:
    vec = TfidfVectorizer(token_pattern=r"[^\s;|&]+", ngram_range=(1, 2), min_df=2, max_features=3000,
                          sublinear_tf=True, lowercase=True)
    X = vec.fit_transform(docs)
    n_comp = max(2, min(50, X.shape[1] - 1, X.shape[0] - 1))
    Z = TruncatedSVD(n_components=n_comp, random_state=RANDOM_STATE).fit_transform(X)
    return StandardScaler().fit_transform(Z), vec, X


def sbert_repr(docs: list[str]) -> tuple[np.ndarray, np.ndarray | None]:
    """Returns (scaled reduced embeddings, raw embeddings). Falls back to TF-IDF char n-grams offline."""
    try:
        from sentence_transformers import SentenceTransformer

        model = SentenceTransformer(env("SENTENCE_MODEL", "sentence-transformers/all-MiniLM-L6-v2"), device="cpu")
        emb = model.encode(docs, batch_size=64, show_progress_bar=False, normalize_embeddings=True)
        log.info("sentence-transformers embeddings: %s", emb.shape)
    except Exception as exc:
        log.warning("sentence-transformers unavailable (%s) — char n-gram TF-IDF+SVD used instead", exc)
        X = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2).fit_transform(docs)
        emb = TruncatedSVD(n_components=min(64, X.shape[1] - 1), random_state=RANDOM_STATE).fit_transform(X)
    n_comp = min(30, emb.shape[1], emb.shape[0] - 1)
    Z = PCA(n_components=n_comp, random_state=RANDOM_STATE).fit_transform(emb)
    return StandardScaler().fit_transform(Z), emb


def combine(text_block: np.ndarray, num_block: np.ndarray, num_weight: float = 0.5) -> np.ndarray:
    # text features dominate; numeric block is down-weighted so it refines but does not override
    w_text = 1 / np.sqrt(text_block.shape[1])
    w_num = num_weight / np.sqrt(num_block.shape[1])
    return np.hstack([text_block * w_text, num_block * w_num])


# --------------------------------------------------------------------------- clustering
def run_kmeans(X: np.ndarray) -> tuple[np.ndarray, dict]:
    best = None
    for k in range(3, min(16, len(X))):
        lab = KMeans(n_clusters=k, n_init=10, random_state=RANDOM_STATE).fit_predict(X)
        s = silhouette_score(X, lab, random_state=RANDOM_STATE)
        if best is None or s > best[0]:
            best = (s, k, lab)
    return best[2], {"k": best[1]}


def run_hdbscan(X: np.ndarray) -> tuple[np.ndarray, dict]:
    mcs = max(8, len(X) // 60)
    params = {"min_cluster_size": mcs, "min_samples": 3}
    try:
        import hdbscan

        lab = hdbscan.HDBSCAN(**params, cluster_selection_method="eom").fit_predict(X)
        params["impl"] = "hdbscan"
    except Exception:
        from sklearn.cluster import HDBSCAN

        lab = HDBSCAN(**params).fit_predict(X)
        params["impl"] = "sklearn"
    return lab, params


def score(X: np.ndarray, labels: np.ndarray) -> dict:
    mask = labels >= 0
    n_clusters = len(set(labels[mask]))
    res = {"n_clusters": n_clusters, "noise_frac": float(1 - mask.mean()), "silhouette": None, "davies_bouldin": None}
    if n_clusters >= 2 and mask.sum() > n_clusters:
        res["silhouette"] = float(silhouette_score(X[mask], labels[mask], random_state=RANDOM_STATE))
        res["davies_bouldin"] = float(davies_bouldin_score(X[mask], labels[mask]))
    return res


# --------------------------------------------------------------------------- naming
_PROG_SPLIT = re.compile(r"\s*(?:;|&&|\|\||\||\(|\))\s*")
_ART = {"<URL>": "url", "<IP>": "ip", "<KEY>": "sshkey", "<HASH>": "hash"}


def program_doc(cmds_norm: str) -> str:
    """'cd /tmp; wget <URL>; chmod 777 x.sh' -> 'cd wget url chmod' — readable words for c-TF-IDF
    (BERTopic strips punctuation, so raw paths would turn into noise like 'tftp2sh')."""
    words = []
    for part in _PROG_SPLIT.split(cmds_norm or ""):
        toks = part.split()
        if not toks:
            continue
        prog = toks[1] if toks[0] in ("sudo", "nohup") and len(toks) > 1 else toks[0]
        prog = prog.rsplit("/", 1)[-1].lstrip(".") or prog
        words.append(re.sub(r"[^A-Za-z0-9]", "", prog).lower())
        words += [v for k, v in _ART.items() if k in part]
        words += [w for w in ("authorizedkeys", "shadow", "passwd", "pgpass", "credentials", "stratum", "crontab", "history")
                  if w in part.replace("_", "").replace("+", "")]
    return " ".join(w for w in words if w and not w.isdigit())


def name_clusters(docs: list[str], labels: np.ndarray, embeddings: np.ndarray | None) -> dict[int, str]:
    """BERTopic with our precomputed clusters (manual topic modeling) -> c-TF-IDF keywords."""
    names: dict[int, str] = {}
    clean = [program_doc(d) for d in docs]
    try:
        from bertopic import BERTopic
        from bertopic.cluster import BaseCluster
        from bertopic.dimensionality import BaseDimensionalityReduction
        from sklearn.feature_extraction.text import CountVectorizer

        tm = BERTopic(
            umap_model=BaseDimensionalityReduction(),
            hdbscan_model=BaseCluster(),
            vectorizer_model=CountVectorizer(token_pattern=r"[a-z][a-z0-9]{1,}", stop_words=["cd", "sh", "echo", "cat", "url"]),
            calculate_probabilities=False,
        )
        emb = embeddings if embeddings is not None else np.zeros((len(docs), 2))
        topics, _ = tm.fit_transform(clean, embeddings=emb, y=labels)
        topic_words = tm.get_topics()
        # BERTopic renumbers topics by size -> map each of our cluster ids to its topic id
        for c in sorted(set(labels)):
            t = pd.Series(np.asarray(topics)[labels == c]).mode().iloc[0]
            words = topic_words.get(int(t)) or []
            names[int(c)] = " · ".join(w for w, _ in words[:4] if w) or f"cluster {c}"
        log.info("BERTopic cluster names: %s", names)
    except Exception as exc:
        log.warning("BERTopic failed (%s) — fallback c-TF-IDF naming", exc)
        df = pd.DataFrame({"doc": clean, "c": labels})
        joined = df.groupby("c")["doc"].apply(" ".join)
        vec = TfidfVectorizer(token_pattern=r"[a-z][a-z0-9]{1,}", stop_words=["cd", "sh", "echo", "cat", "url"])
        M = vec.fit_transform(joined.values)
        vocab = np.array(vec.get_feature_names_out())
        for i, c in enumerate(joined.index):
            names[int(c)] = " · ".join(vocab[np.argsort(-M[i].toarray()[0])[:4]])
    if -1 in set(labels):
        names[-1] = "шум (HDBSCAN noise)"
    return names


# --------------------------------------------------------------------------- A/B test
def ab_test(df: pd.DataFrame, run_id: str) -> list[dict]:
    a, b = df[df.ab_group == "A"], df[df.ab_group == "B"]
    rows = []
    for metric in ["duration_s", "n_commands"]:
        xa, xb = a[metric].astype(float), b[metric].astype(float)
        if len(xa) < 3 or len(xb) < 3:
            continue
        u, p = stats.mannwhitneyu(xb, xa, alternative="two-sided")
        rows.append({"metric": metric, "n_a": len(xa), "n_b": len(xb), "median_a": xa.median(), "median_b": xb.median(),
                     "mean_a": xa.mean(), "mean_b": xb.mean(), "statistic": float(u), "p_value": float(p),
                     "effect_size": float(2 * u / (len(xa) * len(xb)) - 1),  # rank-biserial r (B vs A)
                     "test": "Mann-Whitney U (two-sided)", "significant": bool(p < 0.05)})
    if len(a) and len(b):
        ca, cb = int(a.aborted_after_check.sum()), int(b.aborted_after_check.sum())
        odds, p = stats.fisher_exact([[cb, len(b) - cb], [ca, len(a) - ca]])
        u, p_mw = stats.mannwhitneyu(b.aborted_after_check.astype(float), a.aborted_after_check.astype(float))
        rows.append({"metric": "aborted_after_check_rate", "n_a": len(a), "n_b": len(b),
                     "median_a": ca / len(a), "median_b": cb / len(b), "mean_a": ca / len(a), "mean_b": cb / len(b),
                     "statistic": float(odds), "p_value": float(p), "effect_size": float(cb / len(b) - ca / len(a)),
                     "test": f"Fisher exact (odds ratio); Mann-Whitney p={p_mw:.4g}", "significant": bool(p < 0.05)})
    for r in rows:
        r["run_id"] = run_id
    return rows


# --------------------------------------------------------------------------- plots
def make_plots(df: pd.DataFrame, metrics: pd.DataFrame, ab: pd.DataFrame, conn) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    FIG.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(9, 7))
    for c, g in df.groupby("cluster"):
        ax.scatter(g.umap_x, g.umap_y, s=10, alpha=0.75, label=f"{c}: {g.cluster_name.iloc[0][:40]}",
                   c="lightgrey" if c == -1 else None)
    ax.set_title("UMAP: кластеры сессий атакующих")
    ax.legend(fontsize=7, loc="best", markerscale=2)
    fig.tight_layout(); fig.savefig(FIG / "umap_clusters.png", dpi=150); plt.close(fig)

    fig, axes = plt.subplots(1, 2, figsize=(11, 4))
    m = metrics.copy(); m["cfg"] = m.representation + "\n" + m.algorithm
    axes[0].bar(m.cfg, m.silhouette.fillna(0)); axes[0].set_title("Silhouette (выше — лучше)")
    axes[1].bar(m.cfg, m.davies_bouldin.fillna(0), color="tab:orange"); axes[1].set_title("Davies–Bouldin (ниже — лучше)")
    fig.tight_layout(); fig.savefig(FIG / "clustering_metrics.png", dpi=150); plt.close(fig)

    fig, axes = plt.subplots(1, 2, figsize=(11, 4))
    for ax, metric in zip(axes, ["duration_s", "n_commands"]):
        ax.boxplot([df[df.ab_group == "A"][metric], df[df.ab_group == "B"][metric]], showfliers=False)
        ax.set_xticks([1, 2], ["A: Cowrie", "B: Cowrie+LLM"])
        row = ab[ab.metric == metric]
        ax.set_title(f"{metric}  p={row.p_value.iloc[0]:.3g}" if len(row) else metric)
    fig.tight_layout(); fig.savefig(FIG / "ab_test.png", dpi=150); plt.close(fig)

    heat = read_df(conn, """SELECT c.cluster, c.cluster_name, a.technique_id, count(*) AS n
                            FROM attack_labels a JOIN session_clusters c USING (session)
                            GROUP BY 1,2,3""")
    if len(heat):
        pv = heat.pivot_table(index="technique_id", columns="cluster", values="n", fill_value=0)
        sizes = df.groupby("cluster").size()
        pv = pv / sizes.reindex(pv.columns).values  # share of sessions in cluster
        fig, ax = plt.subplots(figsize=(1.2 * pv.shape[1] + 4, 0.35 * pv.shape[0] + 2))
        im = ax.imshow(pv.values, cmap="Reds", aspect="auto", vmin=0, vmax=1)
        ax.set_xticks(range(pv.shape[1]), pv.columns); ax.set_yticks(range(pv.shape[0]), pv.index)
        ax.set_xlabel("кластер"); ax.set_title("Доля сессий кластера с техникой ATT&CK")
        fig.colorbar(im); fig.tight_layout(); fig.savefig(FIG / "attack_heatmap.png", dpi=150); plt.close(fig)


# --------------------------------------------------------------------------- main
def analyze(conn) -> dict:
    run_id = uuid.uuid4().hex[:8]
    df = load_sessions(conn)
    if len(df) < 20:
        raise RuntimeError(f"too few sessions for analysis: {len(df)}")
    docs = df["commands_norm"].fillna("").tolist()
    num = numeric_block(df)

    tfidf_z, _, _ = tfidf_repr(docs)
    sbert_z, sbert_raw = sbert_repr(docs)
    reps = {"tfidf": combine(tfidf_z, num), "sbert": combine(sbert_z, num)}

    results, labelings = [], {}
    for rname, X in reps.items():
        for aname, fn in (("kmeans", run_kmeans), ("hdbscan", run_hdbscan)):
            lab, params = fn(X)
            sc = score(X, lab)
            results.append({"run_id": run_id, "representation": rname, "algorithm": aname, **sc, "params": json.dumps(params)})
            labelings[(rname, aname)] = lab
            log.info("%-6s %-8s %s", rname, aname, sc)

    metrics = pd.DataFrame(results)
    # best: max noise-penalized silhouette = silhouette * (1 - noise_frac), so HDBSCAN cannot win
    # just by throwing hard points into noise (its silhouette is computed without noise)
    metrics["score_adj"] = metrics.silhouette.fillna(-1) * (1 - metrics.noise_frac)
    ok = metrics[(metrics.n_clusters >= 2) & (metrics.noise_frac <= 0.5)]
    best = (ok if len(ok) else metrics).sort_values("score_adj", ascending=False).iloc[0]
    metrics["is_best"] = (metrics.representation == best.representation) & (metrics.algorithm == best.algorithm)
    labels = labelings[(best.representation, best.algorithm)]
    X_best = reps[best.representation]

    import umap

    xy = umap.UMAP(n_components=2, n_neighbors=15, min_dist=0.1, random_state=RANDOM_STATE).fit_transform(X_best)
    names = name_clusters(docs, labels, sbert_raw if best.representation == "sbert" else X_best)
    df["cluster"], df["umap_x"], df["umap_y"] = labels, xy[:, 0], xy[:, 1]
    df["cluster_name"] = [names.get(int(c), f"cluster {c}") for c in labels]

    ab = pd.DataFrame(ab_test(df, run_id))

    with conn.cursor() as cur:
        cur.execute("DELETE FROM ml_metrics")
        cur.executemany(
            """INSERT INTO ml_metrics(run_id, representation, algorithm, n_clusters, noise_frac, silhouette, davies_bouldin, params, is_best)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            [(r.run_id, r.representation, r.algorithm, int(r.n_clusters), float(r.noise_frac),
              None if pd.isna(r.silhouette) else float(r.silhouette),
              None if pd.isna(r.davies_bouldin) else float(r.davies_bouldin), r.params, bool(r.is_best))
             for r in metrics.itertuples()])
        cur.execute("DELETE FROM session_clusters")
        cur.executemany(
            """INSERT INTO session_clusters(session, run_id, representation, algorithm, cluster, cluster_name, umap_x, umap_y)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
            [(r.session, run_id, best.representation, best.algorithm, int(r.cluster), r.cluster_name, float(r.umap_x), float(r.umap_y))
             for r in df.itertuples()])
        cur.execute("DELETE FROM ab_results")
        cols = ["run_id", "metric", "n_a", "n_b", "median_a", "median_b", "mean_a", "mean_b", "statistic", "p_value", "effect_size", "test", "significant"]
        cur.executemany(f"INSERT INTO ab_results({', '.join(cols)}) VALUES ({', '.join(['%s'] * len(cols))})",
                        [tuple(_py(r[c]) for c in cols) for r in ab.to_dict("records")])
    conn.commit()

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    metrics.to_csv(REPORTS_DIR / "clustering_metrics.csv", index=False)
    ab.to_csv(REPORTS_DIR / "ab_results.csv", index=False)
    clusters = (df.groupby(["cluster", "cluster_name"]).agg(sessions=("session", "count"),
                median_duration=("duration_s", "median"), median_commands=("n_commands", "median")).reset_index())
    clusters.to_csv(REPORTS_DIR / "clusters.csv", index=False)
    try:
        make_plots(df, metrics, ab, conn)
    except Exception:
        log.exception("plotting failed")
    summary = {"run_id": run_id, "n_sessions": len(df),
               "best": {"representation": best.representation, "algorithm": best.algorithm,
                        "n_clusters": int(best.n_clusters), "silhouette": float(best.silhouette)},
               "clusters": clusters.to_dict("records"), "ab": ab.to_dict("records")}
    (REPORTS_DIR / "ml_summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False, default=_py), encoding="utf-8")
    log.info("best: %s / %s, %d clusters", best.representation, best.algorithm, best.n_clusters)
    return summary


def _py(v):
    if isinstance(v, (np.integer,)):
        return int(v)
    if isinstance(v, (np.floating,)):
        return float(v)
    if isinstance(v, np.bool_):
        return bool(v)
    return v


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    ap = argparse.ArgumentParser()
    ap.add_argument("--all", action="store_true", help="also run ATT&CK labeling and its evaluation")
    ap.add_argument("--no-llm", action="store_true", help="ATT&CK labeling without LLM")
    args = ap.parse_args()
    conn = connect()
    ensure_schema(conn)
    if args.all:
        from mitre import evaluate, label_sessions

        label_sessions.run(conn, use_llm=False if args.no_llm else None)
    analyze(conn)
    if args.all:
        from common.config import DATA_DIR

        if (DATA_DIR / "labels" / "manual_labels.csv").exists():
            evaluate.evaluate(conn)
        else:
            log.warning("no data/labels/manual_labels.csv — run `python -m mitre.sample_for_labeling` and label it")


if __name__ == "__main__":
    os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
    main()
