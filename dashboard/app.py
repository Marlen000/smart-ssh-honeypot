"""Streamlit dashboard — 6 panels (ТЗ, раздел 8, макет):
row 1: attack sources map · top logins/passwords · sessions per day
row 2: UMAP cluster map · ATT&CK technique heatmap
row 3: A/B test results (LLM module effect)
IPs are never displayed (only countries / anonymized ids).

If PostgreSQL is unreachable (or DASHBOARD_OFFLINE=1), the same SQL runs through DuckDB on a local
snapshot (data/sessions_anonymized.parquet + data/dashboard_snapshot/) or on demo tables built on the fly,
so `streamlit run dashboard/app.py` works without any database."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import requests
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common.db import connect, read_df  # noqa: E402
from mitre.rules import TECHNIQUES  # noqa: E402

st.set_page_config(page_title="SSH Honeypot · db-backup-02", page_icon="🛡️", layout="wide")


def _port_open_or_raise(timeout: float = 1.5) -> None:
    """Fast TCP check so a missing DB switches to offline mode in ~1 s instead of driver timeouts."""
    import socket

    from psycopg.conninfo import conninfo_to_dict

    from common.config import database_url

    info = conninfo_to_dict(database_url())
    host, port = info.get("host") or "localhost", int(info.get("port") or 5432)
    with socket.create_connection((host, port), timeout=timeout):
        pass


@st.cache_resource(show_spinner="Подключение к данным…")
def get_source() -> dict:
    """PostgreSQL if reachable, otherwise an in-memory DuckDB over the offline snapshot."""
    if os.environ.get("DASHBOARD_OFFLINE", "").lower() not in ("1", "true", "yes"):
        try:
            _port_open_or_raise()
            return {"kind": "pg", "conn": connect(retries=int(os.environ.get("DASHBOARD_DB_RETRIES", "2")), delay=1, timeout=3)}
        except Exception as exc:  # DB not running -> offline mode
            reason = str(exc).splitlines()[0][:160]
    else:
        reason = "DASHBOARD_OFFLINE=1"
    import duckdb

    from dashboard.offline import load_tables

    tables, label = load_tables()
    con = duckdb.connect()
    for name, df in tables.items():
        con.register(name, df)
    return {"kind": "offline", "conn": con, "label": label, "reason": reason}


@st.cache_data(ttl=60)
def q(sql: str) -> pd.DataFrame:
    src = get_source()
    if src["kind"] == "offline":
        return src["conn"].execute(sql).df()
    conn = src["conn"]
    try:
        df = read_df(conn, sql)
        conn.commit()
        return df
    except Exception:
        conn.rollback()
        raise


def safe(sql: str) -> pd.DataFrame:
    try:
        return q(sql)
    except Exception as exc:
        st.warning(f"нет данных: {exc}")
        return pd.DataFrame()


st.title("🛡️ Умный SSH-honeypot · db-backup-02")
_src = get_source()
if _src["kind"] == "offline":
    st.info(f"Офлайн-режим: PostgreSQL недоступен ({_src['reason']}). Источник данных: {_src['label']}.", icon="💾")

kpi = safe("""SELECT count(*) AS sessions, count(*) FILTER (WHERE login_success) AS logins,
                     count(DISTINCT src_ip_anon) AS sources, count(DISTINCT country) AS countries,
                     coalesce(sum(n_commands),0) AS commands, coalesce(sum(n_downloads),0) AS downloads,
                     min(start_ts) AS first, max(start_ts) AS last FROM sessions""")
if kpi.empty or int(kpi.sessions[0]) == 0:
    st.info("В базе пока нет сессий. Парсер загружает логи Cowrie раз в PARSER_INTERVAL_SEC.")
    st.stop()
k = kpi.iloc[0]
cols = st.columns(6)
for c, (label, val) in zip(cols, [("Сессий", k.sessions), ("С успешным входом", k.logins), ("Источников", k.sources),
                                   ("Стран", k.countries), ("Команд", k.commands), ("Загрузок файлов", k.downloads)]):
    c.metric(label, f"{int(val):,}".replace(",", " "))
st.caption(f"Период: {pd.to_datetime(k['first']):%Y-%m-%d} — {pd.to_datetime(k['last']):%Y-%m-%d} (UTC)")

# ------------------------------------------------------------------ row 1
c1, c2, c3 = st.columns([1.4, 1, 1])
with c1:
    st.subheader("1 · Карта источников атак")
    geo = safe("""SELECT country, country_code, avg(lat) AS lat, avg(lon) AS lon, count(*) AS sessions
                  FROM sessions WHERE lat IS NOT NULL GROUP BY 1,2""")
    if len(geo):
        fig = px.scatter_geo(geo, lat="lat", lon="lon", size="sessions", hover_name="country", color="sessions",
                             color_continuous_scale="Reds", projection="natural earth", size_max=40)
        fig.update_layout(margin=dict(l=0, r=0, t=0, b=0), height=330, coloraxis_showscale=False)
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("Нет геоданных (нужна база GeoLite2).")
with c2:
    st.subheader("2 · Топ логинов и паролей")
    tab_l, tab_p, tab_pair = st.tabs(["Логины", "Пароли", "Пары"])
    for tab, col in ((tab_l, "username"), (tab_p, "password"), (tab_pair, "username || ' / ' || password")):
        with tab:
            d = safe(f"SELECT {col} AS value, count(*) AS n FROM auth_attempts GROUP BY 1 ORDER BY 2 DESC LIMIT 10")
            if len(d):
                fig = px.bar(d.iloc[::-1], x="n", y="value", orientation="h")
                fig.update_layout(margin=dict(l=0, r=0, t=0, b=0), height=290, yaxis_title=None, xaxis_title="попыток")
                st.plotly_chart(fig, use_container_width=True)
with c3:
    st.subheader("3 · Сессии по дням")
    daily = safe("""SELECT date_trunc('day', start_ts)::date AS day, count(*) FILTER (WHERE login_success) AS "со входом",
                           count(*) FILTER (WHERE NOT login_success) AS "только перебор"
                    FROM sessions GROUP BY 1 ORDER BY 1""")
    if len(daily):
        fig = px.bar(daily, x="day", y=["со входом", "только перебор"], barmode="stack")
        fig.update_layout(margin=dict(l=0, r=0, t=0, b=0), height=330, legend_title=None, xaxis_title=None, yaxis_title="сессий")
        st.plotly_chart(fig, use_container_width=True)

# ------------------------------------------------------------------ row 2
c4, c5 = st.columns([1.2, 1])
clusters = safe("""SELECT c.session, c.cluster, c.cluster_name, c.umap_x, c.umap_y, c.algorithm, c.representation,
                          s.n_commands, s.duration_s, s.ab_group, s.country
                   FROM session_clusters c JOIN sessions s USING (session)""")
with c4:
    st.subheader("4 · Карта кластеров (UMAP)")
    if len(clusters):
        clusters["кластер"] = clusters.cluster.astype(str) + ": " + clusters.cluster_name.str.slice(0, 45)
        fig = px.scatter(clusters, x="umap_x", y="umap_y", color="кластер", hover_data=["n_commands", "duration_s", "country"],
                         opacity=0.8)
        fig.update_traces(marker=dict(size=6))
        fig.update_layout(margin=dict(l=0, r=0, t=0, b=0), height=420, xaxis_title="UMAP-1", yaxis_title="UMAP-2",
                          legend=dict(font=dict(size=10)))
        st.plotly_chart(fig, use_container_width=True)
        m = safe("SELECT representation, algorithm, n_clusters, round(noise_frac::numeric,3) AS noise, round(silhouette::numeric,3) AS silhouette, round(davies_bouldin::numeric,3) AS davies_bouldin, is_best FROM ml_metrics ORDER BY silhouette DESC NULLS LAST")
        with st.expander("Сравнение алгоритмов кластеризации (silhouette ↑, Davies–Bouldin ↓)"):
            st.dataframe(m, hide_index=True, use_container_width=True)
    else:
        st.info("ML-анализ ещё не запускался (сервис ml).")
with c5:
    st.subheader("5 · Тепловая карта техник ATT&CK")
    heat = safe("""SELECT a.technique_id, coalesce(c.cluster::text, 'все') AS cluster, count(*) AS n
                   FROM attack_labels a LEFT JOIN session_clusters c USING (session) GROUP BY 1,2""")
    if len(heat):
        pv = heat.pivot_table(index="technique_id", columns="cluster", values="n", fill_value=0)
        if len(clusters):
            sizes = clusters.groupby(clusters.cluster.astype(str)).size()
            pv = pv[sorted((c for c in pv.columns if c in sizes.index), key=int)]
            pv = pv.div(sizes.reindex(pv.columns).values, axis=1)
        pv.index = [f"{t} {TECHNIQUES.get(t, '')[:32]}" for t in pv.index]
        fig = go.Figure(go.Heatmap(z=pv.values, x=[f"кл. {c}" for c in pv.columns], y=pv.index, colorscale="Reds",
                                   zmin=0, zmax=1, colorbar=dict(title="доля")))
        fig.update_layout(margin=dict(l=0, r=0, t=0, b=0), height=420, yaxis=dict(tickfont=dict(size=10)))
        st.plotly_chart(fig, use_container_width=True)
        ev = safe("SELECT metric, round(value::numeric,3) AS value FROM label_eval ORDER BY metric")
        if len(ev):
            with st.expander("Точность авторазметки на 100 сессиях (kappa, precision, recall)"):
                st.dataframe(ev, hide_index=True, use_container_width=True)
    else:
        st.info("Разметка ATT&CK ещё не выполнена.")

# ------------------------------------------------------------------ row 3
st.subheader("6 · A/B-эксперимент: Cowrie (A) против Cowrie + LLM (B)")
ab = safe("SELECT * FROM ab_results ORDER BY metric")
sess_ab = safe("SELECT ab_group, duration_s, n_commands, aborted_after_check FROM sessions WHERE login_success AND n_commands > 0")
c6, c7, c8 = st.columns([1, 1, 1.1])
if len(sess_ab):
    sess_ab["группа"] = sess_ab.ab_group.map({"A": "A: Cowrie", "B": "B: Cowrie+LLM"})
    for col, metric, title in ((c6, "duration_s", "Длительность сессии, с"), (c7, "n_commands", "Число команд")):
        with col:
            fig = px.box(sess_ab, x="группа", y=metric, color="группа", points=False, log_y=True,
                         category_orders={"группа": ["A: Cowrie", "B: Cowrie+LLM"]})
            row = ab[ab.metric == metric] if len(ab) else pd.DataFrame()
            sub = f" · p = {row.p_value.iloc[0]:.3g}" if len(row) else ""
            fig.update_layout(title=title + sub, margin=dict(l=0, r=0, t=40, b=0), height=320, showlegend=False, xaxis_title=None)
            st.plotly_chart(fig, use_container_width=True)
    with c8:
        rate = sess_ab.groupby("группа").aborted_after_check.mean().reset_index()
        fig = px.bar(rate, x="группа", y="aborted_after_check", color="группа", text_auto=".1%")
        row = ab[ab.metric == "aborted_after_check_rate"] if len(ab) else pd.DataFrame()
        sub = f" · p = {row.p_value.iloc[0]:.3g}" if len(row) else ""
        fig.update_layout(title="Доля прерванных после проверки" + sub, margin=dict(l=0, r=0, t=40, b=0), height=320,
                          showlegend=False, yaxis_tickformat=".0%", xaxis_title=None, yaxis_title=None)
        st.plotly_chart(fig, use_container_width=True)
if len(ab):
    show = ab[["metric", "n_a", "n_b", "median_a", "median_b", "p_value", "effect_size", "test", "significant"]].copy()
    show["p_value"] = show.p_value.map(lambda v: f"{v:.4g}")
    st.dataframe(show.round(3), hide_index=True, use_container_width=True)

# ------------------------------------------------------------------ LLM module status
with st.expander("LLM-модуль: задержка, кэш, защита"):
    lat = safe("""SELECT count(*) AS responses, percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms) AS p50_ms,
                         percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms) AS p95_ms,
                         avg((latency_ms <= 2000)::int) AS share_under_2s, avg(cached::int) AS cache_hit_rate,
                         avg(fallback::int) AS fallback_rate FROM llm_responses""")
    st.dataframe(lat.round(3), hide_index=True, use_container_width=True)
    try:
        live = requests.get(os.environ.get("LLM_RESPONDER_URL", "http://llm-responder:8000") + "/stats", timeout=2).json()
        st.json(live)
    except Exception:
        st.caption("llm-responder недоступен")
    demo = st.text_input("Проверить ответ LLM на незнакомую команду", "lscpu")
    if st.button("Отправить") and demo:
        try:
            r = requests.post(os.environ.get("LLM_RESPONDER_URL", "http://llm-responder:8000") + "/respond",
                              json={"session_id": "dashboard-demo", "command": demo}, timeout=5).json()
            st.code(r.get("output", ""), language="text")
            st.caption(f"latency {r.get('latency_ms')} ms · cached={r.get('cached')} · blocked={r.get('blocked')} · fallback={r.get('fallback')}")
        except Exception as exc:
            st.error(str(exc))
