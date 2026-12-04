-- Smart SSH honeypot — PostgreSQL schema (idempotent; applied by docker-entrypoint and by the parser)

-- ---------- raw layer ----------
CREATE TABLE IF NOT EXISTS events (
    id          BIGSERIAL PRIMARY KEY,
    session     TEXT        NOT NULL,
    ts          TIMESTAMPTZ NOT NULL,
    eventid     TEXT        NOT NULL,
    src_ip      TEXT,
    data        JSONB       NOT NULL,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_events_dedup ON events (session, ts, eventid, md5(data::text));
CREATE INDEX IF NOT EXISTS ix_events_session ON events (session);

CREATE TABLE IF NOT EXISTS ingest_state (
    path       TEXT PRIMARY KEY,
    file_id    TEXT,
    offset_b   BIGINT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------- session layer ----------
CREATE TABLE IF NOT EXISTS sessions (
    session             TEXT PRIMARY KEY,
    src_ip              TEXT,             -- raw IP: never exported / shown
    src_ip_anon         TEXT,             -- HMAC-SHA256(salt, ip)[:16]
    country             TEXT,
    country_code        TEXT,
    city                TEXT,
    lat                 DOUBLE PRECISION,
    lon                 DOUBLE PRECISION,
    start_ts            TIMESTAMPTZ,
    end_ts              TIMESTAMPTZ,
    duration_s          DOUBLE PRECISION,
    client_version      TEXT,
    hassh               TEXT,
    login_success       BOOLEAN NOT NULL DEFAULT FALSE,
    username            TEXT,
    password            TEXT,
    n_login_attempts    INT NOT NULL DEFAULT 0,
    n_commands          INT NOT NULL DEFAULT 0,
    n_unique_commands   INT NOT NULL DEFAULT 0,
    n_unknown_commands  INT NOT NULL DEFAULT 0,
    n_llm_responses     INT NOT NULL DEFAULT 0,
    n_downloads         INT NOT NULL DEFAULT 0,
    ab_group            CHAR(1),
    aborted_after_check BOOLEAN NOT NULL DEFAULT FALSE,
    commands_norm       TEXT,              -- "cmd1 ; cmd2 ; ..." normalized
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_sessions_start ON sessions (start_ts);

CREATE TABLE IF NOT EXISTS auth_attempts (
    id       BIGSERIAL PRIMARY KEY,
    session  TEXT NOT NULL REFERENCES sessions(session) ON DELETE CASCADE,
    ts       TIMESTAMPTZ,
    username TEXT,
    password TEXT,
    success  BOOLEAN
);
CREATE INDEX IF NOT EXISTS ix_auth_session ON auth_attempts (session);

CREATE TABLE IF NOT EXISTS commands (
    id         BIGSERIAL PRIMARY KEY,
    session    TEXT NOT NULL REFERENCES sessions(session) ON DELETE CASCADE,
    ts         TIMESTAMPTZ,
    seq        INT,
    input      TEXT,        -- raw (private)
    input_norm TEXT,        -- normalized, safe to publish
    known      BOOLEAN,     -- FALSE = cowrie.command.failed (unknown to Cowrie)
    llm        BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS ix_commands_session ON commands (session);

CREATE TABLE IF NOT EXISTS downloads (
    id       BIGSERIAL PRIMARY KEY,
    session  TEXT NOT NULL REFERENCES sessions(session) ON DELETE CASCADE,
    ts       TIMESTAMPTZ,
    url_norm TEXT,
    shasum   TEXT,
    outfile  TEXT,
    kind     TEXT          -- download | upload
);
CREATE INDEX IF NOT EXISTS ix_downloads_session ON downloads (session);

CREATE TABLE IF NOT EXISTS llm_responses (
    id         BIGSERIAL PRIMARY KEY,
    session    TEXT NOT NULL REFERENCES sessions(session) ON DELETE CASCADE,
    ts         TIMESTAMPTZ,
    command    TEXT,
    latency_ms DOUBLE PRECISION,
    cached     BOOLEAN,
    blocked    BOOLEAN,
    fallback   BOOLEAN
);

CREATE TABLE IF NOT EXISTS quarantine (
    shasum      TEXT PRIMARY KEY,
    size_bytes  BIGINT,
    archived_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    archive     TEXT,
    vt_link     TEXT
);

-- ---------- ATT&CK layer ----------
CREATE TABLE IF NOT EXISTS attack_labels (
    session      TEXT NOT NULL REFERENCES sessions(session) ON DELETE CASCADE,
    technique_id TEXT NOT NULL,
    source       TEXT NOT NULL,     -- rule | llm | auth
    evidence     TEXT,
    PRIMARY KEY (session, technique_id)
);

CREATE TABLE IF NOT EXISTS command_llm_labels (
    command_norm TEXT PRIMARY KEY,
    techniques   TEXT,              -- "T1082;T1105" or ""
    labeled_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------- ML / experiment results ----------
CREATE TABLE IF NOT EXISTS ml_metrics (
    run_id          TEXT,
    representation  TEXT,           -- tfidf | sbert
    algorithm       TEXT,           -- kmeans | hdbscan
    n_clusters      INT,
    noise_frac      DOUBLE PRECISION,
    silhouette      DOUBLE PRECISION,
    davies_bouldin  DOUBLE PRECISION,
    params          TEXT,
    is_best         BOOLEAN,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS session_clusters (
    session        TEXT PRIMARY KEY REFERENCES sessions(session) ON DELETE CASCADE,
    run_id         TEXT,
    representation TEXT,
    algorithm      TEXT,
    cluster        INT,
    cluster_name   TEXT,
    umap_x         DOUBLE PRECISION,
    umap_y         DOUBLE PRECISION
);

CREATE TABLE IF NOT EXISTS ab_results (
    run_id        TEXT,
    metric        TEXT,
    n_a           INT,
    n_b           INT,
    median_a      DOUBLE PRECISION,
    median_b      DOUBLE PRECISION,
    mean_a        DOUBLE PRECISION,
    mean_b        DOUBLE PRECISION,
    statistic     DOUBLE PRECISION,
    p_value       DOUBLE PRECISION,
    effect_size   DOUBLE PRECISION,
    test          TEXT,
    significant   BOOLEAN,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS label_eval (
    run_id     TEXT,
    metric     TEXT,
    value      DOUBLE PRECISION,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
