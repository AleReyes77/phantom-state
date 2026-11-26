-- PHANTOM STATE schema for PostgreSQL.
--
-- The engine creates the same tables itself on start-up (SQLAlchemy
-- create_all), so this script is optional; it documents the schema and lets a
-- DBA provision it ahead of time. Every statement is idempotent.

CREATE TABLE IF NOT EXISTS models (
    id          VARCHAR(36)  PRIMARY KEY,
    name        VARCHAR(200) NOT NULL,
    source      TEXT         NOT NULL,             -- the YAML model as uploaded
    sha256      VARCHAR(64)  NOT NULL,
    summary     JSONB        NOT NULL DEFAULT '{}',  -- static summary (state space, rules, ...)
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_models_sha256 ON models (sha256);

CREATE TABLE IF NOT EXISTS scans (
    id           VARCHAR(36) PRIMARY KEY,
    model_id     VARCHAR(36) NOT NULL REFERENCES models (id) ON DELETE CASCADE,
    status       VARCHAR(16) NOT NULL DEFAULT 'queued',  -- queued | running | completed | failed
    options      JSONB       NOT NULL DEFAULT '{}',
    summary      JSONB,                                  -- counts by risk, verdict totals
    report       JSONB,                                  -- the full report (findings, traces, graph)
    error        TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at   TIMESTAMPTZ,
    finished_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS ix_scans_model_id ON scans (model_id);

CREATE TABLE IF NOT EXISTS findings (
    id          SERIAL       PRIMARY KEY,
    scan_id     VARCHAR(36)  NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    code        VARCHAR(16)  NOT NULL,       -- PS-001, PS-002, ...
    invariant   VARCHAR(200) NOT NULL,
    obligation  VARCHAR(500) NOT NULL,       -- e.g. no_unauthorized_disclosure[user=bob, resource=payroll]
    title       TEXT         NOT NULL,
    severity    VARCHAR(16)  NOT NULL,
    risk_score  DOUBLE PRECISION NOT NULL,
    risk_label  VARCHAR(16)  NOT NULL,
    depth       INTEGER      NOT NULL,       -- number of steps of the shortest attack
    engines     JSONB        NOT NULL DEFAULT '[]',
    trace       JSONB        NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS ix_findings_scan_id ON findings (scan_id);
CREATE INDEX IF NOT EXISTS ix_findings_invariant ON findings (invariant);
CREATE INDEX IF NOT EXISTS ix_findings_risk_label ON findings (risk_label);
CREATE INDEX IF NOT EXISTS ix_findings_scan_risk ON findings (scan_id, risk_score);

-- Example query: the riskiest phantom states across every scan of a model.
--   SELECT m.name, f.code, f.title, f.risk_score
--   FROM findings f JOIN scans s ON s.id = f.scan_id JOIN models m ON m.id = s.model_id
--   ORDER BY f.risk_score DESC LIMIT 20;
