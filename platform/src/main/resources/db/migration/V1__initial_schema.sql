-- V1__initial_schema.sql
-- Core IoT Sentinel relational schema with PostgreSQL JSONB columns for
-- flexible scan observations, findings evidence, AI traces and audit logs.

CREATE TABLE device (
    id                  BIGSERIAL PRIMARY KEY,
    mac                 VARCHAR(32),
    ip                  VARCHAR(45) NOT NULL,
    hostname            VARCHAR(255),
    vendor              VARCHAR(255),
    mac_randomized      BOOLEAN NOT NULL DEFAULT FALSE,
    device_type         VARCHAR(64) NOT NULL DEFAULT 'unknown',
    type_confidence     DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    os_guess            VARCHAR(128),
    first_seen          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    risk_score          INTEGER NOT NULL DEFAULT 0,
    risk_level          VARCHAR(16) NOT NULL DEFAULT 'low',
    status              VARCHAR(32) NOT NULL DEFAULT 'active',
    fingerprint_reasons JSONB NOT NULL DEFAULT '[]'::jsonb,
    software_hints      JSONB NOT NULL DEFAULT '[]'::jsonb
);

CREATE UNIQUE INDEX ux_device_mac ON device (mac) WHERE mac IS NOT NULL;
CREATE INDEX ix_device_ip ON device (ip);
CREATE INDEX ix_device_risk_score ON device (risk_score DESC);
CREATE INDEX ix_device_type ON device (device_type);

CREATE TABLE scan (
    id               BIGSERIAL PRIMARY KEY,
    external_scan_id VARCHAR(64) NOT NULL UNIQUE,
    started_at       TIMESTAMPTZ NOT NULL,
    finished_at      TIMESTAMPTZ NOT NULL,
    device_count     INTEGER NOT NULL DEFAULT 0,
    source_agent     VARCHAR(128) NOT NULL,
    allowed_subnet   VARCHAR(32) NOT NULL,
    demo_mode        BOOLEAN NOT NULL DEFAULT FALSE,
    warnings         JSONB NOT NULL DEFAULT '[]'::jsonb,
    ingested_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX ix_scan_finished_at ON scan (finished_at DESC);

CREATE TABLE observation (
    id          BIGSERIAL PRIMARY KEY,
    device_id   BIGINT NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    scan_id     BIGINT NOT NULL REFERENCES scan (id) ON DELETE CASCADE,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    open_ports  JSONB NOT NULL DEFAULT '[]'::jsonb,
    services    JSONB NOT NULL DEFAULT '[]'::jsonb,
    banners     JSONB NOT NULL DEFAULT '[]'::jsonb
);

CREATE INDEX ix_observation_device_time ON observation (device_id, observed_at DESC);
CREATE INDEX ix_observation_scan ON observation (scan_id);

CREATE TABLE finding (
    id             BIGSERIAL PRIMARY KEY,
    device_id      BIGINT NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    rule_id        VARCHAR(64) NOT NULL,
    type           VARCHAR(64) NOT NULL,
    severity       VARCHAR(16) NOT NULL,
    points         INTEGER NOT NULL DEFAULT 0,
    cve_id         VARCHAR(32),
    title          VARCHAR(200) NOT NULL,
    detail         TEXT NOT NULL,
    evidence       JSONB NOT NULL DEFAULT '{}'::jsonb,
    recommendation TEXT NOT NULL,
    created_by     VARCHAR(32) NOT NULL DEFAULT 'rule',
    status         VARCHAR(32) NOT NULL DEFAULT 'open',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX ix_finding_device ON finding (device_id);
CREATE INDEX ix_finding_severity_status ON finding (severity, status);

CREATE TABLE alert (
    id              BIGSERIAL PRIMARY KEY,
    device_id       BIGINT NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    kind            VARCHAR(32) NOT NULL,
    message         VARCHAR(512) NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    acknowledged    BOOLEAN NOT NULL DEFAULT FALSE,
    acknowledged_at TIMESTAMPTZ,
    acknowledged_by VARCHAR(128)
);

CREATE INDEX ix_alert_ack_created ON alert (acknowledged, created_at DESC);
CREATE INDEX ix_alert_device ON alert (device_id);

CREATE TABLE action (
    id           BIGSERIAL PRIMARY KEY,
    device_id    BIGINT NOT NULL REFERENCES device (id) ON DELETE CASCADE,
    kind         VARCHAR(32) NOT NULL,
    reason       TEXT NOT NULL,
    requested_by VARCHAR(128) NOT NULL,
    approved_by  VARCHAR(128),
    status       VARCHAR(32) NOT NULL DEFAULT 'pending',
    result       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX ix_action_device_status ON action (device_id, status);

CREATE TABLE agent_run (
    id          BIGSERIAL PRIMARY KEY,
    device_id   BIGINT REFERENCES device (id) ON DELETE SET NULL,
    started_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ,
    steps       INTEGER NOT NULL DEFAULT 0,
    tool_calls  JSONB NOT NULL DEFAULT '[]'::jsonb,
    tokens      INTEGER NOT NULL DEFAULT 0,
    outcome     VARCHAR(64) NOT NULL DEFAULT 'running'
);

CREATE INDEX ix_agent_run_started ON agent_run (started_at DESC);

CREATE TABLE audit_log (
    id      BIGSERIAL PRIMARY KEY,
    actor   VARCHAR(128) NOT NULL,
    event   VARCHAR(128) NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX ix_audit_log_at ON audit_log (at DESC);
