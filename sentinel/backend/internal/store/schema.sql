-- SENTINEL backend schema (idempotent). Data minimization: no IP addresses,
-- no message content in clear, no contact graph.
CREATE TABLE IF NOT EXISTS relay (
    tag      BYTEA       NOT NULL,
    sum      BYTEA       NOT NULL,
    frame    BYTEA       NOT NULL,
    expires  TIMESTAMPTZ NOT NULL,
    seq      BIGSERIAL,
    PRIMARY KEY (tag, sum)
);
CREATE INDEX IF NOT EXISTS relay_expires ON relay (expires);

CREATE TABLE IF NOT EXISTS accounts (
    id          TEXT PRIMARY KEY,
    public_key  BYTEA NOT NULL UNIQUE,
    kind        TEXT  NOT NULL CHECK (kind IN ('adult', 'minor')),
    parent_id   TEXT  REFERENCES accounts (id),
    created_day DATE  NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_blobs (
    account_id TEXT   NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    name       TEXT   NOT NULL,
    version    BIGINT NOT NULL,
    blob       BYTEA  NOT NULL,
    PRIMARY KEY (account_id, name)
);

CREATE TABLE IF NOT EXISTS alerts (
    country    TEXT        NOT NULL,
    source_key TEXT        NOT NULL,
    envelope   BYTEA       NOT NULL,
    expires    TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (country, source_key)
);

CREATE TABLE IF NOT EXISTS packs (
    country  TEXT   PRIMARY KEY,
    version  BIGINT NOT NULL,
    manifest BYTEA  NOT NULL
);

CREATE TABLE IF NOT EXISTS chunks (
    hash TEXT  PRIMARY KEY,
    data BYTEA NOT NULL
);

CREATE TABLE IF NOT EXISTS relay_claims (
    tag     BYTEA       PRIMARY KEY,
    pub     BYTEA       NOT NULL,
    expires TIMESTAMPTZ NOT NULL
);
