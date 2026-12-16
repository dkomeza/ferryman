-- Ferryman initial schema. See DESIGN.md §7.

-- A GitHub App registered in Ferryman (DESIGN.md §2 "Identity").
CREATE TABLE identities (
    id                      INTEGER PRIMARY KEY,
    app_id                  INTEGER NOT NULL UNIQUE,
    slug                    TEXT    NOT NULL,
    name                    TEXT    NOT NULL,
    -- XChaCha20-Poly1305 ciphertext (nonce || ct) under FERRYMAN_MASTER_KEY.
    private_key_enc         BLOB,
    client_id               TEXT,
    client_secret_enc       BLOB,
    webhook_secret_enc      BLOB,
    created_at              INTEGER NOT NULL DEFAULT (unixepoch()),
    updated_at              INTEGER NOT NULL DEFAULT (unixepoch())
);

-- An identity installed on one account or org.
CREATE TABLE installations (
    id                      INTEGER PRIMARY KEY,
    identity_id             INTEGER NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    installation_id         INTEGER NOT NULL,
    account_login           TEXT    NOT NULL COLLATE NOCASE,
    account_type            TEXT    NOT NULL, -- 'User' | 'Organization'
    repository_selection    TEXT    NOT NULL DEFAULT 'all',
    suspended               INTEGER NOT NULL DEFAULT 0,
    refreshed_at            INTEGER NOT NULL DEFAULT (unixepoch()),
    UNIQUE (identity_id, installation_id),
    UNIQUE (identity_id, account_login)
);

-- One caller, normally one Claude Code cloud environment.
CREATE TABLE environments (
    id                      INTEGER PRIMARY KEY,
    name                    TEXT    NOT NULL UNIQUE,
    description             TEXT    NOT NULL DEFAULT '',
    identity_id             INTEGER REFERENCES identities(id) ON DELETE RESTRICT,
    preset                  TEXT    NOT NULL DEFAULT 'read-only', -- read-only | contributor | custom
    -- JSON object of capability toggles (read, issues, comments, pull_requests, reviews, approve, push).
    capabilities            TEXT    NOT NULL DEFAULT '{"read":true}',
    -- JSON object: {branches:[..], force_push, delete, tags, workflows}.
    git_rules               TEXT    NOT NULL DEFAULT '{"branches":["claude/*"],"force_push":false,"delete":false,"tags":false,"workflows":false}',
    max_body                INTEGER NOT NULL DEFAULT 262144,
    max_push                INTEGER NOT NULL DEFAULT 209715200,
    route_reads             INTEGER NOT NULL DEFAULT 0,
    frozen                  INTEGER NOT NULL DEFAULT 0,
    created_at              INTEGER NOT NULL DEFAULT (unixepoch()),
    updated_at              INTEGER NOT NULL DEFAULT (unixepoch())
);

-- `owner/repo` or `owner/*` patterns an environment may touch.
CREATE TABLE env_repos (
    id                      INTEGER PRIMARY KEY,
    environment_id          INTEGER NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    pattern                 TEXT    NOT NULL COLLATE NOCASE,
    UNIQUE (environment_id, pattern)
);

-- Ordered extra allow/deny rules. Deny wins.
CREATE TABLE env_rules (
    id                      INTEGER PRIMARY KEY,
    environment_id          INTEGER NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    position                INTEGER NOT NULL,
    effect                  TEXT    NOT NULL CHECK (effect IN ('allow', 'deny')),
    kind                    TEXT    NOT NULL CHECK (kind IN ('rest', 'graphql')),
    method                  TEXT,            -- REST only, NULL = any
    pattern                 TEXT    NOT NULL, -- path glob (REST) or mutation name (GraphQL)
    UNIQUE (environment_id, position)
);

-- Bearer keys. Only the SHA-256 hash is stored.
CREATE TABLE keys (
    id                      INTEGER PRIMARY KEY,
    environment_id          INTEGER NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
    prefix                  TEXT    NOT NULL UNIQUE,
    hash                    BLOB    NOT NULL,
    label                   TEXT    NOT NULL DEFAULT '',
    expires_at              INTEGER,
    revoked_at              INTEGER,
    last_used_at            INTEGER,
    created_at              INTEGER NOT NULL DEFAULT (unixepoch())
);

-- Dashboard users (v1: admins only).
CREATE TABLE users (
    id                      INTEGER PRIMARY KEY,
    github_id               INTEGER NOT NULL UNIQUE,
    login                   TEXT    NOT NULL,
    role                    TEXT    NOT NULL DEFAULT 'admin',
    created_at              INTEGER NOT NULL DEFAULT (unixepoch()),
    last_login_at           INTEGER
);

CREATE TABLE sessions (
    id_hash                 BLOB    PRIMARY KEY, -- SHA-256 of the cookie value
    user_id                 INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token              TEXT    NOT NULL,
    created_at              INTEGER NOT NULL DEFAULT (unixepoch()),
    expires_at              INTEGER NOT NULL
);

-- Metadata-only request log (no bodies, no tokens). Kept 90 days by default.
CREATE TABLE request_log (
    id                      INTEGER PRIMARY KEY,
    ts                      INTEGER NOT NULL, -- unix millis
    environment_id          INTEGER REFERENCES environments(id) ON DELETE SET NULL,
    key_prefix              TEXT,
    kind                    TEXT    NOT NULL, -- rest | graphql | git
    method                  TEXT    NOT NULL,
    path                    TEXT    NOT NULL,
    operation               TEXT,             -- GraphQL mutation names, comma separated
    repo                    TEXT,
    status                  INTEGER NOT NULL,
    decision                TEXT    NOT NULL, -- allow | deny | error
    rule                    TEXT,
    latency_ms              INTEGER NOT NULL,
    pushed_refs             TEXT,             -- JSON array
    client_ip               TEXT
);
CREATE INDEX request_log_ts ON request_log (ts);
CREATE INDEX request_log_env_ts ON request_log (environment_id, ts);

-- Rollups kept forever.
CREATE TABLE daily_stats (
    day                     TEXT    NOT NULL, -- YYYY-MM-DD (UTC)
    environment_id          INTEGER NOT NULL,
    kind                    TEXT    NOT NULL,
    requests                INTEGER NOT NULL DEFAULT 0,
    denied                  INTEGER NOT NULL DEFAULT 0,
    errors                  INTEGER NOT NULL DEFAULT 0,
    pushes                  INTEGER NOT NULL DEFAULT 0,
    latency_ms_sum          INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, environment_id, kind)
);

-- GraphQL node ID -> installation, for multi-installation routing.
CREATE TABLE node_cache (
    identity_id             INTEGER NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    node_id                 TEXT    NOT NULL,
    installation_id         INTEGER NOT NULL,
    resolved_at             INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (identity_id, node_id)
);
