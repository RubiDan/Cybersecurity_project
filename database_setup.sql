-- =============================================================
-- Comunication_LTD - Database Setup (PostgreSQL)
-- Creates two identical schemas:
--   comunication_vuln_db  -> used by the vulnerable application
--   comunication_sec_db   -> used by the secure application
-- Keeping them separate ensures that SQL injection attacks
-- performed on the vulnerable app cannot corrupt secure app data.
--
-- Run with psql (CREATE DATABASE and \c are psql-only features,
-- they cannot be executed through a generic SQL driver):
--   psql -U postgres -f database_setup.sql
-- =============================================================


-- =============================================================
-- VULNERABLE DATABASE
-- =============================================================

-- CREATE DATABASE cannot run inside a transaction and has no
-- IF NOT EXISTS clause in PostgreSQL, so existence is checked first.
SELECT 'CREATE DATABASE comunication_vuln_db ENCODING ''UTF8'''
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'comunication_vuln_db')
\gexec

\c comunication_vuln_db

-- Users: application accounts (employees / admins)
CREATE TABLE IF NOT EXISTS users (
    id                  SERIAL          PRIMARY KEY,
    username            VARCHAR(50)     NOT NULL UNIQUE,
    email               VARCHAR(100)    NOT NULL UNIQUE,
    password_hash       VARCHAR(64)     NOT NULL,   -- HMAC-SHA256 hex digest
    salt                VARCHAR(64)     NOT NULL,   -- unique random salt per user
    reset_token         VARCHAR(40)     NULL,       -- SHA-1 hex digest, NULL when not active
    reset_token_expiry  TIMESTAMP       NULL,       -- token is invalid after this timestamp
    failed_attempts     INT             NOT NULL DEFAULT 0,
    locked_until        TIMESTAMP       NULL,       -- account locked until this timestamp
    created_at          TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- PasswordHistory: last N hashed passwords per user
-- Each record keeps its own salt so reuse checks stay correct.
CREATE TABLE IF NOT EXISTS password_history (
    id              SERIAL      PRIMARY KEY,
    user_id         INT         NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    password_hash   VARCHAR(64) NOT NULL,
    salt            VARCHAR(64) NOT NULL,
    created_at      TIMESTAMP   NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Sectors: market segments Communication_LTD targets
CREATE TABLE IF NOT EXISTS sectors (
    id      SERIAL          PRIMARY KEY,
    name    VARCHAR(50)     NOT NULL UNIQUE
);

-- Packages: internet browsing plans marketed to customers
CREATE TABLE IF NOT EXISTS packages (
    id              SERIAL          PRIMARY KEY,
    name            VARCHAR(50)     NOT NULL UNIQUE,
    speed_mbps      INT             NOT NULL,
    price_monthly   NUMERIC(8,2)    NOT NULL
);

-- Customers: records managed by logged-in users
CREATE TABLE IF NOT EXISTS customers (
    id              SERIAL          PRIMARY KEY,
    first_name      VARCHAR(50)     NOT NULL,
    last_name       VARCHAR(50)     NOT NULL,
    id_number       VARCHAR(20)     NOT NULL,
    phone_number    VARCHAR(20)     NOT NULL,
    package_id      INT             NULL REFERENCES packages (id),
    sector_id       INT             NULL REFERENCES sectors (id),
    created_by      INT             NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    created_at      TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Idempotent column additions for existing deployments (no-op when columns already exist)
ALTER TABLE customers ADD COLUMN IF NOT EXISTS package_id INT REFERENCES packages (id);
ALTER TABLE customers ADD COLUMN IF NOT EXISTS sector_id  INT REFERENCES sectors  (id);

-- Reference data: seeded once, skipped on re-runs
INSERT INTO sectors (name) VALUES
    ('Residential'),
    ('Business'),
    ('Enterprise'),
    ('Government')
ON CONFLICT (name) DO NOTHING;

INSERT INTO packages (name, speed_mbps, price_monthly) VALUES
    ('Basic',    50,   29.99),
    ('Standard', 100,  49.99),
    ('Premium',  500,  79.99),
    ('Ultra',    1000, 99.99)
ON CONFLICT (name) DO NOTHING;


-- =============================================================
-- SECURE DATABASE
-- =============================================================

SELECT 'CREATE DATABASE comunication_sec_db ENCODING ''UTF8'''
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'comunication_sec_db')
\gexec

\c comunication_sec_db

CREATE TABLE IF NOT EXISTS users (
    id                  SERIAL          PRIMARY KEY,
    username            VARCHAR(50)     NOT NULL UNIQUE,
    email               VARCHAR(100)    NOT NULL UNIQUE,
    password_hash       VARCHAR(64)     NOT NULL,
    salt                VARCHAR(64)     NOT NULL,
    reset_token         VARCHAR(40)     NULL,
    reset_token_expiry  TIMESTAMP       NULL,
    failed_attempts     INT             NOT NULL DEFAULT 0,
    locked_until        TIMESTAMP       NULL,
    created_at          TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS password_history (
    id              SERIAL      PRIMARY KEY,
    user_id         INT         NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    password_hash   VARCHAR(64) NOT NULL,
    salt            VARCHAR(64) NOT NULL,
    created_at      TIMESTAMP   NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS sectors (
    id      SERIAL          PRIMARY KEY,
    name    VARCHAR(50)     NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS packages (
    id              SERIAL          PRIMARY KEY,
    name            VARCHAR(50)     NOT NULL UNIQUE,
    speed_mbps      INT             NOT NULL,
    price_monthly   NUMERIC(8,2)    NOT NULL
);

CREATE TABLE IF NOT EXISTS customers (
    id              SERIAL          PRIMARY KEY,
    first_name      VARCHAR(50)     NOT NULL,
    last_name       VARCHAR(50)     NOT NULL,
    id_number       VARCHAR(20)     NOT NULL,
    phone_number    VARCHAR(20)     NOT NULL,
    package_id      INT             NULL REFERENCES packages (id),
    sector_id       INT             NULL REFERENCES sectors  (id),
    created_by      INT             NOT NULL REFERENCES users (id) ON DELETE RESTRICT,
    created_at      TIMESTAMP       NOT NULL DEFAULT CURRENT_TIMESTAMP
);

ALTER TABLE customers ADD COLUMN IF NOT EXISTS package_id INT REFERENCES packages (id);
ALTER TABLE customers ADD COLUMN IF NOT EXISTS sector_id  INT REFERENCES sectors  (id);

INSERT INTO sectors (name) VALUES
    ('Residential'),
    ('Business'),
    ('Enterprise'),
    ('Government')
ON CONFLICT (name) DO NOTHING;

INSERT INTO packages (name, speed_mbps, price_monthly) VALUES
    ('Basic',    50,   29.99),
    ('Standard', 100,  49.99),
    ('Premium',  500,  79.99),
    ('Ultra',    1000, 99.99)
ON CONFLICT (name) DO NOTHING;
