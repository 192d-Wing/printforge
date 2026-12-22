-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 PrintForge Contributors

-- Migration 016: Sign-in through an identity provider
--
-- NIST 800-53 Rev 5: IA-8 (Identification and Authentication), AC-2 (Account
-- Management), AU-3 (Content of Audit Records)

BEGIN;

-- Sign-ins that wait for the identity provider's answer. A row is deleted when
-- it is used, so an answer works once, on whichever replica receives it.
CREATE TABLE IF NOT EXISTS login_flows (
    -- SHA-384 of the value in the browser's cookie.
    browser_hash       BYTEA       PRIMARY KEY CHECK (octet_length(browser_hash) = 48),
    state              TEXT        NOT NULL,
    nonce              TEXT        NOT NULL,
    pkce_verifier      TEXT        NOT NULL,
    -- NIST AC-8: when the user accepted the notice and consent banner.
    banner_accepted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at         TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_login_flows_expires_at ON login_flows (expires_at);

GRANT SELECT, INSERT, DELETE ON login_flows TO printforge_app;

-- The first sign-in creates the account.
GRANT INSERT ON users TO printforge_app;

-- A sign-in can fail before the user is known. Every other event still needs
-- an actor.
ALTER TABLE audit_events ALTER COLUMN actor_edipi DROP NOT NULL;
ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS audit_events_actor_known;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_actor_known
    CHECK (actor_edipi IS NOT NULL OR action = 'AuthFailure');

ALTER TABLE audit_events_archive ALTER COLUMN actor_edipi DROP NOT NULL;
ALTER TABLE audit_events_archive DROP CONSTRAINT IF EXISTS audit_events_archive_actor_known;
ALTER TABLE audit_events_archive ADD CONSTRAINT audit_events_archive_actor_known
    CHECK (actor_edipi IS NOT NULL OR action = 'AuthFailure');

COMMIT;
