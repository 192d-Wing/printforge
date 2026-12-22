-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 PrintForge Contributors

-- Roles for local development and CI. Run as the database owner BEFORE the
-- migrations: migration 004 revokes privileges from printforge_app, so it
-- fails when that role does not exist.
--
-- printforge_app holds the application's privileges (see migration 015).
-- printforge_gateway is a login that inherits them. Real deployments create
-- their own login and grant it printforge_app.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'printforge_app') THEN
        CREATE ROLE printforge_app NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'printforge_gateway') THEN
        CREATE ROLE printforge_gateway LOGIN PASSWORD 'printforge-dev-only' IN ROLE printforge_app;
    END IF;
END
$$;
