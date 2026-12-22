-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 PrintForge Contributors

-- Migration 015: Privileges of the application role
--
-- Grants printforge_app what the API gateway uses and nothing more. Without
-- these grants the gateway could only run as the table owner, who is not bound
-- by the REVOKE in migration 004 and could therefore rewrite the audit trail.
--
-- The firmware, supply, policy and role-mapping tables are left out: nothing
-- in the gateway touches them. A service that needs them gets its own role.
--
-- NIST 800-53 Rev 5: AC-6 (Least Privilege), AU-9 (Protection of Audit Information)

BEGIN;

-- Append-only: no UPDATE, DELETE or TRUNCATE.
GRANT SELECT, INSERT ON audit_events TO printforge_app;

GRANT SELECT, INSERT, UPDATE ON jobs, quota_counters, reports TO printforge_app;

-- Accounts are created at login, which is not enabled yet.
GRANT SELECT, UPDATE ON users TO printforge_app;

GRANT SELECT ON job_costs, printers TO printforge_app;

-- Resolved alerts are deleted after their retention period.
GRANT SELECT, UPDATE, DELETE ON alerts TO printforge_app;

COMMIT;
