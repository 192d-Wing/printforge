-- SPDX-License-Identifier: Apache-2.0
-- Copyright 2026 PrintForge Contributors

-- Test data for local development and the end-to-end tests. Never run this
-- against a real deployment.

-- Test users (matching Keycloak realm users)
INSERT INTO users (id, edipi, display_name, organization, site_id, roles_json, preferences_json, status, provisioning_source, created_at, updated_at)
VALUES
    (gen_random_uuid(), '1234567890', 'DOE.JOHN.Q.1234567890', 'Test Unit, Langley AFB', 'LANGLEY',
     '["User"]',
     '{"default_color_mode":"grayscale","default_duplex":true,"default_media_size":"letter"}',
     'Active', 'Jit', now(), now()),
    (gen_random_uuid(), '0987654321', 'SMITH.JANE.A.0987654321', 'Test Unit, Langley AFB', 'LANGLEY',
     '[{"SiteAdmin":"LANGLEY"}]',
     '{"default_color_mode":"grayscale","default_duplex":true,"default_media_size":"letter"}',
     'Active', 'Jit', now(), now()),
    (gen_random_uuid(), '1111111111', 'ADMIN.FLEET.X.1111111111', 'HQ, Pentagon', 'PENTAGON',
     '["FleetAdmin", "Auditor"]',
     '{"default_color_mode":"grayscale","default_duplex":true,"default_media_size":"letter"}',
     'Active', 'Jit', now(), now()),
    -- Holds every role. The end-to-end tests issue tokens that carry one each.
    (gen_random_uuid(), '0000000000', 'TEST.ALL.ROLES.0000000000', 'Test Unit, Langley AFB', 'LANGLEY',
     '["User", {"SiteAdmin":"LANGLEY"}, "FleetAdmin", "Auditor"]',
     '{"default_color_mode":"grayscale","default_duplex":true,"default_media_size":"letter"}',
     'Active', 'Jit', now(), now())
ON CONFLICT DO NOTHING;

-- Test printers
INSERT INTO printers (id, vendor, model, serial_number, ip_address,
    location_installation, location_building, location_floor, location_room,
    status, firmware_version, discovery_method)
VALUES
    ('PRN-0001', 'HP', 'LaserJet Enterprise M609', 'SN-HP-001',
     '10.0.1.42', 'LANGLEY', 'Building 100', '2', 'Room 201',
     'Online', '4.11.2.1', 'Manual'),
    ('PRN-0002', 'Xerox', 'VersaLink C405', 'SN-XRX-002',
     '10.0.1.43', 'LANGLEY', 'Building 100', '1', 'Room 105',
     'Online', '73.10.21', 'Manual')
ON CONFLICT DO NOTHING;

-- Test quota counters
INSERT INTO quota_counters (edipi, page_limit, pages_used, color_page_limit, color_pages_used,
    burst_pages_used, period_start, period_end)
VALUES
    ('1234567890', 500, 42, 50, 5, 0, date_trunc('month', now()), date_trunc('month', now()) + interval '1 month'),
    ('0987654321', 500, 100, 50, 20, 0, date_trunc('month', now()), date_trunc('month', now()) + interval '1 month')
ON CONFLICT DO NOTHING;
