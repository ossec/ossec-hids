-- Idempotent migration: add composite index on location(server_id, name)
-- so ossec-dbd's __DBSelectLocation() lookup does not perform a full table scan
-- on every uncached location (ANT-2026-FEVHFLHS).

CREATE INDEX IF NOT EXISTS location_server_name ON location (server_id, name);
