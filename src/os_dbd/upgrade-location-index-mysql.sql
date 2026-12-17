-- Idempotent migration: add composite index on location(server_id, name)
-- so ossec-dbd's __DBSelectLocation() lookup does not perform a full table scan
-- on every uncached location (ANT-2026-FEVHFLHS).

SET @idx_exists := (
    SELECT COUNT(1)
    FROM information_schema.statistics
    WHERE table_schema = DATABASE()
      AND table_name = 'location'
      AND index_name = 'location_server_name'
);

SET @sql := IF(
    @idx_exists = 0,
    'ALTER TABLE location ADD INDEX location_server_name (server_id, name)',
    'SELECT 1'
);

PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;
