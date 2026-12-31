-- MariaDB 11.4. Apply once after unified logging, including on fresh installations.
ALTER TABLE forwarder_log
 ADD COLUMN IF NOT EXISTS bulk_session CHAR(36) CHARACTER SET ascii COLLATE ascii_bin
 GENERATED ALWAYS AS (COALESCE(JSON_VALUE(detail,'$.reprocess_job'), JSON_VALUE(detail,'$.bulk_session'))) PERSISTENT,
 ADD INDEX IF NOT EXISTS ix_bulk_event (bulk_session,logged_at,id);
