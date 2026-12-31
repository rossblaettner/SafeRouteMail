-- Idempotent. Existing Quick Add installations already have this column.
-- Existing expiration semantics and scheduled expirations are preserved.
ALTER TABLE forwarders ADD COLUMN IF NOT EXISTS quick_changed_at DATETIME(6) NULL
 COMMENT 'UTC time of the last actual administrative activation state change';
