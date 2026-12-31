-- Apply after 06-reprocess-provenance.sql, before installing the three-mode update.
-- Durable source-removal journal on the original accepted delivery row.
ALTER TABLE imap_delivery_state
 ADD COLUMN IF NOT EXISTS reprocess_removal_state ENUM('retained','removing','removed') NOT NULL DEFAULT 'retained',
 ADD COLUMN IF NOT EXISTS reprocess_removal_operation CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
 ADD COLUMN IF NOT EXISTS reprocess_removal_at DATETIME(6) NULL;
