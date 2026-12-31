-- MariaDB 11.4+; stop mail delivery/admin work, back up first.
-- Legacy delivery records remain NULL. Never infer envelope from To/Cc.
ALTER TABLE imap_delivery_state
 ADD COLUMN IF NOT EXISTS reprocess_lineage CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
 ADD COLUMN IF NOT EXISTS reprocess_recipient VARCHAR(254) CHARACTER SET ascii COLLATE ascii_bin NULL,
 ADD COLUMN IF NOT EXISTS reprocess_physical CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
 ADD COLUMN IF NOT EXISTS reprocess_original_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
 ADD COLUMN IF NOT EXISTS reprocess_stored_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
 ADD INDEX IF NOT EXISTS ix_reprocess_source (reprocess_physical,uidvalidity,message_uid),
 ADD INDEX IF NOT EXISTS ix_reprocess_lineage (reprocess_lineage,state,reprocess_physical);
