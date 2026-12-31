-- Separate from Exim delivery deduplication; do not prune automatically.
-- Run with admin conversion disabled and back up your database first.
CREATE TABLE IF NOT EXISTS admin_imap_conversion_state (
 conversion_token CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
 imap_mailbox_id INT NOT NULL,
 source_folder VARBINARY(255) NOT NULL,
 source_uidvalidity BIGINT UNSIGNED NOT NULL,
 source_uid BIGINT UNSIGNED NOT NULL,
 destination_folder VARBINARY(255) NOT NULL,
 conversion_mode ENUM('encrypt','decrypt') NOT NULL,
 state ENUM('pending','appending','uncertain','accepted_unverified','verified') NOT NULL DEFAULT 'pending',
 destination_uidvalidity BIGINT UNSIGNED NULL,
 destination_uid BIGINT UNSIGNED NULL,
 destination_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
 operation_uuid CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 updated_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
 INDEX ix_admin_conversion_mailbox (imap_mailbox_id,state),
 CONSTRAINT fk_admin_conversion_mailbox FOREIGN KEY (imap_mailbox_id) REFERENCES imap_mailboxes(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
