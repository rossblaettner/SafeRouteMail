-- MariaDB 11.4; additive migration. Existing encryption-recipient approvals remain separate.
CREATE TABLE IF NOT EXISTS admin_pgp_repositories (
 id SMALLINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
 repository_code VARCHAR(40) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
 display_name VARCHAR(100) NOT NULL,
 base_url VARCHAR(255) CHARACTER SET ascii NOT NULL,
 retrieval_method ENUM('vks_https','hkp_https') NOT NULL,
 lookup_methods VARCHAR(100) NOT NULL,
 trust_evidence VARCHAR(255) NOT NULL,
 enabled TINYINT(1) NOT NULL DEFAULT 1,
 created_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
INSERT IGNORE INTO admin_pgp_repositories(repository_code,display_name,base_url,retrieval_method,lookup_methods,trust_evidence) VALUES
('koo','keys.openpgp.org','https://keys.openpgp.org','vks_https','fingerprint,keyid,email','Published email UIDs are consent/verification evidence; not ownertrust.'),
('ubuntu','Ubuntu OpenPGP keyserver','https://keyserver.ubuntu.com','hkp_https','fingerprint,keyid','Public key distribution; no authoritative sender identity or ownertrust.');
CREATE TABLE IF NOT EXISTS admin_pgp_certificates (
 id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
 fingerprint VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 material_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 public_armor MEDIUMTEXT NOT NULL,
 key_metadata JSON NOT NULL,
 first_seen DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 last_seen DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 UNIQUE KEY uq_cert_version(fingerprint,material_sha256)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS admin_pgp_key_ids (
 certificate_id BIGINT UNSIGNED NOT NULL,
 key_id CHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 fingerprint VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 PRIMARY KEY(certificate_id,key_id,fingerprint), KEY ix_key_id(key_id),
 FOREIGN KEY(certificate_id) REFERENCES admin_pgp_certificates(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS admin_pgp_observations (
 id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
 certificate_id BIGINT UNSIGNED NOT NULL,
 observation_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
 source_type ENUM('imap','browser_decrypted','repository') NOT NULL,
 imap_mailbox_id INT NULL,
 imap_server_host VARCHAR(255) NULL, imap_username VARCHAR(320) NULL,
 source_folder VARBINARY(255) NULL, source_uidvalidity BIGINT UNSIGNED NULL, source_uid BIGINT UNSIGNED NULL,
 source_message_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
 message_id VARCHAR(998) NULL, message_from TEXT NULL, message_to TEXT NULL, message_cc TEXT NULL,
 header_date VARCHAR(255) NULL, header_date_utc DATETIME NULL,
 repository_id SMALLINT UNSIGNED NULL, lookup_kind VARCHAR(16) NULL, lookup_value VARCHAR(320) NULL,
 repository_evidence VARCHAR(255) NULL,
 observed_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 last_seen DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 KEY ix_observation_mailbox(imap_mailbox_id,source_uidvalidity,source_uid),
 FOREIGN KEY(certificate_id) REFERENCES admin_pgp_certificates(id),
 FOREIGN KEY(imap_mailbox_id) REFERENCES imap_mailboxes(id),
 FOREIGN KEY(repository_id) REFERENCES admin_pgp_repositories(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS admin_pgp_trust_decisions (
 fingerprint VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 sender_claim VARCHAR(320) COLLATE utf8mb4_bin NOT NULL,
 decision ENUM('trusted','use_untrusted','rejected') NOT NULL,
 decided_by VARCHAR(255) NOT NULL,
 decided_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
 PRIMARY KEY(fingerprint,sender_claim)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS admin_pgp_conversion_checks (
 id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
 conversion_token CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 imap_mailbox_id INT NOT NULL, source_folder VARBINARY(255) NOT NULL,
 source_uidvalidity BIGINT UNSIGNED NOT NULL, source_uid BIGINT UNSIGNED NOT NULL,
 source_message_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 sender_claim VARCHAR(320) NULL, header_date_utc DATETIME NULL,
 outcome ENUM('verified','unsigned','missing_signer','invalid','blocked','verify_only') NOT NULL,
 signature_metadata JSON NOT NULL,
 browser_assertion TINYINT(1) NOT NULL DEFAULT 1,
 operation_uuid CHAR(36) CHARACTER SET ascii NOT NULL,
 checked_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 KEY ix_check_token(conversion_token,checked_at), KEY ix_check_sender(imap_mailbox_id,sender_claim,header_date_utc),
 FOREIGN KEY(imap_mailbox_id) REFERENCES imap_mailboxes(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
-- Additive and safe on repeated installations; required for destination-specific retry history.
ALTER TABLE admin_pgp_conversion_checks ADD COLUMN IF NOT EXISTS destination_folder VARBINARY(255) NULL AFTER source_uid;
