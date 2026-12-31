-- MariaDB 11.4 | additive migration, no core routing data deleted.
-- Back up first. DDL auto-commits. Verify existing column types/engines (00-preflight.sql).
-- Select your existing database in phpMyAdmin.
SET time_zone = '+00:00';
CREATE TABLE IF NOT EXISTS imap_servers (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
 hostname VARCHAR(253) NOT NULL, port SMALLINT UNSIGNED NOT NULL DEFAULT 993,
 encryption_type ENUM('implicit_tls','starttls') NOT NULL DEFAULT 'implicit_tls',
 timeout_seconds SMALLINT UNSIGNED NOT NULL DEFAULT 20,
 description TEXT NULL, is_enabled TINYINT(1) NOT NULL DEFAULT 0,
 created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
 UNIQUE KEY uq_imap_server (hostname,port,encryption_type)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
ALTER TABLE imap_servers
 ADD COLUMN IF NOT EXISTS tls_validation_policy ENUM('system_ca','system_ca_and_certificate_pin','system_ca_and_public_key_pin','custom_ca') NOT NULL DEFAULT 'system_ca',
 ADD COLUMN IF NOT EXISTS minimum_tls_version ENUM('1.2','1.3') NOT NULL DEFAULT '1.2',
 ADD COLUMN IF NOT EXISTS custom_ca_bundle_path VARCHAR(512) NULL,
 ADD COLUMN IF NOT EXISTS certificate_warning_days SMALLINT UNSIGNED NOT NULL DEFAULT 30,
 ADD COLUMN IF NOT EXISTS last_tls_verified_at DATETIME NULL;
CREATE TABLE IF NOT EXISTS imap_mailboxes (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
 email_address_id INT NOT NULL, imap_server_id INT NOT NULL,
 username VARCHAR(320) NOT NULL,
 authentication_type ENUM('password','oauth2','app_password') NOT NULL DEFAULT 'password',
 credential_reference VARCHAR(128) NULL,
 destination_folder VARCHAR(255) NOT NULL DEFAULT 'INBOX',
 description TEXT NULL, is_enabled TINYINT(1) NOT NULL DEFAULT 0,
 last_verified_at TIMESTAMP NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
 updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, expires_at TIMESTAMP NULL,
 UNIQUE KEY uq_imap_address (email_address_id),
 CONSTRAINT fk_imap_mail_email FOREIGN KEY(email_address_id) REFERENCES email_addresses(id) ON DELETE RESTRICT,
 CONSTRAINT fk_imap_mail_server FOREIGN KEY(imap_server_id) REFERENCES imap_servers(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
-- Existing credential_reference remains for migration; this release uses imap_password only.
ALTER TABLE imap_mailboxes
 ADD COLUMN IF NOT EXISTS imap_password BLOB NULL COMMENT 'Plaintext pending first use, then authenticated ciphertext envelope',
 ADD COLUMN IF NOT EXISTS password_encrypted_at DATETIME(6) NULL COMMENT 'UTC; NULL means pending encryption',
 ADD COLUMN IF NOT EXISTS password_encryption_key_id CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
 ADD COLUMN IF NOT EXISTS pgp_encryption_policy ENUM('disabled','optional','required') NOT NULL DEFAULT 'required',
 ADD COLUMN IF NOT EXISTS pgp_encryption_format ENUM('pgp_mime','encrypted_eml') NOT NULL DEFAULT 'pgp_mime',
 ADD COLUMN IF NOT EXISTS pgp_protect_original_headers TINYINT(1) NOT NULL DEFAULT 1,
 ADD COLUMN IF NOT EXISTS pgp_outer_subject VARCHAR(255) NOT NULL DEFAULT 'Encrypted message',
 ADD COLUMN IF NOT EXISTS pgp_sign_messages TINYINT(1) NOT NULL DEFAULT 0;
-- Binary null-safe comparison detects case changes, spaces, NULL transitions.
-- PHP performs two UPDATEs while holding SELECT ... FOR UPDATE in one transaction.
-- Timestamp-only UPDATE is permitted; restrict administrative writes accordingly.
DELIMITER $$
CREATE OR REPLACE TRIGGER trg_imap_password_insert BEFORE INSERT ON imap_mailboxes FOR EACH ROW
BEGIN
 SET NEW.password_encrypted_at = NULL;
 SET NEW.password_encryption_key_id = NULL;
END$$
CREATE OR REPLACE TRIGGER trg_imap_password_update BEFORE UPDATE ON imap_mailboxes FOR EACH ROW
BEGIN
 IF NOT (BINARY NEW.imap_password <=> BINARY OLD.imap_password) THEN
  SET NEW.password_encrypted_at = NULL;
  SET NEW.password_encryption_key_id = NULL;
 END IF;
END$$
DELIMITER ;
CREATE TABLE IF NOT EXISTS security_credentials (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
 credential_name VARCHAR(128) NOT NULL UNIQUE,
 credential_type ENUM('imap_password','imap_app_password','imap_oauth2','smtp_password','smtp_oauth2','pgp_private_key','pgp_private_key_passphrase','database_password','tls_client_private_key') NOT NULL,
 storage_type ENUM('protected_file','encrypted_database','external_vault','environment_variable') NOT NULL DEFAULT 'protected_file',
 secret_reference VARCHAR(512) NOT NULL, description TEXT NULL, is_enabled TINYINT(1) NOT NULL DEFAULT 0,
 created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
 last_verified_at DATETIME NULL, expires_at DATETIME NULL, revoked_at DATETIME NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
-- Optional inventory, not a second source of IMAP secrets. The row-local password is authoritative.
CREATE TABLE IF NOT EXISTS pgp_public_keys (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
 fingerprint VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
 key_version TINYINT UNSIGNED NOT NULL DEFAULT 4,
 key_id VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NULL,
 public_key_armored MEDIUMTEXT CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 key_material_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 primary_user_id TEXT NULL, public_key_algorithm VARCHAR(64) NULL, key_bits INT UNSIGNED NULL, elliptic_curve VARCHAR(64) NULL,
 key_created_at DATETIME NOT NULL, key_expires_at DATETIME NULL,
 is_revoked TINYINT(1) NOT NULL DEFAULT 0, revoked_at DATETIME NULL, is_disabled TINYINT(1) NOT NULL DEFAULT 0,
 verification_method ENUM('unverified','manual_fingerprint','trusted_signature','verified_directory','administrator_provisioned') NOT NULL DEFAULT 'unverified',
 verified_at DATETIME NULL, verified_by VARCHAR(128) NULL, imported_at DATETIME DEFAULT CURRENT_TIMESTAMP,
 last_refreshed_at DATETIME NULL, description TEXT NULL,
 KEY ix_pgp_expiry(key_expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS pgp_subkeys (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY, pgp_public_key_id INT NOT NULL,
 fingerprint VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
 key_id VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NULL, public_key_algorithm VARCHAR(64) NULL,
 key_bits INT UNSIGNED NULL, elliptic_curve VARCHAR(64) NULL,
 can_encrypt TINYINT(1) NOT NULL DEFAULT 0, can_sign TINYINT(1) NOT NULL DEFAULT 0,
 can_authenticate TINYINT(1) NOT NULL DEFAULT 0, can_certify TINYINT(1) NOT NULL DEFAULT 0,
 key_created_at DATETIME NOT NULL, key_expires_at DATETIME NULL, is_revoked TINYINT(1) NOT NULL DEFAULT 0,
 is_disabled TINYINT(1) NOT NULL DEFAULT 0, last_refreshed_at DATETIME NULL,
 CONSTRAINT fk_sf_pgp_sub_parent FOREIGN KEY(pgp_public_key_id) REFERENCES pgp_public_keys(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS imap_mailbox_pgp_keys (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY, imap_mailbox_id INT NOT NULL, pgp_public_key_id INT NOT NULL,
 key_role ENUM('recipient','recovery') NOT NULL DEFAULT 'recipient', is_preferred TINYINT(1) NOT NULL DEFAULT 0,
 is_enabled TINYINT(1) NOT NULL DEFAULT 0, approved_at DATETIME NULL, approved_by VARCHAR(128) NULL,
 effective_from DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, effective_until DATETIME NULL, revoked_at DATETIME NULL,
 created_at DATETIME DEFAULT CURRENT_TIMESTAMP, description TEXT NULL,
 UNIQUE KEY uq_sf_mail_key(imap_mailbox_id,pgp_public_key_id),
 CONSTRAINT fk_sf_mail_key_mail FOREIGN KEY(imap_mailbox_id) REFERENCES imap_mailboxes(id) ON DELETE RESTRICT,
 CONSTRAINT fk_sf_mail_key_pub FOREIGN KEY(pgp_public_key_id) REFERENCES pgp_public_keys(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS tls_certificates (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
 certificate_pem MEDIUMTEXT CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 certificate_fingerprint_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
 public_key_fingerprint_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 subject_dn TEXT NULL, issuer_dn TEXT NULL, serial_number VARCHAR(256) NULL, subject_alternative_names TEXT NULL,
 signature_algorithm VARCHAR(128) NULL, public_key_algorithm VARCHAR(64) NULL, public_key_bits INT UNSIGNED NULL,
 valid_from DATETIME NOT NULL, valid_until DATETIME NOT NULL, is_ca TINYINT(1) NULL,
 first_seen_at DATETIME DEFAULT CURRENT_TIMESTAMP, last_seen_at DATETIME DEFAULT CURRENT_TIMESTAMP,
 KEY ix_sf_tls_expiry(valid_until)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
CREATE TABLE IF NOT EXISTS imap_server_certificates (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY, imap_server_id INT NOT NULL, certificate_id INT NOT NULL,
 chain_fingerprint_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 chain_position SMALLINT UNSIGNED NOT NULL, certificate_role ENUM('leaf','intermediate','root','unknown') NOT NULL DEFAULT 'unknown',
 first_seen_at DATETIME DEFAULT CURRENT_TIMESTAMP, last_seen_at DATETIME DEFAULT CURRENT_TIMESTAMP,
 UNIQUE KEY uq_sf_chain(imap_server_id,chain_fingerprint_sha256,chain_position),
 CONSTRAINT fk_sf_chain_server FOREIGN KEY(imap_server_id) REFERENCES imap_servers(id) ON DELETE RESTRICT,
 CONSTRAINT fk_sf_chain_cert FOREIGN KEY(certificate_id) REFERENCES tls_certificates(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
-- Trust decisions are separate from observed chains. Runtime must not have write access here.
CREATE TABLE IF NOT EXISTS imap_tls_approved_pins (
 id INT NOT NULL AUTO_INCREMENT PRIMARY KEY, imap_server_id INT NOT NULL,
 pin_type ENUM('certificate','spki') NOT NULL,
 fingerprint_sha256 CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 approved_at DATETIME NOT NULL, approved_by VARCHAR(128) NOT NULL,
 effective_until DATETIME NULL, revoked_at DATETIME NULL,
 UNIQUE KEY uq_sf_pin(imap_server_id,pin_type,fingerprint_sha256),
 CONSTRAINT fk_sf_pin_server FOREIGN KEY(imap_server_id) REFERENCES imap_servers(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
-- Durable delivery state, NOT a log: never prune via diagnostic retention.
CREATE TABLE IF NOT EXISTS imap_delivery_state (
 id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
 delivery_token CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL UNIQUE,
 imap_mailbox_id INT NOT NULL, operation_uuid CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 state ENUM('pending','appending','accepted','uncertain') NOT NULL DEFAULT 'pending',
 outer_message_id VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 uidvalidity BIGINT UNSIGNED NULL, message_uid BIGINT UNSIGNED NULL,
 created_at DATETIME(6) DEFAULT CURRENT_TIMESTAMP(6), updated_at DATETIME(6) DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
 KEY ix_sf_state(state,updated_at), CONSTRAINT fk_sf_state_mail FOREIGN KEY(imap_mailbox_id) REFERENCES imap_mailboxes(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS forwarder_log (
 id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
 logged_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
 subsystem ENUM('runtime','routing','credential','pgp','tls','imap','email_delivery') NOT NULL,
 log_level ENUM('critical','error','warning','status','debug') NOT NULL,
 operation_uuid CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 imap_mailbox_id INT NULL, imap_server_id INT NULL,
 event_code VARCHAR(80) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 detail JSON NULL,
 legacy_id BIGINT UNSIGNED NULL,
 UNIQUE KEY uq_log_origin(subsystem,legacy_id),
 KEY ix_log_time(logged_at),
 KEY ix_log_mailbox(imap_mailbox_id,logged_at,id),
 KEY ix_log_operation(operation_uuid,logged_at),
 KEY ix_log_level(log_level,logged_at),
 CONSTRAINT fk_log_mail FOREIGN KEY(imap_mailbox_id) REFERENCES imap_mailboxes(id) ON DELETE RESTRICT,
 CONSTRAINT fk_log_server FOREIGN KEY(imap_server_id) REFERENCES imap_servers(id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE OR REPLACE SQL SECURITY INVOKER VIEW vw_imap_mailbox_pgp_encryption_keys AS
SELECT m.id AS imap_mailbox_id, k.id AS pgp_public_key_id, mk.key_role, mk.is_preferred,
 k.fingerprint,k.key_version,k.public_key_armored,k.key_material_sha256,k.key_expires_at,k.verified_at
FROM imap_mailboxes m JOIN imap_mailbox_pgp_keys mk ON mk.imap_mailbox_id=m.id
JOIN pgp_public_keys k ON k.id=mk.pgp_public_key_id
WHERE mk.is_enabled=1 AND mk.approved_at IS NOT NULL AND mk.revoked_at IS NULL
 AND mk.effective_from<=UTC_TIMESTAMP() AND (mk.effective_until IS NULL OR mk.effective_until>UTC_TIMESTAMP())
 AND k.is_revoked=0 AND k.revoked_at IS NULL AND k.is_disabled=0 AND k.verified_at IS NOT NULL
 AND k.verification_method<>'unverified' AND k.key_created_at<=UTC_TIMESTAMP()
 AND (k.key_expires_at IS NULL OR k.key_expires_at>UTC_TIMESTAMP());
CREATE OR REPLACE SQL SECURITY INVOKER VIEW vw_imap_secure_delivery_configuration AS
SELECT m.id AS imap_mailbox_id,e.email_address,m.email_address_id,m.imap_server_id,
 m.username,m.authentication_type,m.destination_folder,m.is_enabled AS mailbox_enabled,s.is_enabled AS server_enabled,
 m.last_verified_at,m.password_encrypted_at,m.password_encryption_key_id,
 CASE WHEN m.imap_password IS NULL OR OCTET_LENGTH(m.imap_password)=0 THEN 'MISSING'
 WHEN m.password_encrypted_at IS NULL THEN 'PENDING_ENCRYPTION' ELSE 'MARKED_ENCRYPTED' END AS password_status,
 m.pgp_encryption_policy,m.pgp_encryption_format,m.pgp_protect_original_headers,m.pgp_outer_subject,m.pgp_sign_messages,
 s.hostname,s.port,s.encryption_type,s.timeout_seconds,s.tls_validation_policy,s.minimum_tls_version,s.custom_ca_bundle_path,s.certificate_warning_days,
 m.expires_at,e.expires_at AS email_expires_at,e.domain_is_complete
FROM imap_mailboxes m JOIN imap_servers s ON s.id=m.imap_server_id
JOIN vw_email_addresses_full e ON e.email_address_id=m.email_address_id;
CREATE OR REPLACE SQL SECURITY INVOKER VIEW vw_imap_mailbox_encryption_status AS
SELECT c.imap_mailbox_id,c.email_address,c.password_status,c.mailbox_enabled,c.server_enabled,
 COUNT(CASE WHEN k.key_role='recipient' THEN 1 END) AS approved_recipient_key_count,
 CASE WHEN COUNT(CASE WHEN k.key_role='recipient' THEN 1 END)=0 THEN 'NO_APPROVED_RECIPIENT' ELSE 'KEY_CANDIDATES_AVAILABLE' END AS pgp_status
FROM vw_imap_secure_delivery_configuration c LEFT JOIN vw_imap_mailbox_pgp_encryption_keys k ON k.imap_mailbox_id=c.imap_mailbox_id
GROUP BY c.imap_mailbox_id,c.email_address,c.password_status,c.mailbox_enabled,c.server_enabled;
CREATE OR REPLACE SQL SECURITY INVOKER VIEW vw_imap_certificate_status AS
SELECT s.hostname,s.port,sc.imap_server_id,sc.chain_fingerprint_sha256,sc.chain_position,sc.certificate_role,
 c.certificate_fingerprint_sha256,c.public_key_fingerprint_sha256,c.subject_dn,c.issuer_dn,c.valid_from,c.valid_until,sc.last_seen_at,
 TIMESTAMPDIFF(DAY,UTC_TIMESTAMP(),c.valid_until) AS days_until_expiration
FROM imap_server_certificates sc JOIN tls_certificates c ON c.id=sc.certificate_id JOIN imap_servers s ON s.id=sc.imap_server_id;
