-- Run once, with delivery stopped; DDL auto-commits.
ALTER TABLE imap_mailboxes
 ADD COLUMN pgp_expose_original_subject TINYINT(1) NOT NULL DEFAULT 0 CHECK (pgp_expose_original_subject IN (0,1)),
 ADD COLUMN pgp_encapsulate_original_eml TINYINT(1) NOT NULL DEFAULT 1 CHECK (pgp_encapsulate_original_eml IN (0,1)),
 ADD COLUMN pgp_preserve_original_from TINYINT(1) NOT NULL DEFAULT 0 CHECK (pgp_preserve_original_from IN (0,1)),
 ADD COLUMN pgp_preserve_original_to TINYINT(1) NOT NULL DEFAULT 0 CHECK (pgp_preserve_original_to IN (0,1)),
 ADD COLUMN pgp_preserve_original_cc TINYINT(1) NOT NULL DEFAULT 0 CHECK (pgp_preserve_original_cc IN (0,1)),
 ADD COLUMN pgp_preserve_original_reply_to TINYINT(1) NOT NULL DEFAULT 0 CHECK (pgp_preserve_original_reply_to IN (0,1)),
 ADD COLUMN pgp_preserve_original_date TINYINT(1) NOT NULL DEFAULT 0 CHECK (pgp_preserve_original_date IN (0,1));
CREATE OR REPLACE SQL SECURITY INVOKER VIEW vw_imap_secure_delivery_configuration AS
SELECT m.id AS imap_mailbox_id,e.email_address,m.email_address_id,m.imap_server_id,
 m.username,m.authentication_type,m.destination_folder,m.is_enabled AS mailbox_enabled,s.is_enabled AS server_enabled,
 m.last_verified_at,m.password_encrypted_at,m.password_encryption_key_id,
 CASE WHEN m.imap_password IS NULL OR OCTET_LENGTH(m.imap_password)=0 THEN 'MISSING'
 WHEN m.password_encrypted_at IS NULL THEN 'PENDING_ENCRYPTION' ELSE 'MARKED_ENCRYPTED' END AS password_status,
 m.pgp_encryption_policy,m.pgp_encryption_format,m.pgp_protect_original_headers,m.pgp_outer_subject,m.pgp_sign_messages,
 s.hostname,s.port,s.encryption_type,s.timeout_seconds,s.tls_validation_policy,s.minimum_tls_version,s.custom_ca_bundle_path,s.certificate_warning_days,
 m.pgp_expose_original_subject,m.pgp_encapsulate_original_eml,m.pgp_preserve_original_from,m.pgp_preserve_original_to,m.pgp_preserve_original_cc,m.pgp_preserve_original_reply_to,m.pgp_preserve_original_date,
 m.expires_at,e.expires_at AS email_expires_at,e.domain_is_complete
FROM imap_mailboxes m JOIN imap_servers s ON s.id=m.imap_server_id
JOIN vw_email_addresses_full e ON e.email_address_id=m.email_address_id;
