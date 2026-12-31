-- Existing seven-table installations only. Back up, pause writers and maintenance.
-- Run before enabling new code. Never rerun after retention or manual deletion.
SET SESSION time_zone='+00:00';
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

-- One atomic InnoDB insert. Preserve old IDs per subsystem without collisions.
INSERT INTO forwarder_log(subsystem,legacy_id,logged_at,log_level,operation_uuid,imap_mailbox_id,imap_server_id,event_code,detail)
SELECT 'runtime',s.id,s.logged_at,s.log_level,s.operation_uuid,s.imap_mailbox_id,s.imap_server_id,s.event_code,
 CASE WHEN s.details IS NULL OR JSON_TYPE(s.details)='NULL' OR (JSON_TYPE(s.details) IN ('ARRAY','OBJECT') AND JSON_LENGTH(s.details)=0) THEN NULL ELSE s.details END
FROM forwarder_runtime_log s LEFT JOIN forwarder_log t ON t.subsystem='runtime' AND t.legacy_id=s.id WHERE t.id IS NULL
UNION ALL
SELECT 'routing',s.id,s.logged_at,s.log_level,s.operation_uuid,s.imap_mailbox_id,s.imap_server_id,s.event_code,
 CASE WHEN s.details IS NULL OR JSON_TYPE(s.details)='NULL' OR (JSON_TYPE(s.details) IN ('ARRAY','OBJECT') AND JSON_LENGTH(s.details)=0) THEN NULL ELSE s.details END
FROM forwarder_routing_log s LEFT JOIN forwarder_log t ON t.subsystem='routing' AND t.legacy_id=s.id WHERE t.id IS NULL
UNION ALL
SELECT 'credential',s.id,s.logged_at,s.log_level,s.operation_uuid,s.imap_mailbox_id,s.imap_server_id,s.event_code,
 CASE WHEN s.details IS NULL OR JSON_TYPE(s.details)='NULL' OR (JSON_TYPE(s.details) IN ('ARRAY','OBJECT') AND JSON_LENGTH(s.details)=0) THEN NULL ELSE s.details END
FROM forwarder_credential_log s LEFT JOIN forwarder_log t ON t.subsystem='credential' AND t.legacy_id=s.id WHERE t.id IS NULL
UNION ALL
SELECT 'pgp',s.id,s.logged_at,s.log_level,s.operation_uuid,s.imap_mailbox_id,s.imap_server_id,s.event_code,
 CASE WHEN s.details IS NULL OR JSON_TYPE(s.details)='NULL' OR (JSON_TYPE(s.details) IN ('ARRAY','OBJECT') AND JSON_LENGTH(s.details)=0) THEN NULL ELSE s.details END
FROM forwarder_pgp_log s LEFT JOIN forwarder_log t ON t.subsystem='pgp' AND t.legacy_id=s.id WHERE t.id IS NULL
UNION ALL
SELECT 'tls',s.id,s.logged_at,s.log_level,s.operation_uuid,s.imap_mailbox_id,s.imap_server_id,s.event_code,
 CASE WHEN s.details IS NULL OR JSON_TYPE(s.details)='NULL' OR (JSON_TYPE(s.details) IN ('ARRAY','OBJECT') AND JSON_LENGTH(s.details)=0) THEN NULL ELSE s.details END
FROM forwarder_tls_log s LEFT JOIN forwarder_log t ON t.subsystem='tls' AND t.legacy_id=s.id WHERE t.id IS NULL
UNION ALL
SELECT 'imap',s.id,s.logged_at,s.log_level,s.operation_uuid,s.imap_mailbox_id,s.imap_server_id,s.event_code,
 CASE WHEN s.details IS NULL OR JSON_TYPE(s.details)='NULL' OR (JSON_TYPE(s.details) IN ('ARRAY','OBJECT') AND JSON_LENGTH(s.details)=0) THEN NULL ELSE s.details END
FROM forwarder_imap_log s LEFT JOIN forwarder_log t ON t.subsystem='imap' AND t.legacy_id=s.id WHERE t.id IS NULL
UNION ALL
SELECT 'email_delivery',s.id,s.logged_at,s.log_level,s.operation_uuid,s.imap_mailbox_id,s.imap_server_id,s.event_code,
 CASE WHEN s.details IS NULL OR JSON_TYPE(s.details)='NULL' OR (JSON_TYPE(s.details) IN ('ARRAY','OBJECT') AND JSON_LENGTH(s.details)=0) THEN NULL ELSE s.details END
FROM forwarder_email_delivery_log s LEFT JOIN forwarder_log t ON t.subsystem='email_delivery' AND t.legacy_id=s.id WHERE t.id IS NULL;

-- Require seven rows with missing_or_changed = 0 before cutover.
SELECT 'runtime' AS subsystem,COUNT(*) AS originals,COUNT(t.id) AS imported,COUNT(*)-COUNT(CASE WHEN t.logged_at=s.logged_at AND t.log_level=s.log_level AND t.operation_uuid=s.operation_uuid AND (t.imap_mailbox_id <=> s.imap_mailbox_id) AND (t.imap_server_id <=> s.imap_server_id) AND t.event_code=s.event_code AND (BINARY t.detail <=> BINARY (CASE WHEN s.details IS NULL OR JSON_TYPE(s.details)='NULL' OR (JSON_TYPE(s.details) IN ('ARRAY','OBJECT') AND JSON_LENGTH(s.details)=0) THEN NULL ELSE s.details END)) THEN 1 END) AS missing_or_changed
FROM forwarder_runtime_log s LEFT JOIN forwarder_log t ON t.subsystem='runtime' AND t.legacy_id=s.id
UNION ALL
SELECT 'routing' AS subsystem,COUNT(*) AS originals,COUNT(t.id) AS imported,COUNT(*)-COUNT(CASE WHEN t.logged_at=s.logged_at AND t.log_level=s.log_level AND t.operation_uuid=s.operation_uuid AND (t.imap_mailbox_id <=> s.imap_mailbox_id) AND (t.imap_server_id <=> s.imap_server_id) AND t.event_code=s.event_code AND (BINARY t.detail <=> BINARY (CASE WHEN s.details IS NULL OR JSON_TYPE(s.details)='NULL' OR (JSON_TYPE(s.details) IN ('ARRAY','OBJECT') AND JSON_LENGTH(s.details)=0) THEN NULL ELSE s.details END)) THEN 1 END) AS missing_or_changed
FROM forwarder_routing_log s LEFT JOIN forwarder_log t ON t.subsystem='routing' AND t.legacy_id=s.id
UNION ALL
SELECT 'credential' AS subsystem,COUNT(*) AS originals,COUNT(t.id) AS imported,COUNT(*)-COUNT(CASE WHEN t.logged_at=s.logged_at AND t.log_level=s.log_level AND t.operation_uuid=s.operation_uuid AND (t.imap_mailbox_id <=> s.imap_mailbox_id) AND (t.imap_server_id <=> s.imap_server_id) AND t.event_code=s.event_code AND (BINARY t.detail <=> BINARY (CASE WHEN s.details IS NULL OR JSON_TYPE(s.details)='NULL' OR (JSON_TYPE(s.details) IN ('ARRAY','OBJECT') AND JSON_LENGTH(s.details)=0) THEN NULL ELSE s.details END)) THEN 1 END) AS missing_or_changed
FROM forwarder_credential_log s LEFT JOIN forwarder_log t ON t.subsystem='credential' AND t.legacy_id=s.id
UNION ALL
SELECT 'pgp' AS subsystem,COUNT(*) AS originals,COUNT(t.id) AS imported,COUNT(*)-COUNT(CASE WHEN t.logged_at=s.logged_at AND t.log_level=s.log_level AND t.operation_uuid=s.operation_uuid AND (t.imap_mailbox_id <=> s.imap_mailbox_id) AND (t.imap_server_id <=> s.imap_server_id) AND t.event_code=s.event_code AND (BINARY t.detail <=> BINARY (CASE WHEN s.details IS NULL OR JSON_TYPE(s.details)='NULL' OR (JSON_TYPE(s.details) IN ('ARRAY','OBJECT') AND JSON_LENGTH(s.details)=0) THEN NULL ELSE s.details END)) THEN 1 END) AS missing_or_changed
FROM forwarder_pgp_log s LEFT JOIN forwarder_log t ON t.subsystem='pgp' AND t.legacy_id=s.id
UNION ALL
SELECT 'tls' AS subsystem,COUNT(*) AS originals,COUNT(t.id) AS imported,COUNT(*)-COUNT(CASE WHEN t.logged_at=s.logged_at AND t.log_level=s.log_level AND t.operation_uuid=s.operation_uuid AND (t.imap_mailbox_id <=> s.imap_mailbox_id) AND (t.imap_server_id <=> s.imap_server_id) AND t.event_code=s.event_code AND (BINARY t.detail <=> BINARY (CASE WHEN s.details IS NULL OR JSON_TYPE(s.details)='NULL' OR (JSON_TYPE(s.details) IN ('ARRAY','OBJECT') AND JSON_LENGTH(s.details)=0) THEN NULL ELSE s.details END)) THEN 1 END) AS missing_or_changed
FROM forwarder_tls_log s LEFT JOIN forwarder_log t ON t.subsystem='tls' AND t.legacy_id=s.id
UNION ALL
SELECT 'imap' AS subsystem,COUNT(*) AS originals,COUNT(t.id) AS imported,COUNT(*)-COUNT(CASE WHEN t.logged_at=s.logged_at AND t.log_level=s.log_level AND t.operation_uuid=s.operation_uuid AND (t.imap_mailbox_id <=> s.imap_mailbox_id) AND (t.imap_server_id <=> s.imap_server_id) AND t.event_code=s.event_code AND (BINARY t.detail <=> BINARY (CASE WHEN s.details IS NULL OR JSON_TYPE(s.details)='NULL' OR (JSON_TYPE(s.details) IN ('ARRAY','OBJECT') AND JSON_LENGTH(s.details)=0) THEN NULL ELSE s.details END)) THEN 1 END) AS missing_or_changed
FROM forwarder_imap_log s LEFT JOIN forwarder_log t ON t.subsystem='imap' AND t.legacy_id=s.id
UNION ALL
SELECT 'email_delivery' AS subsystem,COUNT(*) AS originals,COUNT(t.id) AS imported,COUNT(*)-COUNT(CASE WHEN t.logged_at=s.logged_at AND t.log_level=s.log_level AND t.operation_uuid=s.operation_uuid AND (t.imap_mailbox_id <=> s.imap_mailbox_id) AND (t.imap_server_id <=> s.imap_server_id) AND t.event_code=s.event_code AND (BINARY t.detail <=> BINARY (CASE WHEN s.details IS NULL OR JSON_TYPE(s.details)='NULL' OR (JSON_TYPE(s.details) IN ('ARRAY','OBJECT') AND JSON_LENGTH(s.details)=0) THEN NULL ELSE s.details END)) THEN 1 END) AS missing_or_changed
FROM forwarder_email_delivery_log s LEFT JOIN forwarder_log t ON t.subsystem='email_delivery' AND t.legacy_id=s.id;
