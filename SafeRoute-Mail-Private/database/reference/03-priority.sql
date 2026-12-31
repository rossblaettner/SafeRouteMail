-- Run in phpMyAdmin with secure pipe disabled and no active workers.
-- Select your existing database in phpMyAdmin.
-- Existing rule authorization, idempotent if installed already.
ALTER TABLE forwarders ADD COLUMN IF NOT EXISTS allow_unencrypted_fallback
    TINYINT(1) NOT NULL DEFAULT 0 COMMENT 'Explicitly authorize operational PGP failure fallback for this forwarding rule';
-- One additional nullable field. No new message queue or log table.
-- NULL denotes legacy/administrative acceptance without priority attribution.
ALTER TABLE imap_delivery_state ADD COLUMN IF NOT EXISTS accepted_priority
    INT NULL DEFAULT NULL COMMENT 'ruleset.filter_order of group that durably used this accepted delivery';
