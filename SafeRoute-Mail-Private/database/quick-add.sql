-- Run in the selected SafeRoute Mail database. Existing routes retain their current state.
ALTER TABLE forwarders ADD COLUMN IF NOT EXISTS quick_changed_at DATETIME(6) NULL COMMENT 'UTC time of the last actual administrative activation state change';
CREATE TABLE IF NOT EXISTS quick_extension_formats (
  digits_per_group TINYINT UNSIGNED PRIMARY KEY,
  suffix_pattern VARCHAR(100) CHARACTER SET ascii NOT NULL,
  CHECK (digits_per_group BETWEEN 1 AND 9)
) ENGINE=InnoDB;
INSERT INTO quick_extension_formats (digits_per_group,suffix_pattern)
VALUES (3,'^-[0-9]{3}-[0-9]{3}$'),(4,'^-[0-9]{4}-[0-9]{4}$')
ON DUPLICATE KEY UPDATE digits_per_group=VALUES(digits_per_group);

-- Index only the addresses already recorded in the unified log.
ALTER TABLE forwarder_log
 ADD COLUMN IF NOT EXISTS quick_recipient VARCHAR(254)
   GENERATED ALWAYS AS (LEFT(CASE
     WHEN event_code='DELIVERY_RESULT' THEN JSON_VALUE(detail,'$.ingress_recipient')
     WHEN event_code='ENVELOPE_RECEIVED' THEN JSON_VALUE(detail,'$.source')
     ELSE NULL END,254)) PERSISTENT,
 ADD INDEX IF NOT EXISTS ix_quick_recipient (quick_recipient,logged_at),
 ADD INDEX IF NOT EXISTS ix_quick_event_time (event_code,logged_at);
