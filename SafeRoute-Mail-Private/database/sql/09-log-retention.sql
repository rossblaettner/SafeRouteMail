-- Run once after unified logging, including on new installations.
-- Reapplying this file preserves the previous completion time.
CREATE TABLE IF NOT EXISTS forwarder_log_retention (
 id TINYINT UNSIGNED PRIMARY KEY CHECK (id=1),
 last_completed_at DATETIME(6) NULL
) ENGINE=InnoDB;
INSERT INTO forwarder_log_retention(id) VALUES (1)
 ON DUPLICATE KEY UPDATE id=1;
