-- Select your existing database in phpMyAdmin.
SELECT VERSION(), @@session.time_zone;
SELECT TABLE_NAME,ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() ORDER BY TABLE_NAME;
SELECT TABLE_NAME,COLUMN_NAME,COLUMN_TYPE,IS_NULLABLE FROM information_schema.COLUMNS
 WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN ('email_addresses','imap_servers','imap_mailboxes','pgp_public_keys','pgp_subkeys','imap_mailbox_pgp_keys','tls_certificates','imap_server_certificates') ORDER BY TABLE_NAME,ORDINAL_POSITION;
SELECT TRIGGER_NAME,EVENT_MANIPULATION,ACTION_TIMING,ACTION_STATEMENT FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE();
SHOW CREATE TABLE email_addresses;
SHOW CREATE VIEW vw_forwarder_delivery_routes;
SHOW CREATE VIEW vw_email_addresses_full;
-- Expected: email_addresses.id and pre-existing parent IDs signed INT, InnoDB;
-- if MyISAM, unsigned, or incompatible schema, stop and reconcile before applying 01.
