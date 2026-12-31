-- Read-only MariaDB smoke test: same expression and ordering as adminDraftPreview.
-- No change to saved routes. Expected matches: exact priority 0, domain priority 999998.
SET @recipient='X-ROSS@INSPIREDBYROSS.COM';
WITH drafts AS (
 SELECT 0 AS draft_order,0 AS priority,CONVERT('(?i)^x-ross@inspiredbyross[.]com$' USING utf8mb4) COLLATE utf8mb4_unicode_ci AS pattern,'matches' AS comparison_type,'x-ross@inspiredbyross.com' AS destination
 UNION ALL SELECT 1,999998,CONVERT('(?i)^[^@]+@inspiredbyross[.]com$' USING utf8mb4) COLLATE utf8mb4_unicode_ci,'matches','__db_failover_x_ross__@inspiredbyross.com'
 UNION ALL SELECT 2,999999,CONVERT('^.*$' USING utf8mb4) COLLATE utf8mb4_unicode_ci,'does not match','no-match@example.invalid'
), evaluated AS (
 SELECT d.*,CASE WHEN d.comparison_type='matches' THEN r.recipient REGEXP d.pattern ELSE r.recipient NOT REGEXP d.pattern END AS matched
 FROM drafts d CROSS JOIN (SELECT CONVERT(LOWER(@recipient) USING utf8mb4) COLLATE utf8mb4_unicode_ci AS recipient) r
)
SELECT e.draft_order,e.priority,e.destination,e.matched,m.imap_mailbox_id,m.destination_folder
FROM evaluated e LEFT JOIN vw_imap_secure_delivery_configuration m ON CONVERT(m.email_address USING utf8mb4) COLLATE utf8mb4_unicode_ci=CONVERT(e.destination USING utf8mb4) COLLATE utf8mb4_unicode_ci
WHERE e.matched=1 ORDER BY e.priority,e.draft_order;
