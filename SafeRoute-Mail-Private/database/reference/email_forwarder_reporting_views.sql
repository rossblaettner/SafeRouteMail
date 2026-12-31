-- MariaDB 11.4 | Rebuild reporting views for normalized domain hierarchy.
-- Execute after importing the schema and forwarder data.
-- Select the intended database in phpMyAdmin.
SET NAMES utf8mb4;

-- Drop dependent views before their underlying views.
DROP VIEW IF EXISTS `vw_forwarders_by_destination`;
DROP VIEW IF EXISTS `vw_forwarders_by_source_domain`;
DROP VIEW IF EXISTS `vw_forwarders_status`;
DROP VIEW IF EXISTS `vw_forwarders_rules`;
DROP VIEW IF EXISTS `vw_cpanel_forwarders`;
DROP VIEW IF EXISTS `vw_forwarders_detail`;
DROP VIEW IF EXISTS `vw_email_addresses_full`;
DROP VIEW IF EXISTS `vw_domain_fqdns`;

-- Each domain row is a single DNS label; recursively walk upward to the TLD.
-- The depth cap protects against corrupt cycles. Cycles should also be checked
-- and repaired in source data; capped output is not a substitute for integrity.
CREATE VIEW `vw_domain_fqdns` AS
WITH RECURSIVE domain_walk AS (
    SELECT d.id AS leaf_id,
           d.id AS current_id,
           d.domain_id_parent AS next_parent_id,
           CAST(d.domain_name_or_tld AS CHAR(1024) CHARACTER SET utf8mb4) AS fqdn,
           0 AS depth
    FROM domains d
    UNION ALL
    SELECT w.leaf_id,
           p.id,
           p.domain_id_parent,
           CAST(CONCAT(w.fqdn, '.', p.domain_name_or_tld) AS CHAR(1024) CHARACTER SET utf8mb4),
           w.depth + 1
    FROM domain_walk w
    JOIN domains p ON p.id = w.next_parent_id
    WHERE w.depth < 31
)
SELECT w.leaf_id AS domain_id, w.fqdn AS domain_name,
       w.depth AS ancestor_depth,
       CASE WHEN w.next_parent_id IS NULL THEN 1 ELSE 0 END AS is_complete
FROM domain_walk w
WHERE w.next_parent_id IS NULL OR w.depth = 31;

CREATE VIEW `vw_email_addresses_full` AS
SELECT ea.id AS email_address_id,
       ea.user_portion AS local_part,
       ea.domain_id_at AS domain_id,
       dn.domain_name,
       CONCAT(ea.user_portion, '@', dn.domain_name) AS email_address,
       ea.created_at, ea.expires_at,
       dn.is_complete AS domain_is_complete
FROM email_addresses ea
JOIN vw_domain_fqdns dn ON dn.domain_id = ea.domain_id_at;

CREATE VIEW `vw_forwarders_detail` AS
SELECT f.id AS forwarder_id,
       f.id_email_address_from AS source_email_id,
       src.email_address AS source_email,
       src.local_part AS source_local_part,
       src.domain_id AS source_domain_id,
       src.domain_name AS source_domain,
       f.id_email_address_to AS destination_email_id,
       dst.email_address AS destination_email,
       dst.local_part AS destination_local_part,
       dst.domain_id AS destination_domain_id,
       dst.domain_name AS destination_domain,
       f.id_ruleset AS ruleset_id,
       rs.filter_id AS ruleset_filter_id,
       f.created_at, f.expires_at, f.forwarder_id_replaced_by,
       f.description,
       CASE
         WHEN f.forwarder_id_replaced_by IS NOT NULL THEN 'replaced'
         WHEN f.expires_at IS NOT NULL AND f.expires_at <= CURRENT_TIMESTAMP THEN 'expired'
         ELSE 'active'
       END AS forwarder_status
FROM forwarders f
JOIN vw_email_addresses_full src ON src.email_address_id = f.id_email_address_from
JOIN vw_email_addresses_full dst ON dst.email_address_id = f.id_email_address_to
LEFT JOIN ruleset rs ON rs.id = f.id_ruleset;

-- cPanel's first table has columns Email Address, Forward To, Actions.
-- Actions are UI controls (Trace/Delete), not persisted data; expose a label
-- instead of manufacturing live action links. The SELECT below determines order.
CREATE VIEW `vw_cpanel_forwarders` AS
SELECT source_email AS `Email Address`,
       destination_email AS `Forward To`,
       'Trace | Delete' AS `Actions`
FROM vw_forwarders_detail
WHERE forwarder_status = 'active';

CREATE VIEW `vw_forwarders_status` AS
SELECT forwarder_status, COUNT(*) AS forwarder_count,
       COUNT(DISTINCT source_email_id) AS distinct_sources,
       COUNT(DISTINCT destination_email_id) AS distinct_destinations
FROM vw_forwarders_detail
GROUP BY forwarder_status;

CREATE VIEW `vw_forwarders_by_source_domain` AS
SELECT source_domain_id, source_domain,
       COUNT(*) AS forwarder_count,
       COUNT(DISTINCT source_email_id) AS unique_source_addresses,
       COUNT(DISTINCT destination_email_id) AS unique_destination_addresses,
       SUM(forwarder_status = 'active') AS active_count,
       SUM(forwarder_status = 'expired') AS expired_count,
       SUM(forwarder_status = 'replaced') AS replaced_count
FROM vw_forwarders_detail
GROUP BY source_domain_id, source_domain;

CREATE VIEW `vw_forwarders_by_destination` AS
SELECT destination_email_id, destination_email, destination_domain,
       COUNT(*) AS forwarder_count,
       COUNT(DISTINCT source_domain_id) AS source_domain_count,
       SUM(forwarder_status = 'active') AS active_count
FROM vw_forwarders_detail
GROUP BY destination_email_id, destination_email, destination_domain;

-- A ruleset currently references filters directly, rather than a rule ID.
-- Joining rules by filter_id may yield multiple rows if multiple rules share
-- one filter; do not interpret this as a one-to-one ruleset/rule relation.
CREATE VIEW `vw_forwarders_rules` AS
SELECT d.forwarder_id, d.source_email, d.destination_email,
       d.ruleset_id, rs.filter_order, rs.description AS ruleset_description,
       fl.id AS filter_id, fl.email_address_regex_match,
       fl.description AS filter_description, fl.sort_order AS filter_sort_order,
       r.id AS rule_id, r.comparison_type,
       d.forwarder_status
FROM vw_forwarders_detail d
LEFT JOIN ruleset rs ON rs.id = d.ruleset_id
LEFT JOIN filters fl ON fl.id = rs.filter_id
LEFT JOIN rules r ON r.filter_id = fl.id;

-- EXAMPLE REPORTS (explicit ORDER BY is required; a VIEW does not guarantee row order):
-- cPanel-style alphabetical by Email Address, then Forward To:
SELECT `Email Address`, `Forward To`, `Actions`
FROM vw_cpanel_forwarders
ORDER BY `Email Address` COLLATE utf8mb4_unicode_ci ASC,
         `Forward To` COLLATE utf8mb4_unicode_ci ASC;

-- All forwarders, including expired/replaced, alphabetically:
-- SELECT * FROM vw_forwarders_detail ORDER BY source_email, destination_email, forwarder_id;
-- SELECT * FROM vw_forwarders_by_source_domain ORDER BY source_domain;
-- SELECT * FROM vw_forwarders_by_destination ORDER BY forwarder_count DESC, destination_email;
-- SELECT * FROM vw_forwarders_status ORDER BY forwarder_status;
-- SELECT * FROM vw_forwarders_rules ORDER BY source_email, destination_email, rule_id;
