-- MariaDB 11.4; requires email_forwarder_reporting_views.sql first.
-- Select the intended database in phpMyAdmin.
DROP VIEW IF EXISTS `vw_forwarder_delivery_routes`;
CREATE VIEW `vw_forwarder_delivery_routes` AS
SELECT
  f.id AS forwarder_id,
  f.id_email_address_from AS source_email_id,
  src.email_address AS source_email,
  src.domain_name AS source_domain,
  f.id_email_address_to AS destination_email_id,
  dst.email_address AS destination_email,
  dst.domain_name AS destination_domain,
  f.id_ruleset AS ruleset_id,
  rs.filter_id AS ruleset_filter_id,
  rs.filter_order AS ruleset_filter_order,
  rs.description AS ruleset_description,
  fl.id AS filter_id,
  fl.email_address_regex_match AS address_regex,
  fl.sort_order AS filter_sort_order,
  fl.description AS filter_description,
  r.id AS rule_id,
  r.comparison_type AS comparison_type,
  f.description AS description,
  f.created_at AS created_at,
  f.expires_at AS expires_at,
  f.forwarder_id_replaced_by AS forwarder_id_replaced_by,
  CASE WHEN f.forwarder_id_replaced_by IS NULL
       AND (f.expires_at IS NULL OR f.expires_at > CURRENT_TIMESTAMP)
       AND (src.expires_at IS NULL OR src.expires_at > CURRENT_TIMESTAMP)
       AND (dst.expires_at IS NULL OR dst.expires_at > CURRENT_TIMESTAMP)
       AND src.domain_is_complete = 1 AND dst.domain_is_complete = 1
       AND r.id IS NOT NULL
       THEN 1 ELSE 0 END AS is_deliverable
FROM forwarders f
JOIN vw_email_addresses_full src ON src.email_address_id = f.id_email_address_from
JOIN vw_email_addresses_full dst ON dst.email_address_id = f.id_email_address_to
JOIN ruleset rs ON rs.id = f.id_ruleset
JOIN filters fl ON fl.id = rs.filter_id
LEFT JOIN rules r ON r.filter_id = fl.id;
-- IMPORTANT: existing schema links ruleset -> filter, not ruleset -> rule.
-- Multiple rules for the same filter yield multiple rows; scripts require a single
-- unambiguous destination and evaluate all rows, in sort order.
-- SELECT * FROM vw_forwarder_delivery_routes WHERE is_deliverable = 1 ORDER BY ruleset_filter_order, filter_sort_order, forwarder_id, rule_id;
