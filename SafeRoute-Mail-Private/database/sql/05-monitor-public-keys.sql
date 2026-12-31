-- Inspect repository connection methods and independently reported evidence.
SELECT repository_code,display_name,base_url,retrieval_method,lookup_methods,trust_evidence,enabled FROM admin_pgp_repositories ORDER BY id;
-- Metadata only, not public armor. Each certificate version remains separate.
SELECT c.id,c.fingerprint,c.material_sha256,JSON_VALUE(c.key_metadata,'$.created') AS key_created_epoch,
 JSON_VALUE(c.key_metadata,'$.expires') AS key_expires_epoch,JSON_VALUE(c.key_metadata,'$.revoked') AS revocation_observed,
 COUNT(o.id) AS observation_count,c.first_seen,c.last_seen
FROM admin_pgp_certificates c LEFT JOIN admin_pgp_observations o ON o.certificate_id=c.id
GROUP BY c.id,c.fingerprint,c.material_sha256,c.key_metadata,c.first_seen,c.last_seen ORDER BY c.last_seen DESC;
-- Key provenance with source headers, account, UID namespace, message hash and repository evidence.
SELECT c.fingerprint,c.material_sha256,o.source_type,o.imap_mailbox_id,o.imap_server_host,o.imap_username,
 o.source_folder,o.source_uidvalidity,o.source_uid,o.source_message_sha256,o.message_id,o.message_from,o.message_to,o.message_cc,
 o.header_date_utc,r.display_name AS repository,o.lookup_kind,o.lookup_value,o.repository_evidence,o.observed_at,o.last_seen
FROM admin_pgp_observations o JOIN admin_pgp_certificates c ON c.id=o.certificate_id
LEFT JOIN admin_pgp_repositories r ON r.id=o.repository_id ORDER BY o.observed_at DESC LIMIT 500;
-- Latest outcome per conversion, grouped by sender and packet IDs for targeted reprocessing.
WITH ranked AS (SELECT c.*,ROW_NUMBER() OVER(PARTITION BY conversion_token ORDER BY id DESC) AS rn FROM admin_pgp_conversion_checks c)
SELECT r.imap_mailbox_id,r.source_folder,r.source_uidvalidity,r.destination_folder,r.sender_claim,r.outcome,
 JSON_EXTRACT(r.signature_metadata,'$.signerIDs') AS signer_ids,
 JSON_EXTRACT(r.signature_metadata,'$.candidateFingerprints') AS candidate_fingerprints,
 JSON_EXTRACT(r.signature_metadata,'$.missingRecipientIDs') AS missing_recipient_ids,
 MIN(r.header_date_utc) AS earliest_header_date,MAX(r.header_date_utc) AS latest_header_date,COUNT(*) AS message_count,
 SUM(CASE WHEN s.state='verified' THEN 1 ELSE 0 END) AS existing_verified_storage_copies
FROM ranked r LEFT JOIN admin_imap_conversion_state s ON s.conversion_token=r.conversion_token
WHERE r.rn=1 AND r.outcome IN ('missing_signer','invalid','blocked')
GROUP BY r.imap_mailbox_id,r.source_folder,r.source_uidvalidity,r.destination_folder,r.sender_claim,r.outcome,signer_ids,candidate_fingerprints,missing_recipient_ids
ORDER BY r.imap_mailbox_id,r.sender_claim,earliest_header_date;
