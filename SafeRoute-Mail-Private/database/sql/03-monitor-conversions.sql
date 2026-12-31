SELECT imap_mailbox_id,source_folder,source_uidvalidity,source_uid,destination_folder,conversion_mode,state,destination_uidvalidity,destination_uid,operation_uuid,updated_at
FROM admin_imap_conversion_state ORDER BY updated_at DESC LIMIT 100;
-- Do not delete these records to force retries. Investigate uncertain/appending and accepted_unverified manually.
