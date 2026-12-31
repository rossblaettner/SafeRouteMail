<?php
declare(strict_types=1);
require_once __DIR__.'/admin-keys.php';
// Read-only catalog explorer. Values are bound parameters; no browser SQL fragments.
function acCursor(mixed $v): string {
    if(!is_string($v)||!preg_match('/\A(?:0|[1-9][0-9]{0,18})\z/D',$v)) akFail('ADMIN_CATALOG_CURSOR_INVALID');
    return $v;
}
function acList(PDO $p,array $b): array {
    $s=$b['search']??'';if(!is_string($s)||strlen($s)>320||preg_match('/[\x00-\x1f\x7f]/',$s))akFail('ADMIN_CATALOG_SEARCH_INVALID');
    $s=trim($s);$before=acCursor($b['before']??'0');
    $sql="SELECT c.id,c.fingerprint,c.material_sha256,c.key_metadata,c.first_seen,c.last_seen,
      (SELECT COUNT(*) FROM admin_pgp_observations o WHERE o.certificate_id=c.id) AS observations
      FROM admin_pgp_certificates c WHERE (?='0' OR c.id<CAST(? AS UNSIGNED))
      AND (?='' OR LOCATE(UPPER(?),c.fingerprint)>0 OR LOCATE(?,c.key_metadata)>0
      OR EXISTS(SELECT 1 FROM admin_pgp_key_ids k WHERE k.certificate_id=c.id AND LOCATE(UPPER(?),k.key_id)>0)
      OR EXISTS(SELECT 1 FROM admin_pgp_observations o WHERE o.certificate_id=c.id AND (LOCATE(?,COALESCE(o.message_from,''))>0 OR LOCATE(?,COALESCE(o.imap_username,''))>0 OR LOCATE(?,COALESCE(o.lookup_value,''))>0)))
      ORDER BY c.id DESC LIMIT 51";
    $rows=query($p,$sql,[$before,$before,$s,$s,$s,$s,$s,$s,$s])->fetchAll(PDO::FETCH_ASSOC);
    $more=count($rows)>50;if($more)array_pop($rows);
    foreach($rows as &$r){$r['id']=(string)$r['id'];$r['metadata']=json_decode($r['key_metadata'],true,32,JSON_THROW_ON_ERROR);unset($r['key_metadata']);}unset($r);
    return ['rows'=>$rows,'next'=>$more?(string)end($rows)['id']:null];
}
function acDetail(PDO $p,array $b): array {
    $id=acCursor($b['id']??null);if($id==='0')akFail('ADMIN_CATALOG_CURSOR_INVALID');$before=acCursor($b['before']??'0');
    $r=query($p,'SELECT * FROM admin_pgp_certificates WHERE id=?',[$id])->fetch(PDO::FETCH_ASSOC);if(!$r)akFail('ADMIN_KEY_NOT_FOUND');
    $r['id']=(string)$r['id'];$r['metadata']=json_decode($r['key_metadata'],true,32,JSON_THROW_ON_ERROR);unset($r['key_metadata']);
    $r['key_ids']=query($p,'SELECT key_id,fingerprint FROM admin_pgp_key_ids WHERE certificate_id=? ORDER BY key_id LIMIT 100',[$id])->fetchAll(PDO::FETCH_ASSOC);
    $r['decisions']=query($p,'SELECT sender_claim,decision,decided_by,decided_at FROM admin_pgp_trust_decisions WHERE fingerprint=? ORDER BY decided_at DESC LIMIT 100',[$r['fingerprint']])->fetchAll(PDO::FETCH_ASSOC);
    $obs=query($p,'SELECT o.*,r.display_name AS repository FROM admin_pgp_observations o LEFT JOIN admin_pgp_repositories r ON r.id=o.repository_id WHERE o.certificate_id=? AND (?=\'0\' OR o.id<CAST(? AS UNSIGNED)) ORDER BY o.id DESC LIMIT 21',[$id,$before,$before])->fetchAll(PDO::FETCH_ASSOC);
    $more=count($obs)>20;if($more)array_pop($obs);$r['next']=$more?(string)end($obs)['id']:null;$r['observations']=$obs;return $r;
}
function acUnresolved(PDO $p,array $b): array {
    $m=$b['mailbox']??'0';$m=acCursor($m);$before=acCursor($b['before']??'0');
    // Latest result per conversion token, excluding already resolved checks.
    $rows=query($p,"SELECT c.id,c.imap_mailbox_id,CONVERT(c.source_folder USING utf8mb4) AS source_folder,CONVERT(c.destination_folder USING utf8mb4) AS destination_folder,c.source_uidvalidity,c.source_uid,c.sender_claim,c.header_date_utc,c.outcome,c.signature_metadata,c.checked_at FROM admin_pgp_conversion_checks c WHERE (?='0' OR c.imap_mailbox_id=CAST(? AS UNSIGNED)) AND (?='0' OR c.id<CAST(? AS UNSIGNED)) AND c.outcome IN ('missing_signer','invalid','blocked') AND NOT EXISTS(SELECT 1 FROM admin_pgp_conversion_checks newer WHERE newer.conversion_token=c.conversion_token AND newer.id>c.id) ORDER BY c.id DESC LIMIT 101",[$m,$m,$before,$before])->fetchAll(PDO::FETCH_ASSOC);
    $more=count($rows)>100;if($more)array_pop($rows);foreach($rows as &$r){foreach(['id','source_uid','source_uidvalidity'] as $k)$r[$k]=(string)$r[$k];$r['metadata']=json_decode($r['signature_metadata'],true,32,JSON_THROW_ON_ERROR);unset($r['signature_metadata']);}unset($r);
    return ['rows'=>$rows,'next'=>$more?(string)end($rows)['id']:null];
}
