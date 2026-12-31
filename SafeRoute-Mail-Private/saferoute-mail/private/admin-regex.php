<?php
declare(strict_types=1);
require_once __DIR__.'/common.php';
require_once __DIR__.'/regex-sql.php';
function adminDraftRuleValid(array $r): void {
    if(!is_int($r['priority']??null)||$r['priority']<-2147483648||$r['priority']>2147483647||
        !is_string($r['regex']??null)||strlen($r['regex'])<1||strlen($r['regex'])>8192||
        !in_array($r['comparison']??null,['matches','does not match'],true))
        throw new Fault('ADMIN_DRAFT_RULE_INVALID','routing');
}
// Read-only draft preview. Browser values are bound JSON; SQL uses the
// same collation, regex comparison and priority ordering as ingress.
function adminDraftPreview(PDO $p,array $rules,string $recipient): array {
    $recipient=validAddress($recipient);
    if(!array_is_list($rules)||count($rules)>10000)throw new Fault('ADMIN_DRAFT_RULE_LIMIT','routing');
    $drafts=[];
    foreach($rules as $i=>$r){
        if(!is_array($r)|| (array_key_exists('active',$r)&&!is_bool($r['active'])))throw new Fault('ADMIN_DRAFT_RULE_INVALID','routing');
        if(($r['active']??true)===false)continue;
        adminDraftRuleValid($r);
        if(!is_string($r['destination_label']??null))throw new Fault('ADMIN_DRAFT_RULE_INVALID','routing');
        $drafts[]=['draft_order'=>$i,'priority'=>$r['priority'],'regex'=>$r['regex'],
            'comparison'=>$r['comparison'],'destination'=>validAddress($r['destination_label'])];
    }
    if(!$drafts)return [];
    $match=sqlRegexMatch('r.recipient','d.pattern','d.comparison_type');
    $sql="WITH drafts AS (
      SELECT j.draft_order,j.priority,j.pattern,j.comparison_type,
        CONVERT(j.destination USING utf8mb4) COLLATE utf8mb4_unicode_ci AS destination
      FROM JSON_TABLE(?, '$[*]' COLUMNS(
        draft_order INT PATH '$.draft_order', priority INT PATH '$.priority',
        pattern VARCHAR(8192) PATH '$.regex', comparison_type VARCHAR(20) PATH '$.comparison',
        destination VARCHAR(254) PATH '$.destination'
      )) j
      ), evaluated AS (
        SELECT d.*, $match AS matched FROM drafts d
        CROSS JOIN (SELECT CONVERT(? USING utf8mb4) COLLATE utf8mb4_unicode_ci AS recipient) r
      ) SELECT e.draft_order,e.priority,e.destination,e.matched,m.imap_mailbox_id,m.destination_folder
      FROM evaluated e LEFT JOIN vw_imap_secure_delivery_configuration m
        ON CONVERT(m.email_address USING utf8mb4) COLLATE utf8mb4_unicode_ci=e.destination
      WHERE e.matched=1 ORDER BY e.priority,e.draft_order";
    $p->exec('SET SESSION max_statement_time=2');
    return query($p,$sql,[json_encode($drafts,JSON_THROW_ON_ERROR),$recipient])->fetchAll(PDO::FETCH_ASSOC);
}
