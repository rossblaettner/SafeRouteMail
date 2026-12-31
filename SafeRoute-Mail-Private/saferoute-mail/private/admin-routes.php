<?php
declare(strict_types=1);
require_once __DIR__.'/route-state.php';
require_once __DIR__.'/admin-regex.php';

function adminRouteRevision(array $r): string {
    return hash('sha256',json_encode(array_map(fn($k)=>isset($r[$k])?(string)$r[$k]:null,[
        'forwarder_id','source_email_id','ruleset_id','filter_id','rule_id','ruleset_filter_order',
        'filter_sort_order','address_regex','comparison_type','destination_email_id',
        'allow_unencrypted_fallback','expires_at','quick_changed_at','forwarder_id_replaced_by','enabled'
    ]),JSON_THROW_ON_ERROR));
}
function adminRouteInventory(PDO $p,array $mailboxIds): array {
    $rows=query($p,'SELECT v.forwarder_id,v.source_email_id,v.ruleset_id,v.filter_id,v.rule_id,v.ruleset_filter_order,
        v.filter_sort_order,v.address_regex,v.comparison_type,v.destination_email_id,v.destination_email,
        v.expires_at,v.forwarder_id_replaced_by,f.quick_changed_at,f.allow_unencrypted_fallback,'.routeActiveSql('v.expires_at').' AS enabled
        FROM vw_forwarder_delivery_routes v JOIN forwarders f ON f.id=v.forwarder_id
        WHERE v.forwarder_id_replaced_by IS NULL
        ORDER BY v.ruleset_filter_order,COALESCE(v.filter_sort_order,0),v.forwarder_id,v.rule_id LIMIT 10001')->fetchAll(PDO::FETCH_ASSOC);
    if(count($rows)>10000)throw new Fault('ROUTE_SCAN_LIMIT','routing');
    $routes=[];
    foreach($rows as $r){
        $id=(int)$r['forwarder_id'];
        // One editable row per forwarding relationship. Ambiguous legacy configurations
        // must be repaired before they can participate in normal form edits.
        if(isset($routes[$id])){$routes[$id]['locked']=true;continue;}
        $routes[$id]=['id'=>$id,'priority'=>(int)$r['ruleset_filter_order'],'regex'=>$r['address_regex'],
            'comparison'=>$r['comparison_type'],'destination'=>$mailboxIds[(int)$r['destination_email_id']]??0,
            'destination_label'=>$r['destination_email'],'fallback'=>(bool)$r['allow_unencrypted_fallback'],
            'active'=>(bool)$r['enabled'],'expires_at'=>$r['expires_at'],'quick_changed_at'=>$r['quick_changed_at'],
            'revision'=>adminRouteRevision($r),'locked'=>$r['rule_id']===null];
    }
    return array_values($routes);
}
function adminRouteLocked(PDO $p,int $id): array {
    $rows=query($p,'SELECT f.id AS forwarder_id,f.id_email_address_from AS source_email_id,f.id_ruleset AS ruleset_id,fl.id AS filter_id,r.id AS rule_id,
        rs.filter_order AS ruleset_filter_order,fl.sort_order AS filter_sort_order,fl.email_address_regex_match AS address_regex,
        r.comparison_type,f.id_email_address_to AS destination_email_id,f.allow_unencrypted_fallback,
        f.expires_at,f.quick_changed_at,f.forwarder_id_replaced_by,'.routeActiveSql('f.expires_at').' AS enabled
        FROM forwarders f JOIN ruleset rs ON rs.id=f.id_ruleset JOIN filters fl ON fl.id=rs.filter_id
        LEFT JOIN rules r ON r.filter_id=fl.id WHERE f.id=? FOR UPDATE',[$id])->fetchAll(PDO::FETCH_ASSOC);
    if(count($rows)!==1||$rows[0]['rule_id']===null||$rows[0]['forwarder_id_replaced_by']!==null)
        throw new Fault('ADMIN_ROUTE_UNAVAILABLE','routing');
    return $rows[0];
}
function adminRouteSave(PDO $p,array $edits,?array $folder): array {
    if(!array_is_list($edits)||count($edits)>10000)throw new Fault('ADMIN_DRAFT_RULE_LIMIT','routing');
    $seen=[];foreach($edits as $r){
        if(!is_array($r)||!is_int($r['id']??null)||$r['id']<=0||isset($seen[$r['id']])||
           !is_string($r['revision']??null)||!is_bool($r['active']??null)||!is_bool($r['fallback']??null)||
           !is_int($r['destination']??null)||$r['destination']<0)throw new Fault('ADMIN_DRAFT_RULE_INVALID','routing');
        $seen[$r['id']]=true;adminDraftRuleValid($r);
    }
    usort($edits,fn($a,$b)=>$a['id']<=>$b['id']);
    $p->exec('SET SESSION max_statement_time=2');
    $p->beginTransaction();
    try {
        // Lock relationships before modifying shared rulesets; same row lock as Quick Add.
        foreach($edits as $r)query($p,'SELECT id FROM forwarders WHERE id=? FOR UPDATE',[$r['id']])->fetchColumn();
        // Validate the entire batch against the original snapshot before changing it.
        $original=[];
        foreach($edits as $r){
            $old=adminRouteLocked($p,$r['id']);
            if(!hash_equals(adminRouteRevision($old),$r['revision']))throw new Fault('ADMIN_ROUTE_STALE','routing');
            $original[$r['id']]=$old;
        }
        foreach($edits as $r){
            $old=$original[$r['id']];$id=$r['id'];
            $patternChanged=$old['address_regex']!==$r['regex']||$old['comparison_type']!==$r['comparison'];
            $priorityChanged=(int)$old['ruleset_filter_order']!==$r['priority'];
            if($patternChanged||($r['active']&&!(bool)$old['enabled'])) {
                // Validate even when the test recipient would not match. Same SQL predicate as ingress.
                $match=sqlRegexMatch('c.recipient','c.pattern','c.comparison_type');
                query($p,"SELECT $match FROM (SELECT ? AS recipient,? AS pattern,? AS comparison_type) c",
                    ['preview@example.invalid',$r['regex'],$r['comparison']])->fetchColumn();
            }
            $rs=(int)$old['ruleset_id'];$filter=(int)$old['filter_id'];
            if($patternChanged||$priorityChanged) {
                // Copy-on-write for shared rulesets and filters. Never edit other routes indirectly.
                if((int)query($p,'SELECT COUNT(*) FROM forwarders WHERE id_ruleset=?',[$rs])->fetchColumn()>1){
                    query($p,'INSERT INTO ruleset(filter_id,filter_order,description) SELECT filter_id,filter_order,description FROM ruleset WHERE id=?',[$rs]);
                    $rs=(int)$p->lastInsertId();query($p,'UPDATE forwarders SET id_ruleset=? WHERE id=?',[$rs,$id]);
                }
                if($patternChanged){
                    if((int)query($p,'SELECT COUNT(*) FROM ruleset WHERE filter_id=?',[$filter])->fetchColumn()>1){
                        query($p,'INSERT INTO filters(email_address_regex_match,description,sort_order) SELECT email_address_regex_match,description,sort_order FROM filters WHERE id=?',[$filter]);
                        $filter=(int)$p->lastInsertId();
                        query($p,'INSERT INTO rules(comparison_type,filter_id) VALUES(?,?)',[$r['comparison'],$filter]);
                        query($p,'UPDATE ruleset SET filter_id=? WHERE id=?',[$filter,$rs]);
                    }else query($p,'UPDATE rules SET comparison_type=? WHERE id=?',[$r['comparison'],$old['rule_id']]);
                    query($p,'UPDATE filters SET email_address_regex_match=? WHERE id=?',[$r['regex'],$filter]);
                }
                if($priorityChanged)query($p,'UPDATE ruleset SET filter_order=? WHERE id=?',[$r['priority'],$rs]);
            }
            $dest=(int)$old['destination_email_id'];
            if($r['destination']!==0){
                $target=query($p,'SELECT email_address_id FROM imap_mailboxes WHERE id=?',[$r['destination']])->fetchColumn();
                if($target===false)throw new Fault('ADMIN_ROUTE_DESTINATION_INVALID','routing');
                $dest=(int)$target;
            }
            if($dest!==(int)$old['destination_email_id']||(bool)$old['allow_unencrypted_fallback']!==$r['fallback'])
                query($p,'UPDATE forwarders SET id_email_address_to=?,allow_unencrypted_fallback=? WHERE id=?',[$dest,(int)$r['fallback'],$id]);
            if($r['active']!==(bool)$old['enabled'])setForwarderActive($p,$id,$r['active']);
        }
        if($folder!==null){
            if(!is_int($folder['mailbox']??null)||$folder['mailbox']<1||!is_string($folder['original']??null)||
                !is_string($folder['value']??null)||!preg_match('/\A[\x20-\x7e]{1,255}\z/D',$folder['value'])||strpbrk($folder['value'],'*%')!==false)
                throw new Fault('ADMIN_FOLDER_INVALID','routing');
            $old=query($p,'SELECT destination_folder FROM imap_mailboxes WHERE id=? FOR UPDATE',[$folder['mailbox']])->fetchColumn();
            if($old!==$folder['original'])throw new Fault('ADMIN_ROUTE_STALE','routing');
            if($old!==$folder['value'])query($p,'UPDATE imap_mailboxes SET destination_folder=? WHERE id=?',[$folder['value'],$folder['mailbox']]);
        }
        // Return a fresh snapshot from the transaction, allowing the UI to clear
        // dirty markers only after the commit succeeds.
        $ids=[];foreach(query($p,'SELECT id,email_address_id FROM imap_mailboxes ORDER BY id')->fetchAll(PDO::FETCH_ASSOC) as $m)$ids[(int)$m['email_address_id']]=(int)$m['id'];
        $routes=adminRouteInventory($p,$ids);
        $p->commit();
        return ['routes'=>$routes,'folder'=>$folder['value']??null];
    }catch(Throwable $e){if($p->inTransaction())$p->rollBack();throw $e;}
}
