<?php
declare(strict_types=1);
require_once __DIR__.'/common.php';
require_once __DIR__.'/regex-sql.php';
require_once __DIR__.'/route-state.php';

final class QuickInput extends RuntimeException {}
function quickRows(PDO $p,string $sql,array $args=[]): array {
    return query($p,$sql,$args)->fetchAll(PDO::FETCH_ASSOC);
}
function quickDomains(PDO $p): array {
    $all=[];
    foreach(quickRows($p,'SELECT domain_name FROM vw_domain_fqdns WHERE is_complete=1 AND ancestor_depth>0 ORDER BY domain_name') as $r) $all[strtolower($r['domain_name'])]=[];
    $sql='SELECT e.domain_name,e.email_address FROM vw_email_addresses_full e JOIN imap_mailboxes m ON m.email_address_id=e.email_address_id JOIN imap_servers s ON s.id=m.imap_server_id
          WHERE e.domain_is_complete=1 AND m.is_enabled=1 AND s.is_enabled=1 AND (m.expires_at IS NULL OR m.expires_at>UTC_TIMESTAMP()) AND (e.expires_at IS NULL OR e.expires_at>UTC_TIMESTAMP())
          GROUP BY e.domain_name,e.email_address HAVING COUNT(*)=1 ORDER BY e.domain_name,e.email_address';
    foreach(quickRows($p,$sql) as $r) $all[strtolower($r['domain_name'])][]=strtolower($r['email_address']);
    return $all;
}
// Only literal, anchored positive rules have address-level controls. Recognize legacy literal classes such as [.] too.
function quickLiteral(string $pattern): ?string {
    if(str_starts_with($pattern,'(?i)'))$pattern=substr($pattern,4);
    if(!str_starts_with($pattern,'^') || !str_ends_with($pattern,'$')) return null;
    $s=substr($pattern,1,-1); $out='';
    for($i=0,$n=strlen($s);$i<$n;$i++){
        $c=$s[$i];
        if($c==='\\'){
            if(++$i===$n || ctype_alnum($s[$i])) return null;
            $out.=$s[$i];
        } elseif($c==='[' && $i+2<$n && $s[$i+2]===']' && !in_array($s[$i+1],['^','\\',']'],true)){
            $out.=$s[$i+1];$i+=2;
        } elseif(str_contains('.^$*+?()[]{}|',$c)) return null;
        else $out.=$c;
    }
    return strtolower($out);
}
function quickRecords(PDO $p,string $where,array $args): array {
    $sql="SELECT v.forwarder_id,v.source_email,v.source_domain,v.destination_email,v.address_regex,v.ruleset_filter_order,v.created_at,v.expires_at,f.quick_changed_at,
        ".routeActiveSql("v.expires_at")." AS enabled
        FROM vw_forwarder_delivery_routes v JOIN forwarders f ON f.id=v.forwarder_id
        WHERE v.forwarder_id_replaced_by IS NULL AND v.comparison_type='matches' AND ($where)
          AND (SELECT COUNT(*) FROM rules r WHERE r.filter_id=v.filter_id)=1 ORDER BY v.source_email,v.forwarder_id";
    $out=[];
    foreach(quickRows($p,$sql,$args) as $r){
        $address=strtolower($r['source_email']);
        if(!filter_var($address,FILTER_VALIDATE_EMAIL)||quickLiteral($r['address_regex'])!==$address)continue;
        $active=(bool)$r['enabled'];$since=$active?($r['quick_changed_at']??$r['created_at']):$r['expires_at'];
        $out[]=['id'=>(int)$r['forwarder_id'],'domain'=>strtolower($r['source_domain']),'local'=>substr($address,0,strrpos($address,'@')),
            'mailbox'=>strtolower($r['destination_email']),'active'=>$active,'expires_at'=>$r['expires_at'],'created'=>$r['created_at'],'updated'=>$r['quick_changed_at']??$since,'since'=>$since,
            'revision'=>implode('|',[$r['quick_changed_at']??'',$r['expires_at']??'',(int)$active]),'pattern'=>$r['address_regex'],'priority'=>(int)$r['ruleset_filter_order']];
    }
    return $out;
}
function quickRecord(PDO $p,int $id): array {
    return quickRecords($p,'v.forwarder_id=?',[$id])[0]??throw new QuickInput('The exact forwarding rule is no longer available.');
}
function quickAddress(string $local,string $domain): string {
    if(strlen($local)>64 || !preg_match("~^(?!-)[a-z0-9!#$%&'*+/=?^_`{|}\\~-]+(?:[.][a-z0-9!#$%&'*+/=?^_`{|}\\~-]+)*$~iD",$local)) throw new QuickInput('Enter a valid address name of up to 64 characters.');
    try{return validAddress($local.'@'.$domain);}catch(Fault){throw new QuickInput('Invalid forwarding address.');}
}
function quickFormats(PDO $p): array {return quickRows($p,'SELECT digits_per_group,suffix_pattern FROM quick_extension_formats ORDER BY digits_per_group');}
// Check one batch with the same MariaDB REGEXP expression as ingress. Existing disabled patterns also reserve suffixes.
// Scope includes global and cross-domain rules, just as ingress does.
function quickAvailable(PDO $p,array $suffixes,string $base,string $domain): array {
    if(!$suffixes)return [];
    $candidateSql=[];$args=[];
    foreach($suffixes as [$suffix,$pattern]){
        if(strlen($base.$suffix)>64||strlen($base.$suffix.'@'.$domain)>254)continue;
        $candidateSql[]='SELECT ? AS suffix, ? AS recipient, ? AS format_pattern';
        array_push($args,$suffix,$base.$suffix.'@'.$domain,$pattern);
    }
    if(!$candidateSql)return [];
    $match=sqlRegexMatch('c.recipient','v.address_regex','v.comparison_type');
    $sql='WITH c AS ('.implode(' UNION ALL ',$candidateSql).') SELECT c.suffix FROM c
      WHERE BINARY c.suffix REGEXP c.format_pattern AND NOT EXISTS (
        SELECT 1 FROM vw_forwarder_delivery_routes v WHERE v.forwarder_id_replaced_by IS NULL AND ('.$match.')<>0)';
    return query($p,$sql,$args)->fetchAll(PDO::FETCH_COLUMN);
}
function quickSuggestions(PDO $p,string $base,string $domain): array {
    try{quickAddress($base,$domain);}catch(QuickInput){return [];}
    $pairs=[];$formats=quickFormats($p);
    foreach($formats as $f){
        $width=(int)$f['digits_per_group'];$limit=10**$width-1;
        for($i=0;$i<4;$i++)$pairs[]=[sprintf('-%0*d-%0*d',$width,random_int(0,$limit),$width,random_int(0,$limit)),$f['suffix_pattern']];
    }
    $byLength=[];foreach(quickAvailable($p,$pairs,$base,$domain) as $s)$byLength[strlen($s)]=$s;
    ksort($byLength);return array_values($byLength);
}
function quickSetState(PDO $p,array $r,bool $value): array {
    setForwarderActive($p,$r['id'],$value);
    return quickRecord($p,$r['id']);
}
function quickToggle(PDO $p,int $id,bool $value,string $revision): array {
    $p->beginTransaction();
    try{
        query($p,'SELECT id FROM forwarders WHERE id=? FOR UPDATE',[$id])->fetchColumn();
        $r=quickRecord($p,$id);
        if(!hash_equals($r['revision'],$revision))throw new QuickInput('Another administrator changed this rule. Close and reopen the details.');
        if($r['active']!==$value)$r=quickSetState($p,$r,$value);
        $p->commit();return $r;
    }catch(Throwable $e){if($p->inTransaction())$p->rollBack();throw $e;}
}
function quickInsert(PDO $p,string $sql,array $args): int {
    query($p,$sql,$args);return (int)$p->lastInsertId();
}
function quickSave(PDO $p,string $domain,string $base,string $suffix,string $mailbox,bool $import=false): array {
    $domain=strtolower($domain);$mailbox=strtolower($mailbox);$address=quickAddress($base.$suffix,$domain);
    $local=substr($address,0,strrpos($address,'@'));
    $key='qa:'.substr(hash('sha256',$address),0,60);
    if(!(int)query($p,'SELECT GET_LOCK(?,5)',[$key])->fetchColumn())throw new QuickInput('This address is being edited. Try again.');
    try{
        $p->beginTransaction();
        $boxes=quickDomains($p);
        if(!in_array($mailbox,$boxes[$domain]??[],true))throw new QuickInput('Mailbox is not configured and enabled for this domain.');
        $existing=quickRecords($p,'v.source_email=?',[$address]);
        if(count($existing)>1)throw new QuickInput('Multiple exact rules exist. Choose the rule in Advanced admin.');
        if($existing){
            if(!$import)throw new QuickInput('This forwarding address already exists.');
            $id=$existing[0]['id'];
            query($p,'SELECT id FROM forwarders WHERE id=? FOR UPDATE',[$id])->fetchColumn();
            // Obtain the latest committed status even if another request toggled it while waiting.
            $row=query($p,'SELECT '.routeActiveSql().' AS enabled FROM forwarders WHERE id=? FOR UPDATE',[$id])->fetch();
            if(!$row['enabled'])quickSetState($p,$existing[0],true);
            $p->commit();return ['outcome'=>$row['enabled']?'unchanged':'activated','error'=>''];
        }
        if($suffix!==''){
            $pairs=array_map(fn($f)=>[$suffix,$f['suffix_pattern']],quickFormats($p));
            if(!quickAvailable($p,$pairs,$base,$domain))throw new QuickInput('The extension is now reserved or invalid. Refresh the suggestions.');
        }
        $domainIds=query($p,'SELECT domain_id FROM vw_domain_fqdns WHERE is_complete=1 AND domain_name=?',[$domain])->fetchAll(PDO::FETCH_COLUMN);
        $destIds=query($p,'SELECT email_address_id FROM vw_email_addresses_full WHERE email_address=?',[$mailbox])->fetchAll(PDO::FETCH_COLUMN);
        if(count($domainIds)!==1||count($destIds)!==1)throw new QuickInput('Ambiguous domain or mailbox. Check Advanced admin.');
        $from=quickRows($p,'SELECT id,(expires_at IS NULL OR expires_at>UTC_TIMESTAMP()) AS usable FROM email_addresses WHERE domain_id_at=? AND user_portion=? FOR UPDATE',[$domainIds[0],$local]);
        if(count($from)>1||($from&&!$from[0]['usable']))throw new QuickInput('The source address is expired or ambiguous.');
        $fromId=$from?$from[0]['id']:quickInsert($p,'INSERT INTO email_addresses(domain_id_at,user_portion) VALUES(?,?)',[$domainIds[0],$local]);
        $filter=quickInsert($p,'INSERT INTO filters(email_address_regex_match,description,sort_order) VALUES(?,?,0)',['^'.preg_quote($address).'$','Quick Add exact address']);
        query($p,"INSERT INTO rules(comparison_type,filter_id) VALUES('matches',?)",[$filter]);
        $set=quickInsert($p,'INSERT INTO ruleset(filter_id,filter_order,description) VALUES(?,0,?)',[$filter,'Quick Add exact address']);
        $id=quickInsert($p,'INSERT INTO forwarders(id_email_address_from,id_email_address_to,id_ruleset,description) VALUES(?,?,?,?)',[$fromId,$destIds[0],$set,'Quick Add exact address']);
        $result=$import?['outcome'=>'added','error'=>'']:quickRecord($p,$id);
        $p->commit();return $result;
    }catch(Throwable $e){if($p->inTransaction())$p->rollBack();throw $e;}
    finally{query($p,'SELECT RELEASE_LOCK(?)',[$key]);}
}
// Counts are distinct ingress operations with evidence of acceptance. Diagnostics and bulk sessions are excluded.
// Historical events can be attributed when their operation also has a recorded envelope.
function quickActivity(PDO $p,array $records): array {
    $out=[];$byAddress=[];$earliest=gmdate('Y-m-d H:i:s',time()-LOG_RETENTION_DAYS*86400);
    foreach($records as $r){
        $id=$r['id'];$byAddress[strtolower($r['local'].'@'.$r['domain'])][]=$id;
        $out[$id]=['direct'=>[],'other'=>[],'groups'=>[],'first'=>null,'last'=>null];
    }
    if(!$records)return [];
    // A single-address lookup uses the indexed recipient for both recent and legacy events.
    // Bulk CSV scans the bounded retention window once, against a PHP address index.
    $accepted="l.event_code='DELIVERY_RESULT' AND l.bulk_session IS NULL AND JSON_VALUE(l.detail,'$.result_flag')='accepted'";
    if(count($byAddress)===1){
        $address=array_key_first($byAddress);
        $sql="SELECT l.logged_at,l.operation_uuid,l.detail,l.quick_recipient AS recipient
            FROM forwarder_log l WHERE l.quick_recipient=? AND l.logged_at>=? AND $accepted
            UNION ALL
            SELECT l.logged_at,l.operation_uuid,l.detail,e.quick_recipient AS recipient
            FROM forwarder_log e JOIN forwarder_log l ON l.operation_uuid=e.operation_uuid
            WHERE e.quick_recipient=? AND e.event_code='ENVELOPE_RECEIVED'
              AND l.quick_recipient IS NULL AND l.logged_at>=? AND $accepted";
        $args=[$address,$earliest,$address,$earliest];
    }else{
        $sql="SELECT l.logged_at,l.operation_uuid,l.detail,
            COALESCE(l.quick_recipient,(SELECT e.quick_recipient FROM forwarder_log e
            WHERE e.operation_uuid=l.operation_uuid AND e.event_code='ENVELOPE_RECEIVED' LIMIT 1)) AS recipient
            FROM forwarder_log l WHERE l.logged_at>=? AND $accepted";
        $args=[$earliest];
    }
    $stmt=query($p,$sql,$args);
    while($e=$stmt->fetch(PDO::FETCH_ASSOC)){
        $addr=strtolower($e['recipient']??'');if(!isset($byAddress[$addr]))continue;
        $d=json_decode($e['detail'],true,32,JSON_THROW_ON_ERROR);$ids=array_map('intval',$d['forwarder_ids']??[]);if(!$ids)continue;
        $op=$e['operation_uuid'];$t=$e['logged_at'];$priority=$d['priority']??'';
        $patterns=array_column($d['matched_patterns']??[],'pattern','id');
        foreach($byAddress[$addr] as $id){
            $a=&$out[$id];
            $direct=in_array($id,$ids,true);
            if($direct){$a['direct'][$op]=true;$a['first']=min($a['first']??$t,$t);$a['last']=max($a['last']??$t,$t);}
            else $a['other'][$op]=true;
            foreach($ids as $winner){
                $pattern=$patterns[$winner]??'[historical pattern unavailable]';$key=json_encode([$priority,$pattern,$winner]);
                $a['groups'][$key]=[$pattern,$priority];
            }
            unset($a);
        }
    }
    foreach($out as &$a){$a['other']=count(array_diff_key($a['other'],$a['direct']));$a['direct']=count($a['direct']);ksort($a['groups']);}unset($a);
    return $out;
}
function quickCsv($stream,array $row): void {
    foreach($row as &$v){
        $v=(string)($v??'');
        if($v!=='@'&&preg_match('/^(?:[\t\r\n]|\s*[=+@\-])/',$v))$v="'".$v;
    }unset($v);
    fputcsv($stream,$row,',','"','',"\r\n");
}
