#!/opt/alt/php82/usr/bin/php
<?php
declare(strict_types=1);
ini_set('display_errors','0'); ini_set('log_errors','0');
function headersFor(string $type,string $status='200 OK'): void {
    echo "Status: $status\r\nContent-Type: $type; charset=UTF-8\r\nCache-Control: no-store, private\r\nX-Content-Type-Options: nosniff\r\nX-Robots-Tag: noindex, nofollow\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; frame-src 'self'; form-action 'self'\r\n\r\n";
}
function respond(array $data,string $status='200 OK'): never { headersFor('application/json',$status); echo json_encode($data,JSON_INVALID_UTF8_SUBSTITUTE|JSON_THROW_ON_ERROR); exit(0); }
if(PHP_SAPI!=='cli'||empty($_SERVER['REMOTE_USER'])||!in_array(strtolower((string)($_SERVER['HTTPS']??'')),['on','1'],true)) {
    headersFor('text/plain','403 Forbidden'); echo "Denied: HTTPS and cPanel Directory Privacy authentication (browser username/password) are required.\n"; exit(0);
}
$method=$_SERVER['REQUEST_METHOD']??'';
if(!in_array($method,['GET','POST'],true))respond(['ok'=>false,'error'=>'METHOD_NOT_ALLOWED'],'405 Method Not Allowed');
parse_str($_SERVER['QUERY_STRING']??'',$q);
function arg(array $q,string $key,string $default=''): string { $v=$q[$key]??$default; if(!is_string($v)||strlen($v)>8192) throw new InvalidArgumentException('INVALID_PARAMETER'); return $v; }
try {
    $privateRoot = (require dirname(__DIR__).'/saferoute-paths.php')['runtime'];
    $action=arg($q,'action');
    if($action==='' && $method==='GET') { require_once $privateRoot.'/guides.php'; $html=guideLinks(file_get_contents(__DIR__.'/index.html')); if($html===false)throw new RuntimeException('UI_UNAVAILABLE'); headersFor('text/html'); echo str_replace('<html lang="en">','<html lang="en" data-live="1">',$html); exit(0); }
    require $privateRoot.'/routing.php';
    require_once $privateRoot.'/admin-routes.php';
    if(!ENABLE_ADMIN_CGI) throw new Fault('ADMIN_DISABLED'); validateConfig(); $p=db();
    if($method==='POST'){
        if(!in_array($action,['draft_preview','save_routes'],true))respond(['ok'=>false,'error'=>'UNKNOWN_ACTION'],'404 Not Found');
        if(($_SERVER['HTTP_X_SAFEROUTE_ADMIN']??'')!=='1'||
            strtolower(trim(explode(';',$_SERVER['CONTENT_TYPE']??'')[0]))!=='application/json'||
            !in_array($_SERVER['HTTP_SEC_FETCH_SITE']??'same-origin',['same-origin','none'],true)||
            (isset($_SERVER['HTTP_ORIGIN'])&&strcasecmp($_SERVER['HTTP_ORIGIN'],'https://'.($_SERVER['HTTP_HOST']??''))!==0))
            respond(['ok'=>false,'error'=>'SAME_ORIGIN_REQUIRED'],'403 Forbidden');
        $len=filter_var($_SERVER['CONTENT_LENGTH']??'',FILTER_VALIDATE_INT,['options'=>['min_range'=>2,'max_range'=>15000000]]);
        if(!$len)respond(['ok'=>false,'error'=>'REQUEST_SIZE_INVALID'],'413 Payload Too Large');
        $raw=stream_get_contents(STDIN,$len+1);
        if($raw===false||strlen($raw)!==$len)throw new InvalidArgumentException('BODY_LENGTH_INVALID');
        $b=json_decode($raw,true,32,JSON_THROW_ON_ERROR);
        if(!is_array($b)||!is_array($b['rules']??null))throw new InvalidArgumentException('INVALID_BODY');
        if($action==='draft_preview'){
            if(!is_string($b['recipient']??null))throw new InvalidArgumentException('INVALID_ADDRESS');
            respond(['ok'=>true,'data'=>adminDraftPreview($p,$b['rules'],$b['recipient'])]);
        }
        $folder=$b['folder']??null;
        if($folder!==null&&!is_array($folder))throw new InvalidArgumentException('INVALID_FOLDER');
        respond(['ok'=>true,'data'=>adminRouteSave($p,$b['rules'],$folder)]);
    }
    $cutoff=gmdate('Y-m-d H:i:s',time()-LOG_RETENTION_DAYS*86400);
    $flagNames=['pgp_expose_original_subject','pgp_preserve_original_from','pgp_preserve_original_to','pgp_preserve_original_cc','pgp_preserve_original_reply_to','pgp_preserve_original_date','pgp_encapsulate_original_eml','pgp_protect_original_headers'];
    if($action==='inventory') {
        $errors=[]; foreach(query($p,"SELECT imap_mailbox_id,COUNT(*) AS n FROM forwarder_log WHERE logged_at>=? AND log_level IN ('critical','error') GROUP BY imap_mailbox_id",[$cutoff])->fetchAll(PDO::FETCH_ASSOC) as $r)$errors[(int)$r['imap_mailbox_id']]=(int)$r['n'];
        $keys=[];foreach(query($p,'SELECT imap_mailbox_id,fingerprint FROM vw_imap_mailbox_pgp_encryption_keys ORDER BY imap_mailbox_id,fingerprint')->fetchAll(PDO::FETCH_ASSOC) as $r)$keys[(int)$r['imap_mailbox_id']][]=$r['fingerprint'];
        $chains=[];foreach(query($p,'SELECT imap_server_id,certificate_role AS role,subject_dn AS subject,issuer_dn AS issuer,valid_until,certificate_fingerprint_sha256 AS fingerprint,public_key_fingerprint_sha256 AS spki,last_seen_at,chain_fingerprint_sha256 FROM vw_imap_certificate_status ORDER BY last_seen_at DESC,chain_position LIMIT 1000')->fetchAll(PDO::FETCH_ASSOC) as $r){$sid=(int)$r['imap_server_id'];if(!isset($chains[$sid])||$chains[$sid][0]['chain_fingerprint_sha256']===$r['chain_fingerprint_sha256'])$chains[$sid][]=$r;}
        $pins=[];foreach(query($p,'SELECT imap_server_id,pin_type,fingerprint_sha256 FROM imap_tls_approved_pins WHERE approved_at<=UTC_TIMESTAMP() AND revoked_at IS NULL AND (effective_until IS NULL OR effective_until>UTC_TIMESTAMP())')->fetchAll(PDO::FETCH_ASSOC) as $r)$pins[(int)$r['imap_server_id']][$r['pin_type']][]=$r['fingerprint_sha256'];
        $mailboxes=[];$ids=[];
        $sql='SELECT imap_mailbox_id,email_address,email_address_id,imap_server_id,username,destination_folder,hostname,port,encryption_type,authentication_type,minimum_tls_version,timeout_seconds,tls_validation_policy,certificate_warning_days,custom_ca_bundle_path,pgp_encryption_policy,pgp_encryption_format,last_verified_at,password_status,'.implode(',',$flagNames).' FROM vw_imap_secure_delivery_configuration ORDER BY email_address LIMIT 1001';
        $rows=query($p,$sql)->fetchAll(PDO::FETCH_ASSOC);if(count($rows)>1000)throw new Fault('MAILBOX_LIMIT');
        foreach($rows as $r){$id=(int)$r['imap_mailbox_id'];$sid=(int)$r['imap_server_id'];$ids[(int)$r['email_address_id']]=$id;$flags=[];foreach($flagNames as $f)$flags[$f]=(int)$r[$f];$mailboxes[]=['id'=>$id,'email'=>$r['email_address'],'user'=>$r['username'],'folder'=>$r['destination_folder'],'host'=>$r['hostname'],'port'=>(int)$r['port'],'tls'=>$r['encryption_type'],'auth'=>$r['authentication_type'],'minTLS'=>$r['minimum_tls_version'],'timeout'=>(int)$r['timeout_seconds'],'trust'=>$r['tls_validation_policy'],'warning'=>(int)$r['certificate_warning_days'],'ca'=>$r['custom_ca_bundle_path'],'pins'=>implode("\n",$pins[$sid][$r['tls_validation_policy']==='system_ca_and_public_key_pin'?'spki':'certificate']??[]),'policy'=>$r['pgp_encryption_policy'],'format'=>$r['pgp_encryption_format'],'flags'=>$flags,'folders'=>[['name'=>$r['destination_folder']]],'verified'=>$r['last_verified_at']!==null,'password_status'=>$r['password_status'],'errors'=>$errors[$id]??0,'chain'=>$chains[$sid]??[],'key_fingerprints'=>implode(', ',$keys[$id]??[])];}
        $routes=adminRouteInventory($p,$ids);
        respond(['ok'=>true,'data'=>['mailboxes'=>$mailboxes,'routes'=>$routes]]);
    }
    if($action==='preview') {
        $recipient=validAddress(arg($q,'recipient'));$rows=validateSqlMatches(query($p,routingMatchSql(),[$recipient])->fetchAll(PDO::FETCH_ASSOC));
        $folders=[];foreach(query($p,'SELECT email_address,destination_folder FROM vw_imap_secure_delivery_configuration')->fetchAll(PDO::FETCH_ASSOC) as $r)$folders[strtolower($r['email_address'])]=$r['destination_folder'];
        $result=[];foreach($rows as $r)if((int)$r['match_state']===1)$result[]=['priority'=>(int)$r['ruleset_filter_order'],'destination'=>$r['destination_email'],'folder'=>$folders[strtolower($r['destination_email'])]??null];respond(['ok'=>true,'data'=>$result]);
    }
    if($action==='examples') {
        $domain=strtolower(arg($q,'domain'));if(strlen($domain)>253||!filter_var('test@'.$domain,FILTER_VALIDATE_EMAIL))throw new InvalidArgumentException('INVALID_DOMAIN');
        $rows=query($p,'SELECT email_address FROM vw_email_addresses_full WHERE domain_name=? AND domain_is_complete=1 AND (expires_at IS NULL OR expires_at>UTC_TIMESTAMP()) ORDER BY email_address LIMIT 20',[$domain])->fetchAll(PDO::FETCH_COLUMN);
        respond(['ok'=>true,'data'=>array_values(array_unique(array_merge($rows,['unregistered-preview@'.$domain])))]);
    }
    if($action==='logs'||$action==='log_detail') {
        $id=filter_var(arg($q,'mailbox'),FILTER_VALIDATE_INT,['options'=>['min_range'=>1]]);if(!$id)throw new InvalidArgumentException('INVALID_MAILBOX');
        $where=' WHERE imap_mailbox_id=? AND logged_at>=?';
        $args=[$id,$cutoff];
        if($action==='log_detail'){
            $entry=arg($q,'entry');
            if(!preg_match('/\A[1-9][0-9]{0,19}\z/D',$entry))throw new InvalidArgumentException('INVALID_ENTRY');
            $detail=query($p,"SELECT detail FROM forwarder_log$where AND id=? AND detail IS NOT NULL",[$id,$cutoff,$entry])->fetchColumn();
            if(!is_string($detail))respond(['ok'=>false,'error'=>'DETAIL_UNAVAILABLE'],'404 Not Found');
            respond(['ok'=>true,'data'=>['detail'=>$detail]]);
        }
        $validLevels=array_keys(Logger::LEVELS);
        $levels=array_values(array_intersect($validLevels,explode(',',arg($q,'levels',implode(',',$validLevels)))));
        [$total,$errors]=array_map('intval',query($p,"SELECT COUNT(*),COUNT(CASE WHEN log_level IN ('critical','error') THEN 1 END) FROM forwarder_log$where",$args)->fetch(PDO::FETCH_NUM));
        if(!$levels)respond(['ok'=>true,'data'=>['rows'=>[],'total'=>$total,'filtered'=>0,'errors'=>$errors]]);
        $channel=arg($q,'channel');
        if($channel!=='') {
            if(!in_array($channel,Logger::CHANNELS,true)) throw new InvalidArgumentException('INVALID_PARAMETER');
            $where.=' AND subsystem=?';
            $args[]=$channel;
        }
        $where.=' AND log_level IN ('.implode(',',array_fill(0,count($levels),'?')).')';$args=array_merge($args,$levels);
        foreach(['from'=>'>=','to'=>'<='] as $k=>$op){$v=arg($q,$k);if($v==='')continue;if(!preg_match('/\A\d{4}-\d{2}-\d{2} \d{2}:\d{2}(?::\d{2})?\z/D',$v))throw new InvalidArgumentException('INVALID_DATE_TIME');if(strlen($v)===16)$v.=':00';if($k==='to')$v.='.999999';$where.=" AND logged_at $op ?";$args[]=$v;}
        $search=arg($q,'q');if(strlen($search)>512)throw new InvalidArgumentException('SEARCH_TOO_LONG');if($search!==''){$where.=" AND LOCATE(CONVERT(? USING utf8mb4) COLLATE utf8mb4_unicode_ci,CONVERT(CONCAT_WS(' ',subsystem,event_code,operation_uuid,detail) USING utf8mb4) COLLATE utf8mb4_unicode_ci)>0";$args[]=$search;}
        $sort=['time'=>'logged_at','level'=>"FIELD(log_level,'critical','error','warning','status','debug')",'channel'=>'subsystem','event'=>'event_code'][arg($q,'sort','time')]??'logged_at';$dir=arg($q,'dir')==='asc'?'ASC':'DESC';
        $filtered=(int)query($p,'SELECT COUNT(*) FROM forwarder_log'.$where,$args)->fetchColumn();
        $rows=query($p,"SELECT CAST(id AS CHAR) AS id,logged_at AS time,log_level AS level,subsystem AS channel,event_code AS event,operation_uuid AS operation,detail IS NOT NULL AS has_detail FROM forwarder_log$where ORDER BY $sort $dir,forwarder_log.id $dir LIMIT 250",$args)->fetchAll(PDO::FETCH_ASSOC);
        respond(['ok'=>true,'data'=>['rows'=>$rows,'total'=>$total,'filtered'=>$filtered,'errors'=>$errors]]);
    }
    respond(['ok'=>false,'error'=>'UNKNOWN_ACTION'],'404 Not Found');
} catch(Throwable $e) { $reason=$e instanceof Fault?$e->event:($e instanceof InvalidArgumentException?'INVALID_REQUEST':'ADMIN_REQUEST_FAILED'); respond(['ok'=>false,'error'=>$reason],'400 Bad Request'); }
