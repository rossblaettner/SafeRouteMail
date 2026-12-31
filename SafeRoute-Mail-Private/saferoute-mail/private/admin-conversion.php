<?php
declare(strict_types=1);
require_once __DIR__.'/credentials.php';
require_once __DIR__.'/routing.php';
require_once __DIR__.'/imap.php';
require_once __DIR__.'/pgp.php';
require_once __DIR__.'/admin-keys.php';
// Bounded, copy-only administrative operation. No source STORE, MOVE, EXPUNGE or DELETE.
const ADMIN_COPY_LIMIT=10485760;
function adminFolder(mixed $v): string {
    if(!is_string($v)||$v===''||strlen($v)>255||preg_match('/[^\x20-\x7e]/',$v)||strpbrk($v,'*%')!==false) throw new Fault('ADMIN_FOLDER_INVALID','imap');
    return strcasecmp($v,'INBOX')===0?'INBOX':$v;
}
function adminUid(mixed $v): string {
    return ImapConnection::validUid($v,'ADMIN_UID_INVALID');
}
function adminSearchPage(ImapConnection $imap,array $q,array $snapshot): array {
    $low=adminUid($q['low']??null);
    $high=adminUid($q['high']??null);
    $sequence=($q['sequence']??false)===true;
    $last=$sequence ? (int)$snapshot['exists'] : (int)$snapshot['uidnext']-1;
    if((int)$high>$last) throw new Fault('ADMIN_UID_WINDOW_INVALID','imap');
    $limit=$sequence ? (string)$snapshot['uidnext'] : null;
    return ['uids'=>$imap->searchUidWindow($low,$high,$limit)];
}
function adminMailbox(PDO $p,mixed $id): array {
    if(!is_int($id)||$id<1) throw new Fault('ADMIN_MAILBOX_INVALID');
    $address=query($p,'SELECT email_address FROM vw_imap_secure_delivery_configuration WHERE imap_mailbox_id=?',[$id])->fetchColumn();
    if(!is_string($address)) throw new Fault('ADMIN_MAILBOX_NOT_FOUND');
    $m=mailboxConfig($p,$address);
    if((int)$m['imap_mailbox_id']!==$id) throw new Fault('ADMIN_MAILBOX_MAPPING_CHANGED'); return $m;
}
function adminConnection(PDO $p,array $m,Logger $log): ImapConnection {
    $mid=(int)$m['imap_mailbox_id'];
    // Read existing sealed credential only. No implicit credential-sealing writes.
    $r=query($p,'SELECT imap_password,password_encrypted_at,password_encryption_key_id,authentication_type FROM imap_mailboxes WHERE id=?',[$mid])->fetch(PDO::FETCH_ASSOC);
    $key=keyBytes(IMAP_PASSWORD_ENCRYPTION_KEY); $secret=null; $imap=null;
    try {
        if(!$r||!$r['password_encrypted_at']||!is_string($r['imap_password'])||!hash_equals(passwordKeyId($key),(string)$r['password_encryption_key_id'])||!in_array($r['authentication_type'],['password','app_password'],true)) throw new Fault('ADMIN_SEALED_PASSWORD_REQUIRED','credential');
        $secret=openPassword($r['imap_password'],$mid,$key);
        $imap=ImapConnection::authenticated($p,$m,$log,$secret);
        $log->write('imap','debug','ADMIN_IMAP_AUTHENTICATED',[],$mid,(int)$m['imap_server_id']);return $imap;
    } catch(Throwable $e) { if($imap)$imap->close();throw $e; }
    finally { if(is_string($secret))sodium_memzero($secret);sodium_memzero($key);unset($r); }
}
function adminCopyIdentity(array $m,string $source,string $validity,string $uid,string $dest,string $mode): string {
    // Physical account/folder identity; independent of logical mailbox id, randomized ciphertext and jobs.
    return hash_hmac('sha256',json_encode(['admin-copy-v1',...mailboxLocation($m,$source),$validity,$uid,$dest,$mode],JSON_THROW_ON_ERROR),keyBytes(DELIVERY_TOKEN_KEY));
}
function adminReadTicket(string $identity,string $raw): string {
    return hash_hmac('sha256','admin-read-v1:'.$identity.':'.hash('sha256',$raw),keyBytes(DELIVERY_TOKEN_KEY));
}
function adminMode(mixed $v): string { if(!in_array($v,['encrypt','decrypt'],true)) throw new Fault('ADMIN_MODE_INVALID'); return $v; }
function adminMime(string $raw): array {
    if(strlen($raw)>ADMIN_COPY_LIMIT||str_contains($raw,"\0")) throw new Fault('ADMIN_MIME_LIMIT','pgp');
    // Existing parser rejects malformed header continuations/control bytes.
    [$headers,$body]=parsePresentationHeaders($raw);
    if(!$headers||count($headers['content-type']??[])>1) throw new Fault('ADMIN_MIME_INVALID','pgp');
    return [$headers,$body];
}
// Conservative recursive inventory: unsupported or ambiguous MIME is never treated as plaintext.
function adminMimeField(array $h,string $k): string {
    $v=$h[$k]??[];if(count($v)>1)throw new Fault('ADMIN_MIME_INVALID','pgp');
    return preg_replace('/\r?\n[ \t]+/',' ',preg_replace('/^[^:]+:[ \t]*/','',$v[0]??''));
}
function adminKindPart(string $raw,int $depth,int &$count): string {
    if($depth>16||++$count>400) return 'unknown';
    [$h,$body]=parsePresentationHeaders($raw);$ct=adminMimeField($h,'content-type');$cd=adminMimeField($h,'content-disposition');
    $type=strtolower(trim(explode(';',$ct)[0]?:'text/plain'));$encoding=strtolower(adminMimeField($h,'content-transfer-encoding'));
    if(in_array($type,['application/pkcs7-mime','application/x-pkcs7-mime'],true))return 'unknown';
    if($type==='multipart/encrypted')return preg_match('/protocol\s*=\s*"?application\/pgp-encrypted(?:"|[;\s]|$)/i',$ct)?'encrypted':'unknown';
    if(str_starts_with($type,'multipart/')) {
        if(!in_array($encoding,['','7bit','8bit','binary'],true))return 'unknown';
        if(!preg_match('/(?:^|;)\s*boundary\s*=\s*(?:"([^"\r\n]+)"|([^;\s]+))/i',$ct,$m))return 'unknown';
        $b=$m[1]!==''?$m[1]:($m[2]??'');if(strlen($b)>70||$b==='')return 'unknown';
        $re='/(?:^|\r?\n)--'.preg_quote($b,'/').'(--)?[ \t]*(?:\r?\n|$)/';
        preg_match_all($re,$body,$matches,PREG_SET_ORDER|PREG_OFFSET_CAPTURE);$prev=null;$closed=false;$encrypted=false;$unknown=false;$signed=false;
        foreach($matches as $m){if($prev!==null){$k=adminKindPart(substr($body,$prev,$m[0][1]-$prev),$depth+1,$count);$encrypted|=$k==='encrypted';$unknown|=$k==='unknown';$signed|=$k==='signed';}if(($m[1][0]??'')==='--'){$closed=true;break;}$prev=$m[0][1]+strlen($m[0][0]);}
        return !$closed||$prev===null?'unknown':($encrypted?'encrypted':($unknown?'unknown':($signed||$type==='multipart/signed'?'signed':'plain')));
    }
    if($encoding==='base64'){$decoded=base64_decode($body,true);if($decoded===false)return 'unknown';$body=$decoded;}
    elseif($encoding==='quoted-printable')$body=quoted_printable_decode($body);
    elseif(!in_array($encoding,['','7bit','8bit','binary'],true))return 'unknown';
    if($type==='message/rfc822')return adminKindPart($body,$depth+1,$count);
    if($type==='text/html')$body=akHtmlText($body);
    if(str_contains($body,'-----BEGIN PGP MESSAGE-----'))return 'encrypted';
    if(str_contains($body,'-----BEGIN PGP SIGNATURE-----')||str_contains($body,'-----BEGIN PGP SIGNED MESSAGE-----')||$type==='application/pgp-signature')return 'signed';
    if(preg_match('/^\s*-----BEGIN PGP (?:PUBLIC|PRIVATE) KEY BLOCK-----/',$body)||(!str_starts_with($type,'text/')&&in_array(akPacketTag($body),[5,6],true)&&preg_match('/(?:application\/(?:pgp|octet-stream)|\.(?:asc|pgp|gpg|key)(?:"|;|$))/i',$ct.';'.$cd)))return 'plain';
    if(in_array(akPacketTag($body),[1,3],true)&&!str_starts_with($type,'text/')&&preg_match('/application\/(?:pgp|octet-stream)/i',$type))return 'encrypted';
    if(preg_match('/\.sig(?="|;|$)/i',$ct.';'.$cd))return 'signed';
    if(preg_match('/(?:name|filename)\s*=\s*"?[^";\r\n]*\.(?:pgp|gpg|asc)(?:"|;|$)/i',$ct.';'.$cd))return 'encrypted';
    if(str_starts_with($type,'application/pgp')||preg_match('/\.sig(?:"|;|$)/i',$ct.';'.$cd))return 'unknown';
    return 'plain';
}
function adminKind(string $raw): string {
    adminMime($raw);$count=0;return adminKindPart($raw,0,$count);
}
function adminCopyResult(PDO $p,ImapConnection $imap,array $m,string $token,array $row,Logger $log): array {
    if(!in_array($row['state'],['verified','accepted_unverified'],true)||!$row['destination_uid']||!$row['destination_uidvalidity']||!$row['destination_sha256']) throw new Fault('ADMIN_COPY_RECONCILIATION_REQUIRED','imap','warning');
    $snap=$imap->examineFolder($row['destination_folder']);
    if($snap['uidvalidity']!==(string)$row['destination_uidvalidity']) throw new Fault('ADMIN_DESTINATION_UIDVALIDITY_CHANGED','imap','warning');
    $stored=$imap->fetchMessageUid((string)$row['destination_uid'],ADMIN_COPY_LIMIT);
    if(!hash_equals($row['destination_sha256'],hash('sha256',$stored))) throw new Fault('ADMIN_DESTINATION_CONTENT_MISMATCH','imap','warning');
    query($p,"UPDATE admin_imap_conversion_state SET state='verified' WHERE conversion_token=? AND state IN ('verified','accepted_unverified')",[$token]);
    $log->write('imap','status','ADMIN_COPY_VERIFIED',['uid'=>(string)$row['destination_uid'],'folder'=>$row['destination_folder'],'mode'=>$row['conversion_mode']],(int)$m['imap_mailbox_id'],(int)$m['imap_server_id']);
    return ['state'=>'verified','uid'=>(string)$row['destination_uid'],'uidvalidity'=>(string)$row['destination_uidvalidity']];
}
function adminConversion(PDO $p,array $q,string $action,Logger $log): array {
    if(!defined('ENABLE_ADMIN_CONVERSION')||ENABLE_ADMIN_CONVERSION!==true) throw new Fault('ADMIN_CONVERSION_DISABLED');
    $mid=$sid=null;
    $imap=$lock=$token=null;
    $locked=$started=false;
    try {
        $m=adminMailbox($p,$q['mailbox']??null);$mid=(int)$m['imap_mailbox_id'];$sid=(int)$m['imap_server_id'];
        $imap=adminConnection($p,$m,$log);
        if($action==='folders') return ['folders'=>$imap->listFolders()];
        $source=adminFolder($q['source']??null);$snap=$imap->examineFolder($source);
        if($action==='snapshot') return $snap;
        $validity=adminUid($q['uidvalidity']??null);
        if($snap['uidvalidity']!==$validity) throw new Fault('ADMIN_SOURCE_UIDVALIDITY_CHANGED','imap','warning');
        if($action==='key_history'){return akHistory($p,$mid,$source,$validity,adminFolder($q['destination']??null));}
        if($action==='uids') {
            return adminSearchPage($imap,$q,$snap);
        }
        $uid=adminUid($q['uid']??null);
        if($action==='key_scan'){ $raw=$imap->fetchMessageUid($uid,ADMIN_COPY_LIMIT);return ['observed'=>akDiscover($p,$raw,akSource($m,$source,$validity,$uid,$raw))]; }
        $dest=adminFolder($q['destination']??null);$mode=adminMode($q['mode']??null);
        if(strcasecmp($source,$dest)===0) throw new Fault('ADMIN_COPY_REQUIRES_DIFFERENT_FOLDER','imap');
        $raw=$imap->fetchMessageUid($uid,ADMIN_COPY_LIMIT);$kind=adminKind($raw);
        $ctx=akSource($m,$source,$validity,$uid,$raw);$ctx['destination']=$dest;
        if($action==='classify'||$action==='read')akDiscover($p,$raw,$ctx);
        if($action==='classify') return ['kind'=>$kind];
        $token=adminCopyIdentity($m,$source,$validity,$uid,$dest,$mode);
        $ticket=adminReadTicket($token,$raw);
        if($action==='read') return ['kind'=>$kind,'ticket'=>$ticket,'raw'=>in_array($kind,['encrypted','signed'],true)&&$mode==='decrypt'?base64_encode($raw):null,'metadata'=>$ctx['metadata']];
        if(!in_array($action,['copy','key_check','key_learn'],true)) throw new Fault('ADMIN_ACTION_UNKNOWN');
        if(!is_string($q['ticket']??null)||!hash_equals($ticket,$q['ticket'])) throw new Fault('ADMIN_SOURCE_CHANGED_OR_TICKET_INVALID','imap');
        if($action==='key_learn'){if($mode!=='decrypt'||!in_array($kind,['encrypted','signed'],true)||!is_string($q['public_armor']??null))throw new Fault('ADMIN_KEY_LEARN_INVALID','pgp');$keys=akInspect($q['public_armor']);$ctx['type']='browser_decrypted';return ['observed'=>akStore($p,$keys,$ctx)];}
        if($action==='key_check'){akCheck($p,$q,$ctx,$token,$log,false);return ['recorded'=>true];}
        if(($mode==='encrypt'&&$kind!=='plain')||($mode==='decrypt'&&$kind!=='encrypted')) throw new Fault('ADMIN_SOURCE_FORMAT_UNSUPPORTED','pgp');
        $lock='ac:'.substr($token,0,60);
        if((int)query($p,'SELECT GET_LOCK(?,5)',[$lock])->fetchColumn()!==1) throw new Fault('ADMIN_COPY_LOCK_UNAVAILABLE');$locked=true;
        $row=query($p,'SELECT * FROM admin_imap_conversion_state WHERE conversion_token=?',[$token])->fetch(PDO::FETCH_ASSOC);
        if($mode==='decrypt')akCheck($p,$q,$ctx,$token,$log,true);
        if($row && $row['state']!=='pending') return adminCopyResult($p,$imap,$m,$token,$row,$log)+['already'=>true];
        if($mode==='decrypt') {
            if(!defined('ALLOW_ADMIN_PLAINTEXT_COPY')||ALLOW_ADMIN_PLAINTEXT_COPY!==true) throw new Fault('ADMIN_PLAINTEXT_COPY_DISABLED','pgp');
            if(!is_string($q['converted']??null)||strlen($q['converted'])>4*ceil(ADMIN_COPY_LIMIT/3)) throw new Fault('ADMIN_CONVERTED_MESSAGE_LIMIT','pgp');
            $converted=base64_decode($q['converted'],true);if($converted===false||$converted==='') throw new Fault('ADMIN_CONVERTED_MESSAGE_INVALID','pgp');
            adminMime($converted);
            $learn=$ctx;$learn['type']='browser_decrypted';akDiscover($p,$converted,$learn); // Never accept executable content as HTML; store opaque MIME only.
            if(adminKind($converted)==='encrypted') throw new Fault('ADMIN_DECRYPTION_OUTPUT_STILL_ENCRYPTED','pgp');
        } else {
            // Existing approved public keys and selected mailbox's persisted presentation flags.
            // Never use optional/plaintext fallback for a bulk encryption command.
            if(($m['pgp_encryption_policy']??null)==='disabled'||!in_array($m['pgp_protect_original_headers']??null,[1,'1'],true)||!in_array($m['pgp_sign_messages']??null,[0,'0'],true)) throw new Fault('ADMIN_ENCRYPTION_POLICY_INVALID','pgp');
            $outer='sf-admin-'.substr($token,0,48).'@'.substr(strrchr(OUTER_FROM,'@'),1);
            $converted=encryptedMessage($p,$m,$raw,$outer,$log);
        }
        if(strlen($converted)>ADMIN_COPY_LIMIT) throw new Fault('ADMIN_CONVERTED_MESSAGE_LIMIT','pgp');
        $digest=hash('sha256',$converted);
        if(!$row) query($p,'INSERT INTO admin_imap_conversion_state(conversion_token,imap_mailbox_id,source_folder,source_uidvalidity,source_uid,destination_folder,conversion_mode,operation_uuid) VALUES(?,?,?,?,?,?,?,?)',[$token,$mid,$source,$validity,$uid,$dest,$mode,$log->op]);
        $before=function()use($p,$token,$digest,$log,&$started) {
            if(query($p,"UPDATE admin_imap_conversion_state SET state='appending',destination_sha256=?,operation_uuid=? WHERE conversion_token=? AND state='pending'",[$digest,$log->op,$token])->rowCount()!==1) throw new Fault('ADMIN_COPY_STATE_CHANGED'); $started=true;
        };
        $reject=function()use($p,$token,&$started) {
            if(!$started)return;
            if(query($p,"UPDATE admin_imap_conversion_state SET state='pending' WHERE conversion_token=? AND state='appending'",[$token])->rowCount()!==1) throw new Fault('ADMIN_COPY_STATE_CHANGED');$started=false;
        };
        $audit=fn($event,$level)=>$log->write('imap',$level,$event,['folder'=>$dest,'admin_copy'=>true],$mid,$sid);
        $r=$imap->appendWithFolder($dest,$converted,$before,$reject,$audit);
        if($r['status']!=='OK') throw new Fault('ADMIN_COPY_APPEND_REJECTED','imap');
        // Acknowledged but not yet independently verified. Never retry APPEND after this point.
        if(query($p,"UPDATE admin_imap_conversion_state SET state='accepted_unverified',destination_uidvalidity=?,destination_uid=? WHERE conversion_token=? AND state='appending'",[$r['uidvalidity']??null,$r['uid']??null,$token])->rowCount()!==1) throw new Fault('ADMIN_COPY_ACCEPTANCE_WRITE_FAILED','imap','critical');
        $started=false;
        $row=query($p,'SELECT * FROM admin_imap_conversion_state WHERE conversion_token=?',[$token])->fetch(PDO::FETCH_ASSOC);
        return adminCopyResult($p,$imap,$m,$token,$row,$log)+['already'=>false];
    } catch(Throwable $e) {
        if($locked&&$token&&($started||($e instanceof Fault&&$e->event==='IMAP_PREMATURE_APPEND_OK'))) {
            try {query($p,"UPDATE admin_imap_conversion_state SET state='uncertain' WHERE conversion_token=? AND state IN ('pending','appending')",[$token]);}catch(Throwable $ignored){}
            $log->write('imap','critical','ADMIN_COPY_OUTCOME_UNCERTAIN',[],$mid,$sid);throw new Fault('ADMIN_COPY_OUTCOME_UNCERTAIN','imap','critical');
        }
        $log->fault($e,$mid,$sid);throw $e;
    } finally { if($imap)$imap->close();if($locked)try{query($p,'SELECT RELEASE_LOCK(?)',[$lock]);}catch(Throwable $ignored){} }
}
