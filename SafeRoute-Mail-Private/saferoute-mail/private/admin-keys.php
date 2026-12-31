<?php
declare(strict_types=1);
require_once __DIR__.'/pgp.php';
const ADMIN_KEY_LIMIT=1048576;
function akFail(string $code): never {throw new Fault($code,'pgp');}
function akFingerprint(mixed $s): string {if(!is_string($s)||!preg_match('/\A(?:[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})\z/D',$s))akFail('ADMIN_KEY_FINGERPRINT_INVALID');return strtoupper($s);}
function akIds(mixed $a): array {if(!is_array($a)||count($a)>64)akFail('ADMIN_KEY_IDS_INVALID');$out=[];foreach($a as $v){if(!is_string($v)||!preg_match('/\A[A-Fa-f0-9]{16}\z/D',$v))akFail('ADMIN_KEY_IDS_INVALID');if($v!=='0000000000000000')$out[]=strtoupper($v);}return array_values(array_unique($out));}
function akText(string $s,int $max): string {return substr(preg_replace('/[\x00-\x1f\x7f]/',' ', $s),0,$max);}
function akSender(mixed $s): string {if(!is_string($s)||strlen($s)>320||preg_match('/[\x00-\x1f\x7f]/',$s))akFail('ADMIN_SENDER_INVALID');return strtolower(trim($s));}
function akMetadata(string $raw): array {
    [$h,]=$a=parsePresentationHeaders($raw);
    $get=fn($k,$max)=>akText(adminMimeField($h,$k),$max);
    $from=$get('from',8192);$date=$get('date',255);$sender='';
    if(preg_match('/<([^<>\s]+@[^<>\s]+)>\s*$/D',$from,$m))$sender=$m[1];elseif(filter_var(trim($from),FILTER_VALIDATE_EMAIL))$sender=trim($from);
    $sender=strlen($sender)<=320&&filter_var($sender,FILTER_VALIDATE_EMAIL)?strtolower($sender):'';
    $ts=$date!==''?strtotime($date):false;
    return ['from'=>$from,'to'=>$get('to',8192),'cc'=>$get('cc',8192),'message_id'=>$get('message-id',998),'header_date'=>$date,'date_utc'=>$ts===false?null:gmdate('Y-m-d H:i:s',$ts),'sender'=>$sender];
}
function akHtmlText(string $s): string { $s=preg_replace('~<(script|style|head|template|noscript|iframe|object)\b[^>]*>[\s\S]*?</\1\s*>~i','',$s);$s=preg_replace('~<\s*br\b[^>]*>|</\s*(?:div|p|pre|li|tr|blockquote|section)\s*>~i',"\n",$s);return html_entity_decode(strip_tags($s),ENT_QUOTES|ENT_HTML5,'UTF-8'); }
function akPacketTag(string $s): int {if($s==='')return -1;$b=ord($s[0]);return !($b&128)?-1:(($b&64)?$b&63:($b>>2)&15);}
function akArmor(string $s): string {
    $crc=0xB704CE;for($i=0,$n=strlen($s);$i<$n;$i++){$crc^=ord($s[$i])<<16;for($j=0;$j<8;$j++){$crc<<=1;if($crc&0x1000000)$crc^=0x1864CFB;}}$crc&=0xFFFFFF;
    return "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n".chunk_split(base64_encode($s),64,"\n").'='.base64_encode(substr(pack('N',$crc),1))."\n-----END PGP PUBLIC KEY BLOCK-----\n";
}
// GPG inspection only, no import to the production encryption keyring, no secret packet storage.
function akInspect(string $input): array {
    if(strlen($input)>ADMIN_KEY_LIMIT||$input==='')akFail('ADMIN_KEY_SIZE_INVALID');
    if(str_contains($input,'-----BEGIN PGP PRIVATE KEY BLOCK-----'))akFail('SECRET_KEY_REJECTED');
    $armored=str_starts_with(ltrim($input),'-----BEGIN PGP PUBLIC KEY BLOCK-----');
    if($armored){$input=trim($input)."\n";if(!preg_match('/\A(?:-----BEGIN PGP PUBLIC KEY BLOCK-----\r?\n[\s\S]*?-----END PGP PUBLIC KEY BLOCK-----\s*)+\z/D',$input))akFail('ADMIN_PUBLIC_ARMOR_INVALID');}
    elseif(akPacketTag($input)!==6)akFail('ADMIN_PUBLIC_PACKET_INVALID');
    $home=tempKeyring();
    try {
        $packet=requireGpg(gpg($home,['--list-packets'],$input,4000000),'ADMIN_KEY_PACKET_INVALID');
        if(preg_match('/^:secret (?:sub )?key packet:/mi',$packet['stdout']))akFail('SECRET_KEY_REJECTED');
        // Permit only certificate packet types; do not retain arbitrary literal/encrypted payloads in a key bundle.
        if(preg_match_all('/^:([^:\r\n]+):/m',$packet['stdout'],$tags))foreach($tags[1] as $tag)if(!in_array($tag,['public key packet','public sub key packet','signature packet','user ID packet','attribute packet','user attribute packet','trust packet'],true))akFail('ADMIN_NON_CERTIFICATE_PACKET');
        $show=requireGpg(gpg($home,['--with-colons','--with-fingerprint','--with-subkey-fingerprint','--import-options','show-only','--dry-run','--import'],$input,4000000),'ADMIN_KEY_INSPECTION_FAILED');
        $keys=inspectKeys($show['stdout']);if(!$keys||count($keys)>16)akFail('ADMIN_KEY_COUNT_INVALID');
        $uids=[];$fp=null;$primary=false;
        foreach(explode("\n",$show['stdout']) as $line){$f=explode(':',$line);if($f[0]==='pub'){$primary=true;$fp=null;}elseif($f[0]==='fpr'&&$primary){$fp=strtoupper($f[9]??'');$primary=false;}elseif($f[0]==='uid'&&$fp!==null){$uid=preg_replace_callback('/\\\\x([0-9a-f]{2})/i',fn($m)=>chr(hexdec($m[1])),$f[9]??'');$uids[$fp][]=['value'=>akText($uid,2048),'validity'=>$f[1]??''];}}
        $out=[];$armor=$armored?$input:akArmor($input);
        foreach($keys as $k){$records=$k['records'];$fp=akFingerprint($records[0]['fingerprint']);foreach($records as $r){akFingerprint($r['fingerprint']);akIds([$r['key_id']]);}
            $out[]=['fingerprint'=>$fp,'armor'=>$armor,'sha256'=>hash('sha256',$armor),'records'=>$records,'uids'=>$uids[$fp]??[],'revoked'=>$records[0]['validity']==='r','expires'=>$records[0]['expires'],'created'=>$records[0]['created'],'ownertrust'=>'not_provided'];}
        return $out;
    } finally {removeTree($home);}
}
function akExtract(string $raw): array {
    $blocks=[];$count=0;
    $add=function(string $s)use(&$blocks){if(strlen($s)>ADMIN_KEY_LIMIT)akFail('ADMIN_KEY_SIZE_INVALID');$blocks[hash('sha256',$s)]=$s;if(count($blocks)>32)akFail('ADMIN_KEY_COUNT_INVALID');};
    $walk=function(string $r,int $depth)use(&$walk,&$count,$add){
        if($depth>16||++$count>400)akFail('ADMIN_KEY_MIME_LIMIT');[$h,$body]=parsePresentationHeaders($r);
        $ct=adminMimeField($h,'content-type');$cd=adminMimeField($h,'content-disposition');$type=strtolower(trim(explode(';',$ct)[0]?:'text/plain'));$enc=strtolower(adminMimeField($h,'content-transfer-encoding'));
        foreach($h['autocrypt']??[] as $line){$line=preg_replace('/\r?\n[ \t]+/',' ',$line);if(preg_match('/(?:^|;)\s*keydata\s*=\s*([A-Za-z0-9+\/= \t]+)(?:;|$)/i',$line,$m)){ $b=base64_decode(preg_replace('/\s+/','',$m[1]),true);if($b!==false&&akPacketTag($b)===6)$add($b);}}
        if(str_starts_with($type,'multipart/')){
            if(!in_array($enc,['','7bit','8bit','binary'],true)||!preg_match('/(?:^|;)\s*boundary\s*=\s*(?:"([^"\r\n]+)"|([^;\s]+))/i',$ct,$m))akFail('ADMIN_KEY_MIME_INVALID');$b=$m[1]!==''?$m[1]:($m[2]??'');if($b===''||strlen($b)>70)akFail('ADMIN_KEY_MIME_INVALID');
            preg_match_all('/(?:^|\r?\n)--'.preg_quote($b,'/').'(--)?[ \t]*(?:\r?\n|$)/',$body,$matches,PREG_SET_ORDER|PREG_OFFSET_CAPTURE);$prev=null;$closed=false;foreach($matches as $m){if($prev!==null)$walk(substr($body,$prev,$m[0][1]-$prev),$depth+1);if(($m[1][0]??'')==='--'){$closed=true;break;}$prev=$m[0][1]+strlen($m[0][0]);}if(!$closed)akFail('ADMIN_KEY_MIME_INVALID');return;
        }
        if($enc==='base64'){$body=base64_decode($body,true);if($body===false)akFail('ADMIN_KEY_MIME_INVALID');}elseif($enc==='quoted-printable')$body=quoted_printable_decode($body);elseif(!in_array($enc,['','7bit','8bit','binary'],true))akFail('ADMIN_KEY_MIME_INVALID');
        if($type==='message/rfc822'){$walk($body,$depth+1);return;}
        if($type==='text/html')$body=akHtmlText($body);
        if(str_contains($body,'-----BEGIN PGP PUBLIC KEY BLOCK-----')){preg_match_all('/-----BEGIN PGP PUBLIC KEY BLOCK-----\r?\n[\s\S]*?-----END PGP PUBLIC KEY BLOCK-----/',$body,$m);foreach($m[0] as $v)$add($v);if(count($m[0])!==substr_count($body,'-----BEGIN PGP PUBLIC KEY BLOCK-----'))akFail('ADMIN_PUBLIC_ARMOR_INVALID');}
        elseif(akPacketTag($body)===6&&!str_starts_with($type,'text/')&&preg_match('/(?:application\/(?:pgp|octet-stream)|\.(?:asc|pgp|gpg|key)(?:"|;|$))/i',$ct.';'.$cd))$add($body);
    };$walk($raw,0);return array_values($blocks);
}
function akStore(PDO $p,array $keys,array $ctx): int {
    $n=0;$p->beginTransaction();try{foreach($keys as $k){$meta=$k;unset($meta['armor']);
        query($p,'INSERT INTO admin_pgp_certificates(fingerprint,material_sha256,public_armor,key_metadata) VALUES(?,?,?,?) ON DUPLICATE KEY UPDATE id=LAST_INSERT_ID(id),last_seen=UTC_TIMESTAMP(6),key_metadata=VALUES(key_metadata)',[$k['fingerprint'],$k['sha256'],$k['armor'],json_encode($meta,JSON_THROW_ON_ERROR|JSON_INVALID_UTF8_SUBSTITUTE)]);
        $id=$p->lastInsertId();foreach($k['records'] as $r)query($p,'INSERT IGNORE INTO admin_pgp_key_ids(certificate_id,key_id,fingerprint) VALUES(?,?,?)',[$id,strtoupper($r['key_id']),$r['fingerprint']]);
        $identity=hash('sha256',json_encode([$id,$ctx['type'],$ctx['mailbox']??null,$ctx['host']??null,$ctx['username']??null,$ctx['folder']??null,$ctx['validity']??null,$ctx['uid']??null,$ctx['sha256']??null,$ctx['repository']??null,$ctx['lookup_kind']??null,$ctx['lookup_value']??null],JSON_THROW_ON_ERROR|JSON_INVALID_UTF8_SUBSTITUTE));
        $m=$ctx['metadata']??[];
        query($p,'INSERT INTO admin_pgp_observations(certificate_id,observation_hash,source_type,imap_mailbox_id,imap_server_host,imap_username,source_folder,source_uidvalidity,source_uid,source_message_sha256,message_id,message_from,message_to,message_cc,header_date,header_date_utc,repository_id,lookup_kind,lookup_value,repository_evidence) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE last_seen=UTC_TIMESTAMP(6)',[$id,$identity,$ctx['type'],$ctx['mailbox']??null,$ctx['host']??null,$ctx['username']??null,$ctx['folder']??null,$ctx['validity']??null,$ctx['uid']??null,$ctx['sha256']??null,$m['message_id']??null,$m['from']??null,$m['to']??null,$m['cc']??null,$m['header_date']??null,$m['date_utc']??null,$ctx['repository']??null,$ctx['lookup_kind']??null,$ctx['lookup_value']??null,$ctx['evidence']??null]);$n++;
    }$p->commit();return $n;}catch(Throwable $e){if($p->inTransaction())$p->rollBack();throw $e;}
}
function akSource(array $m,string $folder,string $validity,string $uid,string $raw,string $type='imap'): array {return ['type'=>$type,'mailbox'=>(int)$m['imap_mailbox_id'],'host'=>$m['hostname'],'username'=>$m['username'],'folder'=>$folder,'validity'=>$validity,'uid'=>$uid,'sha256'=>hash('sha256',$raw),'metadata'=>akMetadata($raw)];}
function akDiscover(PDO $p,string $raw,array $ctx): int {$keys=[];foreach(akExtract($raw) as $input)array_push($keys,...akInspect($input));return $keys?akStore($p,$keys,$ctx):0;}
function akCandidates(PDO $p,array $ids,string $sender): array {
    if(!$ids)return [];$marks=implode(',',array_fill(0,count($ids),'?'));
    $sql="SELECT DISTINCT c.id,c.fingerprint,c.material_sha256,c.public_armor,c.key_metadata,c.last_seen,t.decision FROM admin_pgp_key_ids k JOIN admin_pgp_certificates c ON c.id=k.certificate_id LEFT JOIN admin_pgp_trust_decisions t ON t.fingerprint=c.fingerprint AND t.sender_claim=? WHERE k.key_id IN ($marks) ORDER BY c.last_seen DESC,c.id DESC LIMIT 65";
    $rows=query($p,$sql,array_merge([$sender],$ids))->fetchAll(PDO::FETCH_ASSOC);if(array_sum(array_map(fn($r)=>strlen($r['public_armor']),$rows))>5000000)akFail('ADMIN_KEY_CANDIDATE_SIZE_LIMIT');if(count($rows)>64)akFail('ADMIN_KEY_CANDIDATE_LIMIT');
    foreach($rows as &$r){$r['metadata']=json_decode($r['key_metadata'],true,32,JSON_THROW_ON_ERROR);unset($r['key_metadata']);$r['sources']=query($p,'SELECT DISTINCT o.source_type,o.repository_evidence,r.display_name AS repository,o.lookup_kind FROM admin_pgp_observations o LEFT JOIN admin_pgp_repositories r ON r.id=o.repository_id WHERE o.certificate_id=? LIMIT 20',[$r['id']])->fetchAll(PDO::FETCH_ASSOC);}
    return $rows;
}
function akRepositoryURL(array $r,string $kind,string $value): string {
    // Registry is data-driven within two audited adapters; DB cannot turn this into an arbitrary URL fetcher.
    $base=$r['base_url'];$method=$r['retrieval_method'];
    if($kind==='fingerprint')$value=akFingerprint($value);elseif($kind==='keyid'){$ids=akIds([$value]);if(!$ids)akFail('ADMIN_KEY_IDS_INVALID');$value=$ids[0];}elseif($kind==='email'){if(!filter_var($value,FILTER_VALIDATE_EMAIL)||strlen($value)>254)akFail('ADMIN_SENDER_INVALID');}else akFail('ADMIN_REPOSITORY_LOOKUP_INVALID');
    if(!in_array($kind,explode(',',$r['lookup_methods']),true))akFail('ADMIN_REPOSITORY_LOOKUP_UNSUPPORTED');
    if($method==='vks_https'&&$base==='https://keys.openpgp.org')return $base.'/vks/v1/by-'.$kind.'/'.rawurlencode($value);
    if($method==='hkp_https'&&$base==='https://keyserver.ubuntu.com'&&$kind!=='email')return $base.'/pks/lookup?op=get&search=0x'.rawurlencode($value);
    akFail('ADMIN_REPOSITORY_NOT_ALLOWLISTED');
}
function akFetch(string $url): array {
    // cPanel may restrict outbound HTTPS. No redirects, cookies, proxy credentials or disabled TLS checks.
    $ctx=stream_context_create(['http'=>['method'=>'GET','timeout'=>8,'follow_location'=>0,'max_redirects'=>0,'ignore_errors'=>true,'header'=>"Accept: application/pgp-keys, text/plain\r\nUser-Agent: SecureForwarderAdmin/4\r\nConnection: close\r\n"],'ssl'=>['verify_peer'=>true,'verify_peer_name'=>true,'allow_self_signed'=>false]]);
    $fp=@fopen($url,'rb',false,$ctx);if(!$fp)akFail('ADMIN_REPOSITORY_CONNECTION_FAILED');
    try{$info=stream_get_meta_data($fp);$status=0;foreach($info['wrapper_data']??[] as $line)if(preg_match('/^HTTP\/\S+ (\d{3}) /',$line,$m))$status=(int)$m[1];if($status===404)return ['status'=>'not_found'];if($status!==200)akFail('ADMIN_REPOSITORY_HTTP_FAILED');$data='';$deadline=microtime(true)+12;while(!feof($fp)){if(microtime(true)>$deadline)akFail('ADMIN_REPOSITORY_TIMEOUT');$s=fread($fp,65536);if($s===false||($s===''&&!feof($fp)))akFail('ADMIN_REPOSITORY_READ_FAILED');$data.=$s;if(strlen($data)>ADMIN_KEY_LIMIT)akFail('ADMIN_KEY_SIZE_INVALID');}return ['status'=>'found','data'=>$data];}finally{fclose($fp);}
}
function akRepositoryLookup(PDO $p,array $q): array {
    if(!defined('ENABLE_ADMIN_KEY_REPOSITORIES')||ENABLE_ADMIN_KEY_REPOSITORIES!==true)akFail('ADMIN_REPOSITORIES_DISABLED');
    $code=$q['repository']??null;$kind=$q['kind']??null;$value=$q['value']??null;if(!is_string($code)||!is_string($kind)||!is_string($value)||strlen($value)>320)akFail('ADMIN_REPOSITORY_LOOKUP_INVALID');
    $r=query($p,'SELECT * FROM admin_pgp_repositories WHERE repository_code=? AND enabled=1',[$code])->fetch(PDO::FETCH_ASSOC);if(!$r)akFail('ADMIN_REPOSITORY_NOT_FOUND');
    $url=akRepositoryURL($r,$kind,$value);$got=akFetch($url);if($got['status']!=='found')return ['status'=>'not_found','count'=>0];
    $keys=akInspect($got['data']);$match=array_values(array_filter($keys,function($k)use($kind,$value){if($kind==='email'){foreach($k['uids'] as $u)if(str_contains(strtolower($u['value']),'<'.strtolower($value).'>')||strtolower($u['value'])===strtolower($value))return true;return false;}foreach($k['records'] as $r)if(strtoupper($r[$kind==='keyid'?'key_id':'fingerprint'])===strtoupper($value))return true;return false;}));
    if(!$match)akFail('ADMIN_REPOSITORY_KEY_MISMATCH');
    // Store all returned public certificates and provenance; only exact lookup matches are offered for use.
    $count=akStore($p,$keys,['type'=>'repository','repository'=>(int)$r['id'],'lookup_kind'=>$kind,'lookup_value'=>$value,'evidence'=>$r['trust_evidence']]);
    $ids=[];foreach($match as $k)foreach($k['records'] as $record)$ids[]=strtoupper($record['key_id']);return ['status'=>'found','count'=>$count,'candidates'=>akCandidates($p,akIds(array_values(array_unique($ids))),akSender($q['sender']??''))];
}
function akDecision(PDO $p,array $q): array {$fp=akFingerprint($q['fingerprint']??null);$sender=akSender($q['sender']??'');$decision=$q['decision']??null;if(!in_array($decision,['trusted','use_untrusted','rejected'],true)||($decision==='trusted'&&!filter_var($sender,FILTER_VALIDATE_EMAIL)))akFail('ADMIN_KEY_TRUST_DECISION_INVALID');if(!query($p,'SELECT id FROM admin_pgp_certificates WHERE fingerprint=? LIMIT 1',[$fp])->fetchColumn())akFail('ADMIN_KEY_NOT_FOUND');query($p,'INSERT INTO admin_pgp_trust_decisions(fingerprint,sender_claim,decision,decided_by) VALUES(?,?,?,?) ON DUPLICATE KEY UPDATE decision=VALUES(decision),decided_by=VALUES(decided_by),decided_at=UTC_TIMESTAMP(6)',[$fp,$sender,$decision,substr((string)($_SERVER['REMOTE_USER']??'unknown'),0,255)]);return ['saved'=>true];}
// A client assertion is useful for audit, not server-independent proof of decryption or verification.
function akCheck(PDO $p,array $q,array $ctx,string $token,Logger $log,bool $copy): void {
    $v=$q['verification']??null;if(!is_array($v))akFail('ADMIN_VERIFICATION_METADATA_REQUIRED');
    $outcome=$v['outcome']??null;if(!in_array($outcome,['verified','unsigned','missing_signer','invalid','blocked','verify_only'],true))akFail('ADMIN_VERIFICATION_OUTCOME_INVALID');
    $signers=akIds($v['signerIDs']??[]);$missing=akIds($v['missingSignerIDs']??[]);$recipients=akIds($v['recipientIDs']??[]);
    $fingerprints=$v['signerFingerprints']??[];if(!is_array($fingerprints)||count($fingerprints)>64)akFail('ADMIN_KEY_FINGERPRINT_INVALID');$fingerprints=array_values(array_unique(array_map('akFingerprint',$fingerprints)));
    $candidates=$v['candidateFingerprints']??[];if(!is_array($candidates)||count($candidates)>64)akFail('ADMIN_KEY_FINGERPRINT_INVALID');$candidates=array_values(array_unique(array_map('akFingerprint',$candidates)));$missingRecipients=akIds($v['missingRecipientIDs']??[]);
    if(array_diff($missing,$signers))akFail('ADMIN_VERIFICATION_METADATA_INVALID');
    if($copy){if(!in_array($outcome,['verified','unsigned','missing_signer'],true))akFail('ADMIN_SIGNATURE_COPY_BLOCKED');if($outcome==='verified'&&(!$signers||$missing||!$fingerprints))akFail('ADMIN_VERIFICATION_METADATA_INVALID');if($outcome==='unsigned'&&($signers||$missing||$fingerprints))akFail('ADMIN_VERIFICATION_METADATA_INVALID');if($outcome==='missing_signer'){
        if(!defined('ALLOW_ADMIN_UNVERIFIED_SIGNATURE_COPY')||ALLOW_ADMIN_UNVERIFIED_SIGNATURE_COPY!==true||($v['account_scan_complete']??false)!==true||!$missing)akFail('ADMIN_OPPORTUNISTIC_COPY_DISABLED');
        // A known but rejected / unavailable / revoked key is not a missing key. Query all catalog versions.
        if(akCandidates($p,$missing,$ctx['metadata']['sender']))akFail('ADMIN_KNOWN_SIGNER_REQUIRES_VERIFICATION');
    }}
    $code=$v['failureCode']??null;if($code!==null&&(!is_string($code)||!preg_match('/\A[A-Z0-9_]{3,100}\z/D',$code)))akFail('ADMIN_VERIFICATION_METADATA_INVALID');
    $trust=[];foreach($fingerprints as $fp){$decision=query($p,'SELECT decision FROM admin_pgp_trust_decisions WHERE fingerprint=? AND sender_claim=?',[$fp,$ctx['metadata']['sender']])->fetchColumn();$trust[$fp]=$decision?:'unreviewed';if($copy&&$decision==='rejected')akFail('ADMIN_SIGNATURE_COPY_BLOCKED');}
    $metadata=['failureCode'=>$code,'local_trust_decisions'=>$trust,'signerIDs'=>$signers,'missingSignerIDs'=>$missing,'recipientIDs'=>$recipients,'signerFingerprints'=>$fingerprints,'candidateFingerprints'=>$candidates,'missingRecipientIDs'=>$missingRecipients,'account_scan_complete'=>($v['account_scan_complete']??false)===true,'client_assertion'=>true];
    query($p,'INSERT INTO admin_pgp_conversion_checks(conversion_token,imap_mailbox_id,source_folder,source_uidvalidity,source_uid,destination_folder,source_message_sha256,sender_claim,header_date_utc,outcome,signature_metadata,operation_uuid) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',[$token,$ctx['mailbox'],$ctx['folder'],$ctx['validity'],$ctx['uid'],$ctx['destination'],$ctx['sha256'],$ctx['metadata']['sender']?:null,$ctx['metadata']['date_utc'],$outcome,json_encode($metadata,JSON_THROW_ON_ERROR),$log->op]);
}

function akHistory(PDO $p,int $mailbox,string $source,string $validity,string $destination): array {
    $rows=query($p,"WITH ranked AS (SELECT c.*,ROW_NUMBER() OVER(PARTITION BY conversion_token ORDER BY id DESC) AS rn FROM admin_pgp_conversion_checks c WHERE imap_mailbox_id=? AND source_folder=? AND source_uidvalidity=? AND destination_folder=?) SELECT ranked.source_uid,ranked.sender_claim,ranked.header_date_utc,ranked.outcome,ranked.signature_metadata,s.state AS copy_state FROM ranked LEFT JOIN admin_imap_conversion_state s ON s.conversion_token=ranked.conversion_token WHERE rn=1 AND outcome IN ('missing_signer','invalid','blocked') ORDER BY ranked.source_uid LIMIT 5001",[$mailbox,$source,$validity,$destination])->fetchAll(PDO::FETCH_ASSOC);
    if(count($rows)>5000)akFail('ADMIN_HISTORY_LIMIT');foreach($rows as &$r){$r['metadata']=json_decode($r['signature_metadata'],true,32,JSON_THROW_ON_ERROR);unset($r['signature_metadata']);}return $rows;
}
