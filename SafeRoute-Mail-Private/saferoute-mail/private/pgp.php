<?php
declare(strict_types=1);
require_once __DIR__.'/common.php';
require_once __DIR__.'/mime-presentation.php';
// Nonblocking pipes avoid deadlocks; plaintext never written to application temp files.
function processRun(array $cmd,string $input,int $timeout,int $maxOutput): array {
    $proc=@proc_open($cmd,[0=>['pipe','r'],1=>['pipe','w'],2=>['pipe','w']],$pipes,null,['PATH'=>'/usr/bin:/bin','HOME'=>PRIVATE_ROOT,'LANG'=>'C','LC_ALL'=>'C']);
    if(!is_resource($proc)) throw new Fault('PROCESS_START_FAILED','pgp','critical');
    $out=''; $err=''; $offset=0; $deadline=microtime(true)+$timeout; $status=null;
    try {
        foreach($pipes as $f) stream_set_blocking($f,false);
        while(true) {
            if(microtime(true)>$deadline) throw new Fault('PROCESS_TIMEOUT','pgp');
            if(isset($pipes[0]) && $offset>=strlen($input)) { fclose($pipes[0]); unset($pipes[0]); }
            $read=[]; foreach([1,2] as $i) if(isset($pipes[$i])) $read[]=$pipes[$i];
            $write=isset($pipes[0])?[$pipes[0]]:[]; $except=null;
            if($read||$write) { $n=@stream_select($read,$write,$except,0,200000); if($n===false) throw new Fault('PROCESS_STREAM_SELECT_FAILED','pgp'); }
            else usleep(10000);
            foreach($write as $f) { $n=@fwrite($f,substr($input,$offset,65536)); if($n===false) throw new Fault('PROCESS_INPUT_FAILED','pgp'); $offset+=$n; }
            foreach([1,2] as $i) if(isset($pipes[$i]) && in_array($pipes[$i],$read,true)) {
                $chunk=fread($pipes[$i],65536); if($chunk===false) throw new Fault('PROCESS_OUTPUT_FAILED','pgp');
                if($i===1) $out.=$chunk; else $err.=$chunk;
                if(strlen($out)>$maxOutput || strlen($err)>1048576) throw new Fault('PROCESS_OUTPUT_LIMIT','pgp');
                if(feof($pipes[$i])) { fclose($pipes[$i]); unset($pipes[$i]); }
            }
            if($status===null || $status['running']) $status=proc_get_status($proc);
            if(!$status['running'] && !isset($pipes[1]) && !isset($pipes[2])) break;
        }
        foreach($pipes as $f) fclose($f); $pipes=[];
        $close=proc_close($proc); $proc=null;
        return ['exit'=>$status['exitcode']>=0?$status['exitcode']:$close,'stdout'=>$out,'stderr'=>$err];
    } finally { foreach($pipes as $f) if(is_resource($f)) fclose($f); if(is_resource($proc)) { @proc_terminate($proc,9); @proc_close($proc); } }
}
function gpg(string $home,array $args,string $input='',int $max=MAX_GPG_OUTPUT): array {
    return processRun(array_merge([GPG_EXECUTABLE,'--homedir',$home,'--no-options','--batch','--no-tty','--no-autostart','--no-auto-key-locate','--no-auto-key-retrieve','--status-fd','2'],$args),$input,GPG_TIMEOUT,$max);
}
function gpgStatus(array $r): array { preg_match_all('/^\[GNUPG:\] ([A-Z_]+)(?: |$)/m',$r['stderr'],$m); return array_values(array_unique($m[1])); }
function requireGpg(array $r,string $event): array { if($r['exit']!==0) throw new Fault($event,'pgp','error',['exit_code'=>$r['exit'],'gpg_status'=>gpgStatus($r)]); return $r; }
function armorBytes(string $a): string {
    if(strlen($a)>1048576 || !preg_match('/\A-----BEGIN PGP PUBLIC KEY BLOCK-----\r?\n(?:[A-Za-z][^\r\n]*:\s*[^\r\n]*\r?\n)*\r?\n([A-Za-z0-9+\/=\r\n]+?)\r?\n(?:=[A-Za-z0-9+\/]{4}\r?\n)?-----END PGP PUBLIC KEY BLOCK-----\s*\z/D',$a,$m)) throw new Fault('PUBLIC_KEY_ARMOR_INVALID','pgp');
    $b=base64_decode(preg_replace('/\s+/','',$m[1]),true); if($b===false || $b==='') throw new Fault('PUBLIC_KEY_BASE64_INVALID','pgp'); return $b;
}
function inspectKeys(string $colon): array {
    $keys=[]; $current=null; $index=null;
    foreach(explode("\n",$colon) as $line) { $f=explode(':',$line); $type=$f[0]??'';
        if($type==='sec'||$type==='ssb') throw new Fault('SECRET_KEY_REJECTED','pgp');
        if($type==='pub'||$type==='sub') { if($type==='pub') { $keys[]=['records'=>[]]; $current=count($keys)-1; } if($current===null) throw new Fault('PUBLIC_KEY_LIST_INVALID','pgp');
            $keys[$current]['records'][]=['type'=>$type,'validity'=>$f[1]??'','bits'=>(int)($f[2]??0),'algorithm'=>$f[3]??'','key_id'=>$f[4]??'','created'=>(int)($f[5]??0),'expires'=>(int)($f[6]??0),'flags'=>$f[11]??'','curve'=>$f[16]??'','fingerprint'=>'']; $index=count($keys[$current]['records'])-1;
        } elseif($type==='fpr' && $current!==null && $index!==null && $keys[$current]['records'][$index]['fingerprint']==='') $keys[$current]['records'][$index]['fingerprint']=strtoupper($f[9]??'');
    }
    return $keys;
}
function usableKey(array $k): bool { return !in_array($k['validity'],['r','e','d','i'],true) && !str_contains($k['flags'],'D') && $k['created']>0 && $k['created']<=time() && ($k['expires']===0 || $k['expires']>time()); }
function importPublicKey(string $home,string $armor,?string $expected=null): array {
    $bytes=armorBytes($armor); $hash=hash('sha256',$bytes);
    // Inspect packet types before importing; never accept secret-key exports or additional primary keys.
    $packets=requireGpg(gpg($home,['--list-packets'],$armor,4000000),'PGP_PACKET_INSPECTION_FAILED');
    if(preg_match('/^:secret (?:sub )?key packet:/mi',$packets['stdout'])) throw new Fault('SECRET_KEY_REJECTED','pgp');
    $show=requireGpg(gpg($home,['--with-colons','--import-options','show-only','--dry-run','--import'],$armor,4000000),'PGP_PUBLIC_KEY_INSPECTION_FAILED');
    $keys=inspectKeys($show['stdout']);
    if(count($keys)!==1 || !preg_match('/\A[A-F0-9]{40}\z/',$keys[0]['records'][0]['fingerprint'])) throw new Fault('PGP_EXPECTED_SINGLE_V4_KEY','pgp');
    $fp=$keys[0]['records'][0]['fingerprint']; if($expected!==null && !hash_equals(strtoupper($expected),$fp)) throw new Fault('PGP_FINGERPRINT_MISMATCH','pgp');
    requireGpg(gpg($home,['--import'],$armor,4000000),'PGP_IMPORT_FAILED');
    $list=requireGpg(gpg($home,['--with-colons','--with-fingerprint','--with-subkey-fingerprint','--list-keys',$fp], '',4000000),'PGP_LIST_FAILED');
    $keys=inspectKeys($list['stdout']); if(count($keys)!==1 || $keys[0]['records'][0]['fingerprint']!==$fp) throw new Fault('PGP_IMPORTED_KEY_MISMATCH','pgp');
    return ['fingerprint'=>$fp,'hash'=>$hash,'records'=>$keys[0]['records']];
}
function chooseEncryptionKey(array $records): array {
    if(!$records || !usableKey($records[0])) throw new Fault('PGP_PRIMARY_KEY_INVALID','pgp');
    $eligible=array_values(array_filter($records,fn($k)=>usableKey($k) && str_contains($k['flags'],'e') && preg_match('/\A[A-F0-9]{40}\z/',$k['fingerprint']) && in_array($k['algorithm'],['1','2','18'],true) && ($k['algorithm']==='18'||$k['bits']>=2048)));
    usort($eligible,fn($a,$b)=>($b['type']==='sub')<=>($a['type']==='sub') ?: $b['created']<=>$a['created'] ?: strcmp($a['fingerprint'],$b['fingerprint']));
    if(!$eligible) throw new Fault('PGP_NO_USABLE_ENCRYPTION_KEY','pgp'); return $eligible[0];
}
function tempKeyring(): string { $root=PRIVATE_ROOT.'/gnupg'; ensurePrivateDir($root); $home=$root.'/op-'.bin2hex(random_bytes(12)); ensurePrivateDir($home); return $home; }
function mimeEntity(string $raw): string {
    // Base64 of complete .eml preserves exact bytes, including original signed headers and LF/CRLF.
    return "Content-Type: application/octet-stream; name=\"original.eml\"\r\nContent-Disposition: attachment; filename=\"original.eml\"\r\nContent-Transfer-Encoding: base64\r\n\r\n".chunk_split(base64_encode($raw),76,"\r\n");
}
function encryptPayload(string $home,string $payload,array $fingerprints): array {
    $args=['--trust-model','always','--armor','--cipher-algo','AES256','--compress-algo','none','--force-mdc','--output','-'];
    foreach(array_unique($fingerprints) as $fp) $args=array_merge($args,['--recipient',$fp.'!']);
    $args[]='--encrypt'; $r=requireGpg(gpg($home,$args,$payload),'PGP_ENCRYPT_FAILED');
    if(!in_array('END_ENCRYPTION',gpgStatus($r),true)||!str_starts_with($r['stdout'],'-----BEGIN PGP MESSAGE-----')) throw new Fault('PGP_ENCRYPT_STATUS_INVALID','pgp'); return $r;
}
function wrapMessage(string $armor,string $destination,string $messageId,string $format,string $subject,array $headers=[]): string {
    if(!preg_match('/\A[\x20-\x7e]{1,120}\z/',$subject)) throw new Fault('OUTER_SUBJECT_INVALID','pgp');
    $from=validAddress(OUTER_FROM); $to=validAddress($destination); $b='pgp-'.bin2hex(random_bytes(18));
    $a=str_replace("\n","\r\n",str_replace("\r\n","\n",$armor));
    $defaults=['from'=>"From: <$from>",'to'=>"To: <$to>",'date'=>'Date: '.gmdate('D, d M Y H:i:s').' +0000','subject'=>"Subject: $subject"];
    $h=implode("\r\n",array_replace($defaults,$headers))."\r\nMessage-ID: <$messageId>\r\nMIME-Version: 1.0\r\n";
    if($format==='encrypted_eml') return $h."Content-Type: application/octet-stream; name=\"original.eml.asc\"\r\nContent-Disposition: attachment; filename=\"original.eml.asc\"\r\nContent-Transfer-Encoding: 7bit\r\n\r\n".$a;
    return $h."Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\";\r\n boundary=\"$b\"\r\n\r\n--$b\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n\r\n--$b\r\nContent-Type: application/octet-stream; name=\"encrypted.asc\"\r\nContent-Disposition: inline; filename=\"encrypted.asc\"\r\nContent-Transfer-Encoding: 7bit\r\n\r\n".$a."\r\n--$b--\r\n";
}
function encryptedMessage(PDO $p,array $m,string $raw,string $outerId,Logger $log): string {
    $id=(int)$m['imap_mailbox_id']; $home=tempKeyring(); $selected=[];
    try {
        $keys=query($p,'SELECT * FROM vw_imap_mailbox_pgp_encryption_keys WHERE imap_mailbox_id=? ORDER BY key_role,is_preferred DESC,pgp_public_key_id',[$id])->fetchAll(PDO::FETCH_ASSOC);
        if(!array_filter($keys,fn($k)=>$k['key_role']==='recipient')) throw new Fault('PGP_NO_APPROVED_RECIPIENT','pgp');
        if(count($keys)>20) throw new Fault('PGP_RECIPIENT_LIMIT','pgp');
        // All eligible, approved keys must work; never silently drop a recovery or rotation key.
        foreach($keys as $k) {
            if((int)$k['key_version']!==4) throw new Fault('PGP_KEY_VERSION_UNSUPPORTED','pgp');
            $i=importPublicKey($home,$k['public_key_armored'],$k['fingerprint']);
            if(!hash_equals(strtolower($k['key_material_sha256']),$i['hash'])) throw new Fault('PGP_KEY_MATERIAL_HASH_MISMATCH','pgp');
            $sel=chooseEncryptionKey($i['records']); $selected[]=$sel['fingerprint'];
            $log->write('pgp','debug','PGP_KEY_SELECTED',['primary_fingerprint'=>$i['fingerprint'],'encryption_fingerprint'=>$sel['fingerprint'],'algorithm'=>$sel['algorithm'],'key_role'=>$k['key_role']],$id);
            foreach([$i['records'][0],$sel] as $r) if($r['expires']>0 && $r['expires']-time()<PGP_EXPIRY_WARNING_DAYS*86400) $log->write('pgp','warning','PGP_KEY_EXPIRING',['fingerprint'=>$r['fingerprint'],'expires_utc'=>gmdate('c',$r['expires'])],$id);
        }
        $presentation=preparePresentation($m,$raw); $payload=$presentation['payload'];
        $r=encryptPayload($home,$payload,$selected); $wrapped=wrapMessage($r['stdout'],$m['email_address'],$outerId,$m['pgp_encryption_format'],$m['pgp_outer_subject'],$presentation['headers']);
        $log->write('pgp','status','PGP_ENCRYPTED',['encapsulated'=>$presentation['encapsulated'],'visible_headers'=>array_keys($presentation['headers']),'original_bytes'=>strlen($raw),'encrypted_bytes'=>strlen($wrapped),'cipher'=>'AES256','integrity'=>'MDC','recipient_fingerprints'=>$selected,'sha256'=>hash('sha256',$wrapped),'gpg_status'=>gpgStatus($r)],$id);
        return $wrapped;
    } finally { removeTree($home); }
}
