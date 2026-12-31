#!/opt/alt/php82/usr/bin/php
<?php
declare(strict_types=1);
// Generic CGI, not an ordinary PHP web handler. Directory Privacy MUST protect it.
if(PHP_SAPI!=='cli'||empty($_SERVER['REMOTE_USER'])||!in_array(strtolower((string)($_SERVER['HTTPS']??'')), ['on','1'],true)) { echo "Status: 403 Forbidden\r\nContent-Type: text/plain; charset=UTF-8\r\nCache-Control: no-store\r\n\r\nDenied: HTTPS and cPanel Directory Privacy required.\n"; exit(0); }
if(($_SERVER['REQUEST_METHOD']??'')==='GET' && ($_SERVER['QUERY_STRING']??'')==='guide=1') {
    $privateRoot = (require dirname(__DIR__).'/saferoute-paths.php')['runtime'];
    require_once $privateRoot.'/guides.php';
    echo "Content-Type: application/javascript; charset=UTF-8\r\nCache-Control: no-store\r\n\r\n";
    echo '(()=>{const base='.json_encode(guideBase()).';const css=document.createElement("link"),js=document.createElement("script");
        css.rel="stylesheet";css.href=base+"context-help.css";js.src=base+"context-help.js";js.dataset.page="diagnostic";document.head.append(css,js)})();';
    exit;
}
echo "Content-Type: text/plain; charset=UTF-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Robots-Tag: noindex, nofollow\r\n\r\n";
ini_set('display_errors','0'); ini_set('log_errors','0');
$stage='bootstrap';
register_shutdown_function(static function() use (&$stage): void {
    $e=error_get_last();
    if($e && in_array($e['type'],[E_ERROR,E_PARSE,E_CORE_ERROR,E_COMPILE_ERROR,E_USER_ERROR],true)) {
        echo "FATAL: ".$stage." | ".basename($e['file']).":".$e['line']." | PHP error type ".$e['type'].PHP_EOL;
    }
});
try {
    $privateRoot = (require dirname(__DIR__).'/saferoute-paths.php')['runtime'];
    require $privateRoot.'/delivery.php';
    $log=new Logger(null,uuid());
} catch(Throwable $e) {
    echo 'FAILED: bootstrap | '.get_class($e).' | '.basename($e->getFile()).':'.$e->getLine().PHP_EOL;
    exit(0);
}
$stage='request';
function param(array $a,string $k): string { if(!isset($a[$k])||!is_string($a[$k])) throw new Fault('ADMIN_PARAMETER_INVALID'); return $a[$k]; }
function showLine(string $s): void { echo $s.PHP_EOL; }
function importAdmin(PDO $p,string $armor,string $expected,Logger $log): void {
    if(!preg_match('/\A[A-Fa-f0-9]{40}\z/',$expected)) throw new Fault('ADMIN_FINGERPRINT_INVALID','pgp');
    $home=tempKeyring();
    try { $i=importPublicKey($home,$armor,strtoupper($expected)); $primary=$i['records'][0];
        // New key only: refresh/revocation needs an explicit reviewed migration, not silent overwrites.
        $p->beginTransaction();
        if(query($p,'SELECT id FROM pgp_public_keys WHERE fingerprint=? FOR UPDATE',[$i['fingerprint']])->fetchColumn()) throw new Fault('PGP_KEY_ALREADY_REGISTERED_REVIEW_REFRESH','pgp');
        query($p,'INSERT INTO pgp_public_keys(fingerprint,key_version,key_id,public_key_armored,key_material_sha256,public_key_algorithm,key_bits,elliptic_curve,key_created_at,key_expires_at,is_revoked,is_disabled,verification_method,verified_at,verified_by,last_refreshed_at) VALUES(?,4,?,?,?,?,?,?,?,?,?,0,\'manual_fingerprint\',UTC_TIMESTAMP(),?,UTC_TIMESTAMP())',[$i['fingerprint'],$primary['key_id'],$armor,$i['hash'],$primary['algorithm'],$primary['bits'],$primary['curve']?:null,gmdate('Y-m-d H:i:s',$primary['created']),$primary['expires']?gmdate('Y-m-d H:i:s',$primary['expires']):null,(int)($primary['validity']==='r'),substr($_SERVER['REMOTE_USER'],0,128)]);
        $id=(int)$p->lastInsertId();
        foreach(array_slice($i['records'],1) as $s) query($p,'INSERT INTO pgp_subkeys(pgp_public_key_id,fingerprint,key_id,public_key_algorithm,key_bits,elliptic_curve,can_encrypt,can_sign,can_certify,can_authenticate,key_created_at,key_expires_at,is_revoked,is_disabled,last_refreshed_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,UTC_TIMESTAMP())',[$id,$s['fingerprint'],$s['key_id'],$s['algorithm'],$s['bits'],$s['curve']?:null,(int)str_contains($s['flags'],'e'),(int)str_contains($s['flags'],'s'),(int)str_contains($s['flags'],'c'),(int)str_contains($s['flags'],'a'),gmdate('Y-m-d H:i:s',$s['created']),$s['expires']?gmdate('Y-m-d H:i:s',$s['expires']):null,(int)($s['validity']==='r'),(int)str_contains($s['flags'],'D')]);
        $p->commit(); $log->write('pgp','status','ADMIN_PUBLIC_KEY_IMPORTED',['pgp_public_key_id'=>$id,'fingerprint'=>$i['fingerprint']]); showLine('Imported key ID '.$id.'; fingerprint '.$i['fingerprint'].'. Not assigned to any mailbox.');
    } catch(Throwable $e) { if($p->inTransaction()) $p->rollBack(); throw $e; } finally { removeTree($home); }
}
try {
    showLine('Secure forwarder diagnostic | UTC '.gmdate('c').' | operation '.$log->op);
    if(($_SERVER['REQUEST_METHOD']??'')==='GET') {
        showLine('PHP '.PHP_VERSION.'; SAPI '.PHP_SAPI.'; binary '.PHP_BINARY);
        foreach(['pdo_mysql','sodium','openssl','imap','gnupg'] as $x) showLine($x.': '.(extension_loaded($x)?'AVAILABLE':'UNAVAILABLE'));
        showLine('proc_open: '.(function_exists('proc_open')?'AVAILABLE':'UNAVAILABLE'));
        if(function_exists('proc_open')&&is_executable(GPG_EXECUTABLE)) { $r=processRun([GPG_EXECUTABLE,'--version'],'',10,16384); showLine('GPG exit '.$r['exit']); showLine(explode("\n",$r['stdout'])[0]); }
        showLine('Configuration ready: '.(CONFIG_READY?'YES':'NO').'; delivery enabled: '.(ENABLE_DELIVERY?'YES':'NO'));
        if(!CONFIG_READY) { showLine('Configure private constants and DB password first. No DB access performed.'); exit(0); }
        ensurePrivateDir(PRIVATE_ROOT.'/logs'); $p=db(); $log=new Logger($p,$log->op); validateConfig();
        showLine('Database connection: OK'); showLine('Log threshold: '.LOG_LEVEL.'; retention: '.LOG_RETENTION_DAYS.' days');
        foreach(query($p,'SELECT * FROM vw_imap_mailbox_encryption_status ORDER BY imap_mailbox_id')->fetchAll(PDO::FETCH_ASSOC) as $r) showLine(json_encode($r,JSON_INVALID_UTF8_SUBSTITUTE));
        showLine('GET does not modify credentials, import keys, or append messages.'); exit(0);
    }
    if(($_SERVER['REQUEST_METHOD']??'')!=='POST'||!ENABLE_ADMIN_CGI) throw new Fault('ADMIN_MUTATIONS_DISABLED');
    // PHP CLI does not populate $_POST. Parse bounded URL-encoded request from STDIN.
    if(!str_starts_with(strtolower((string)($_SERVER['CONTENT_TYPE']??'')),'application/x-www-form-urlencoded')) throw new Fault('ADMIN_CONTENT_TYPE_INVALID');
    $len=(int)($_SERVER['CONTENT_LENGTH']??0); if($len<1||$len>3500000) throw new Fault('ADMIN_BODY_LENGTH_INVALID');
    $body=stream_get_contents(STDIN,$len); if($body===false||strlen($body)!==$len) throw new Fault('ADMIN_BODY_READ_FAILED'); parse_str($body,$a); unset($body);
    if(!preg_match('/\A[0-9a-fA-F]{64}\z/',ADMIN_POST_TOKEN)||!hash_equals(ADMIN_POST_TOKEN,param($a,'token'))) throw new Fault('ADMIN_TOKEN_INVALID');
    ensurePrivateDir(PRIVATE_ROOT.'/logs'); $p=db(); $log=new Logger($p,$log->op); validateConfig();
    $action=param($a,'action'); $stage='admin action';
    if($action==='import_public_key') { importAdmin($p,param($a,'public_key'),param($a,'fingerprint'),$log); exit(0); }
    if($action==='purge_logs') {
        $deleted=$log->purgeIfDue();
        if($deleted===null) {
            showLine('Skipped. Log cleanup already completed within the last 24 hours.');
        } else {
            $log->write('runtime','status','ADMIN_LOG_PURGE',['deleted_rows'=>$deleted]);
            showLine("Expired database log rows removed: $deleted.");
        }
        exit(0);
    }
    if($action==='test_route') {
        // Read-only routing preview (apart from ordinary diagnostic logging). No GPG, IMAP, or APPEND.
        $recipient=validAddress(param($a,'recipient'));
        if(ALLOWED_RECIPIENTS&&!in_array($recipient,ALLOWED_RECIPIENTS,true)) throw new Fault('ENVELOPE_RECIPIENT_NOT_ALLOWED','routing');
        $stage='route preview';
        showLine('Executing SQL routing preview...');
        $groups=route($p,$recipient,$log);
        showLine('Priority plan (preview only, no message sent):');
        foreach($groups as $g) showLine(json_encode($g,JSON_THROW_ON_ERROR|JSON_INVALID_UTF8_SUBSTITUTE|JSON_PRETTY_PRINT));
        exit(0);
    }
    $id=filter_var(param($a,'mailbox_id'),FILTER_VALIDATE_INT,['options'=>['min_range'=>1]]); if($id===false) throw new Fault('ADMIN_MAILBOX_ID_INVALID');
    $m=query($p,'SELECT * FROM vw_imap_secure_delivery_configuration WHERE imap_mailbox_id=?',[$id])->fetch(PDO::FETCH_ASSOC); if(!$m) throw new Fault('ADMIN_MAILBOX_NOT_FOUND');
    if($action==='seal_password') { $s=mailboxPassword($p,$id,$log); sodium_memzero($s); showLine('Credential authenticated and stored encrypted. No password displayed.'); exit(0); }
    if($action==='test_login') { $s=mailboxPassword($p,$id,$log); $conn=new ImapConnection((int)$m['timeout_seconds']); try { $conn->connect($p,$m,$log); $conn->login($m['username'],$s); query($p,'UPDATE imap_mailboxes SET last_verified_at=UTC_TIMESTAMP() WHERE id=?',[$id]); $log->write('imap','status','ADMIN_IMAP_LOGIN_TEST_PASSED',[],$id,(int)$m['imap_server_id']); showLine('TLS certificate validation and IMAP authentication succeeded. No message appended.'); } finally { sodium_memzero($s); $conn->close(); } exit(0); }
    if($action==='test_append') {
        if(!ENABLE_DELIVERY||$m['email_address']!=='rossrtqa@premium303.web-hosting.com') throw new Fault('ADMIN_APPEND_NOT_ALLOWED');
        $m=mailboxConfig($p,$m['email_address']);
        $raw="From: <".OUTER_FROM.">\r\nTo: <".$m['email_address'].">\r\nSubject: Synthetic OpenPGP diagnostic\r\nDate: ".gmdate('D, d M Y H:i:s')." +0000\r\nMessage-ID: <".uuid()."@diagnostic.invalid>\r\n\r\nDisposable test payload.\r\n";
        $stage='test_append delivery';
        showLine('Starting synthetic APPEND; operation '.$log->op);
        $result=deliver($p,$m,'diagnostic@invalid.example',$raw,$log);
        $stage='test_append result';
        showLine('Delivery result: '.$result['flag']);
        showLine('Failure reason: '.($result['reason']??'none'));
        showLine('Mailbox ID: '.($result['mailbox_id']??'unknown'));
        showLine('Effective policy: '.($result['effective_policy']??'not determined'));
        if(deliverySucceeded($result)) {
            switch($result['effective_policy']??null) {
                case 'required':
                    showLine('Encrypted synthetic message accepted by IMAP. Verify decryption on your client.');
                    break;
                case 'disabled':
                    showLine('Unencrypted synthetic message accepted over TLS. Verify original MIME on your client.');
                    break;
                default:
                    showLine('Synthetic message accepted by IMAP. Effective encryption policy is unknown.');
                    break;
            }
        } else {
            showLine('Append failed or uncertain; inspect logs/state before retry.');
        }
        exit(0);
    }
    throw new Fault('ADMIN_ACTION_UNKNOWN');
} catch(Throwable $e) { showLine('FAILED: '.($e instanceof Fault?$e->event:get_class($e)).' | operation '.$log->op); showLine('Stage: '.$stage.' | '.basename($e->getFile()).':'.$e->getLine()); if($e instanceof PDOException) showLine('SQLSTATE: '.(string)$e->getCode().' | driver code: '.(int)($e->errorInfo[1]??0)); try { $log->fault($e); } catch(Throwable $ignored) { showLine('Diagnostic logging failed.'); } exit(0); }
