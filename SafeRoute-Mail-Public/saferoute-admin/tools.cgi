#!/opt/alt/php82/usr/bin/php
<?php
declare(strict_types=1);
ini_set('display_errors','0');ini_set('log_errors','0');umask(0077);
function toolsHeaders(string $type,string $status='200 OK'): void {
    echo "Status: $status\r\nContent-Type: $type\r\nCache-Control: no-store, private\r\nX-Content-Type-Options: nosniff\r\nX-Robots-Tag: noindex, nofollow\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; frame-src 'self'; form-action 'none'; object-src 'none'\r\n\r\n";
}
function toolsReply(array $j,string $status='200 OK'): never {toolsHeaders('application/json; charset=UTF-8',$status);echo json_encode($j,JSON_THROW_ON_ERROR|JSON_INVALID_UTF8_SUBSTITUTE);exit(0);}
if(PHP_SAPI!=='cli'||empty($_SERVER['REMOTE_USER'])||!in_array(strtolower((string)($_SERVER['HTTPS']??'')),['on','1'],true)) {toolsHeaders('text/plain; charset=UTF-8','403 Forbidden');echo 'Denied: HTTPS and cPanel Directory Privacy (browser username/password) are required.';exit(0);}
$method=$_SERVER['REQUEST_METHOD']??'';parse_str($_SERVER['QUERY_STRING']??'',$q);$action=$q['action']??'';
try {
    $privateRoot = (require dirname(__DIR__).'/saferoute-paths.php')['runtime'];
    if(!is_string($action)) throw new InvalidArgumentException('INVALID_ACTION');
    if($method==='GET') {
        $files=[''=>['tools.html','text/html; charset=UTF-8'],'script'=>['tools.js','application/javascript; charset=UTF-8'],'mime'=>['mime.mjs','application/javascript; charset=UTF-8'],'engine'=>['openpgp-engine.mjs','application/javascript; charset=UTF-8'],'catalog'=>['catalog.html','text/html; charset=UTF-8'],'catalog_script'=>['catalog.js','application/javascript; charset=UTF-8']];
        require_once $privateRoot.'/guides.php';
        if($action==='reprocess_help') { toolsHeaders('text/html; charset=UTF-8'); echo '<a href="'.guideBase().'reprocess.html">Open reprocessing help</a>'; exit; }
        if($action==='library')$files['library']=['mail-library.mjs','application/javascript; charset=UTF-8'];
        $bundles=['vendor'=>'openpgp.min.mjs','purify'=>'dompurify/dist/purify.es.mjs','mimetext'=>'mimetext/dist/mimetext.iife.js'];
        $postal=preg_match('/\A[a-z0-9-]+\.js\z/D',$action)===1;
        if($postal||isset($bundles[$action])){
            $rel=$postal?'postal-mime/dist/esm/'.$action:$bundles[$action];
            $lock=json_decode(file_get_contents(__DIR__.'/vendor-lock.json'),true,32,JSON_THROW_ON_ERROR);
            $expected=null;
            foreach($lock as $p)if(isset($p['files'][$rel]))$expected=$p['files'][$rel];
            if(!$expected)toolsReply(['ok'=>false,'error'=>'UNKNOWN_ACTION'],'404 Not Found');
            $file=__DIR__.'/vendor/'.$rel;
            if(realpath($file)!==$file||!is_readable($file)||filesize($file)!==$expected['size']||
                hash('sha256',$js=file_get_contents($file))!==$expected['sha256'])
                toolsReply(['ok'=>false,'error'=>'DEPENDENCY_CHECK_FAILED'],'503 Service Unavailable');
            // Resolve PostalMime's sibling modules through the same authenticated endpoint.
            if($postal)$js=preg_replace("~from '\\./([a-z0-9-]+\\.js)'~","from './tools.cgi?action=$1'",$js);
            toolsHeaders('application/javascript; charset=UTF-8');echo $js;exit(0);
        }
        if(!isset($files[$action])) toolsReply(['ok'=>false,'error'=>'UNKNOWN_ACTION'],'404 Not Found');
        [$name,$type]=$files[$action];$path=__DIR__.'/'.$name;
        if(!is_file($path)||!is_readable($path)) toolsReply(['ok'=>false,'error'=>$action==='vendor'?'OPENPGP_LIBRARY_NOT_INSTALLED':'ASSET_MISSING'],'404 Not Found');
        toolsHeaders($type);
        if (str_ends_with($name,'.html')) echo guideLinks(file_get_contents($path));
        else readfile($path);
        exit(0);
    }
    if($method!=='POST')toolsReply(['ok'=>false,'error'=>'POST_REQUIRED'],'405 Method Not Allowed');
    // JSON plus custom header prevents cross-origin form submissions. No CORS headers are emitted.
    if(strtolower(trim(explode(';',$_SERVER['CONTENT_TYPE']??'')[0]))!=='application/json'||($_SERVER['HTTP_X_SF_ADMIN']??'')!=='1'||($_SERVER['HTTP_SEC_FETCH_SITE']??'same-origin')!=='same-origin')toolsReply(['ok'=>false,'error'=>'INVALID_REQUEST_OR_ORIGIN'],'403 Forbidden');
    $len=filter_var($_SERVER['CONTENT_LENGTH']??'',FILTER_VALIDATE_INT,['options'=>['min_range'=>2,'max_range'=>15000000]]);if(!$len)toolsReply(['ok'=>false,'error'=>'REQUEST_SIZE_INVALID'],'413 Payload Too Large');
    $raw=file_get_contents('php://stdin',false,null,0,$len+1);if($raw===false||strlen($raw)!==$len)throw new InvalidArgumentException('BODY_LENGTH_INVALID');
    $b=json_decode($raw,true,32,JSON_THROW_ON_ERROR);unset($raw);if(!is_array($b))throw new InvalidArgumentException('INVALID_BODY');
    require $privateRoot.'/admin-regex.php';
    if(!ENABLE_ADMIN_CGI||!is_string($b['auth']??null)||strlen($b['auth'])!==64||!preg_match('/\A[0-9a-fA-F]{64}\z/D',ADMIN_POST_TOKEN)||!hash_equals(ADMIN_POST_TOKEN,$b['auth']))toolsReply(['ok'=>false,'error'=>'ADMIN_AUTH_REQUIRED'],'403 Forbidden');
    unset($b['auth']);validateConfig();$p=db();
    require_once $privateRoot.'/bulk-log.php';
    if(in_array($action,['bulk_begin','bulk_history','bulk_csv'],true))bulkLogApi($p,$action,$b);
    if($action==='draft_preview') {
        if(!is_array($b['rules']??null)||!array_is_list($b['rules'])||!is_string($b['recipient']??null)) throw new InvalidArgumentException('INVALID_DRAFT');
        $result=adminDraftPreview($p,$b['rules'],$b['recipient']);toolsReply(['ok'=>true,'data'=>$result]);
    }
    if(in_array($action,['catalog_list','catalog_detail','catalog_unresolved'],true)){
        require $privateRoot.'/admin-catalog.php';
        $data=match($action){'catalog_list'=>acList($p,$b),'catalog_detail'=>acDetail($p,$b),'catalog_unresolved'=>acUnresolved($p,$b)};toolsReply(['ok'=>true,'data'=>$data]);
    }
    if(in_array($action,['key_repositories','key_lookup','key_candidates','key_decision'],true)){
        require $privateRoot.'/admin-keys.php';
        $data=match($action){'key_repositories'=>query($p,'SELECT repository_code,display_name,lookup_methods,trust_evidence FROM admin_pgp_repositories WHERE enabled=1 ORDER BY id')->fetchAll(PDO::FETCH_ASSOC),'key_lookup'=>akRepositoryLookup($p,$b),'key_candidates'=>akCandidates($p,akIds($b['ids']??null),akSender($b['sender']??'')),'key_decision'=>akDecision($p,$b)};toolsReply(['ok'=>true,'data'=>$data]);
    }
    if(in_array($action,['reprocess_begin','reprocess_uids','reprocess_run','reprocess_blocked','reprocess_finish'],true)){
        require $privateRoot.'/admin-reprocess.php';
        $log=new Logger($p,uuid());$data=adminReprocess($p,$b,$action,$log);toolsReply(['ok'=>true,'data'=>$data,'operation'=>$log->op]);
    }
    if(!in_array($action,['folders','snapshot','uids','classify','read','copy','key_scan','key_check','key_learn','key_history'],true))toolsReply(['ok'=>false,'error'=>'UNKNOWN_ACTION'],'404 Not Found');
    require $privateRoot.'/admin-conversion.php';
    $log=bulkLogger($p,$b);
    $data=adminConversion($p,$b,$action,$log);
    if(isset($b['bulk']))$log->write('imap','status','BULK_REQUEST_COMPLETED',['action'=>$action]+array_intersect_key($data,array_flip(['kind','state','observed','already'])));
    toolsReply(['ok'=>true,'data'=>$data,'operation'=>$log->op]);
} catch(Throwable $e) {
    $reason=$e instanceof Fault?$e->event:($e instanceof PDOException?'ADMIN_DATABASE_QUERY_FAILED':($e instanceof InvalidArgumentException||$e instanceof JsonException?'INVALID_REQUEST':'ADMIN_TOOLS_FAILURE'));
    $out=['ok'=>false,'error'=>$reason];if(isset($log))$out['operation']=$log->op;
    if($e instanceof PDOException){$out['sqlstate']=(string)$e->getCode();$out['driver_code']=$e->errorInfo[1]??null;}
    toolsReply($out,'400 Bad Request');
}
