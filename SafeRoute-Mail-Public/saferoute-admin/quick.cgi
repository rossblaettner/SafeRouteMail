#!/opt/alt/php82/usr/bin/php
<?php
declare(strict_types=1);
ini_set('display_errors','0');
function quickReply(string $type,string $code='200 OK',string $extra=''): void {
    echo "Status: $code\r\nContent-Type: $type; charset=UTF-8\r\nCache-Control: no-store, private\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'\r\n".$extra."\r\n";
}
function quickJson(mixed $v,string $code='200 OK'): never {
    quickReply('application/json',$code);echo json_encode($v,JSON_THROW_ON_ERROR|JSON_INVALID_UTF8_SUBSTITUTE);exit;
}
if(PHP_SAPI!=='cli'||empty($_SERVER['REMOTE_USER'])||!in_array(strtolower($_SERVER['HTTPS']??''),['on','1'],true))quickJson(['error'=>'Authenticated HTTPS access is required.'],'403 Forbidden');
parse_str($_SERVER['QUERY_STRING']??'',$q);$action=$q['action']??'';$method=$_SERVER['REQUEST_METHOD']??'';
try {
    $privateRoot = (require dirname(__DIR__).'/saferoute-paths.php')['runtime'];
    require_once $privateRoot.'/quick-routes.php';
    if(!ENABLE_ADMIN_CGI||!CONFIG_READY)quickJson(['error'=>'Administration is disabled.'],'403 Forbidden');
    if($method==='GET' && $action==='auth')quickJson(['authenticated'=>true]);
    if($method==='GET' && $action===''){
        require_once $privateRoot.'/guides.php';
        $html=guideLinks(file_get_contents(__DIR__.'/quick.html'));quickReply('text/html');echo str_replace('<html lang="en">','<html lang="en" data-live="1">',$html);exit;
    }
    if($method==='GET' && $action==='export'){
        $p=db();$scope=$q['domain']??'';if(!is_string($scope))throw new QuickInput('Invalid domain.');
        $records=quickRecords($p,$scope===''?'1=1':'v.source_domain=?',$scope===''?[]:[$scope]);
        $activity=quickActivity($p,$records);
        quickReply('text/csv','200 OK',"Content-Disposition: attachment; filename=\"forwarding-rules.csv\"\r\n");
        $f=fopen('php://output','wb');fwrite($f,"\xEF\xBB\xBF");
        quickCsv($f,['address','@','domain','mailbox','status','updated_utc','created_utc','processed','rejected_while_disabled','routed_by_other_pattern','matched_pattern','matched_priority']);
        foreach($records as $r){
            $a=$activity[$r['id']];
            // One CSV row per exact route. Corresponding lists align by item order.
            $patterns=implode("\n",array_column($a['groups'],0));$priorities=implode("\n",array_column($a['groups'],1));
            quickCsv($f,[$r['local'],'@',$r['domain'],$r['mailbox'],$r['active']?'active':'inactive',$r['updated'],$r['created'],$a['direct'],null,$a['other'],$patterns,$priorities]);
        }
        exit;
    }
    if($method!=='POST')quickJson(['error'=>'POST required.'],'405 Method Not Allowed');
    if(($_SERVER['HTTP_X_SAFEROUTE_QUICK']??'')!=='1'||strtolower(trim(explode(';',$_SERVER['CONTENT_TYPE']??'')[0]))!=='application/json'||!in_array($_SERVER['HTTP_SEC_FETCH_SITE']??'same-origin',['same-origin','none'],true))
        quickJson(['error'=>'Same-origin JSON request required.'],'403 Forbidden');
    if(isset($_SERVER['HTTP_ORIGIN']) && strcasecmp($_SERVER['HTTP_ORIGIN'],'https://'.($_SERVER['HTTP_HOST']??''))!==0)
        quickJson(['error'=>'Origin mismatch.'],'403 Forbidden');
    $raw=stream_get_contents(STDIN,131073);if(strlen($raw)>131072)throw new QuickInput('Request too large.');
    $j=json_decode($raw,true,8,JSON_THROW_ON_ERROR);if(!is_array($j))throw new QuickInput('Invalid request.');
    $p=db();$domain=$j['domain']??'';$local=$j['local']??'';
    if(!is_string($local)||strlen($local)>64||!is_string($domain)||strlen($domain)>253)throw new QuickInput('Invalid address or domain.');
    switch($action){
        case 'inventory':quickJson(['domains'=>(object)quickDomains($p),'days'=>LOG_RETENTION_DAYS]);
        case 'search':
            if($local===''||$domain==='')quickJson(['matches'=>[],'extensions'=>[]]);
            $rows=quickRecords($p,"v.source_domain=? AND LOCATE(LOWER(?),LOWER(SUBSTRING_INDEX(v.source_email,'@',1)))>0",[$domain,$local]);
            $k=strtolower($local);usort($rows,fn($a,$b)=>(int)str_starts_with($b['local'],$k)<=>(int)str_starts_with($a['local'],$k)?:strcasecmp($a['local'],$b['local'])?:$a['id']<=>$b['id']);
            quickJson(['matches'=>array_map(fn($r)=>array_intersect_key($r,array_flip(['id','local','domain','active'])),$rows),'extensions'=>quickSuggestions($p,$local,$domain)]);
        case 'detail':
            $r=quickRecord($p,(int)($j['id']??0));$a=quickActivity($p,[$r])[$r['id']];
            quickJson($r+['count'=>$a['direct'],'first'=>$a['first'],'last'=>$a['last']]);
        case 'toggle':
            if(!is_bool($j['active']??null)||!is_string($j['revision']??null))throw new QuickInput('Invalid change.');
            quickJson(quickToggle($p,(int)($j['id']??0),$j['active'],$j['revision']));
        case 'create':quickJson(quickSave($p,$domain,$local,$j['extension']??'',$j['mailbox']??''));
        case 'import':
            $rows=$j['rows']??null;if(!is_array($rows)||!array_is_list($rows)||count($rows)>50)throw new QuickInput('Invalid import batch.');
            $report=[];foreach($rows as $r){
                try{
                    if(!is_array($r)||count($r)!==4||!array_is_list($r)||count(array_filter($r,'is_string'))!==4)throw new QuickInput('Invalid CSV row.');
                    [$name,$at,$d,$m]=$r;
                    if(strlen($name)>65||strlen($d)>253||strlen($m)>254)throw new QuickInput('Address, domain or mailbox is too long.');
                    if($at!=='@'||($domain!==''&&strcasecmp($d,$domain)!==0))throw new QuickInput('Invalid @ column or address outside the selected domain.');
                    $name=preg_replace("/^'(?=[=+@-])/","",$name);
                    $report[]=quickSave($p,$d,$name,'',$m,true);
                }catch(QuickInput $e){$report[]=['outcome'=>'error','error'=>$e->getMessage()];}
            }quickJson($report);
        default:quickJson(['error'=>'Unknown action.'],'404 Not Found');
    }
}catch(QuickInput|JsonException|TypeError $e){quickJson(['error'=>$e instanceof QuickInput?$e->getMessage():'Invalid request.'],'422 Unprocessable Entity');}
catch(Throwable $e){quickJson(['error'=>'The operation could not be completed. Check the Quick Add migration and database access.'],'503 Service Unavailable');}
