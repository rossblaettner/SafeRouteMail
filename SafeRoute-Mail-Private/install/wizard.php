<?php
declare(strict_types=1);
namespace SafeRoute\Installer\Wizard;
use SafeRoute\Installer\ConsentStore as Store;
use SafeRoute\Installer\Dependencies as Dep;
use PDO;
use RuntimeException;
const STEPS=['paths'=>'Installation paths','backup'=>'Plan & backup','database'=>'Database provisioning','schema'=>'Database construction','configuration'=>'Generate configuration','permissions'=>'Files & permissions','imap'=>'IMAP & encryption','routing'=>'Routing & failover','integration'=>'Integration tests','cpanel'=>'cPanel configuration','activate'=>'Review & activate','finish'=>'Finish & harden'];
function getState(string $state):array {
    $f=$state.'/wizard-progress.json';
    return is_file($f)?json_decode(Store\readFile($f,1048576),true,32,JSON_THROW_ON_ERROR):[];
}
function putState(string $state,array $v):void {
    $f=$state.'/wizard-progress.json';$t=$state.'/.wizard-'.bin2hex(random_bytes(10));
    if(file_exists($f))Store\safeFile($f);
    Store\newFile($t,json_encode($v,JSON_THROW_ON_ERROR|JSON_PRETTY_PRINT));
    if(!rename($t,$f)){unlink($t);throw new RuntimeException('Could not save wizard progress.');}
}
function dependenciesReady(?string $guide):bool {
    try {
        if(!$guide)return false;
        $admin=Dep\adminRoot();
        foreach(Dep\packages() as $pkg)if(in_array(false,array_column(Dep\report($admin.'/vendor',$pkg),2),true))return false;
        foreach(json_decode(file_get_contents(__DIR__.'/guide-lock.json'),true,8,JSON_THROW_ON_ERROR) as $name=>$hash){
            $map=require dirname(__DIR__).'/saferoute-paths.php';
            $f=$map['public_root'].$guide.$name;
            Dep\checkPath($f);
            if(!hash_equals($hash,hash_file('sha256',$f)))return false;
        }
        return true;
    }catch(\Throwable){return false;}
}
function permitted(string $step,array $w,bool $dep):bool {
    if(!$dep)return false;
    foreach(STEPS as $key=>$label){
        if($key===$step)return true;
        if(empty($w['done'][$key]))return false;
    }
    return false;
}
function paths(string $doc,string $setup):array {
    $m=require dirname(__DIR__).'/saferoute-paths.php';
    foreach(['public_root','private_root','setup','admin','mail','install','runtime'] as $key){
        if(!isset($m[$key])||!is_string($m[$key]))throw new RuntimeException('Missing deployment path: '.$key);
        Dep\checkPath($m[$key],true);
    }
    if($m['public_root']!==$doc||$m['setup']!==$setup||$m['install']!==__DIR__||
       $m['admin']!==Dep\adminRoot()||!str_starts_with($m['admin'],$doc.'/')||
       !str_starts_with($m['mail'],$doc.'/')||str_starts_with($m['private_root'],$doc.'/')||
       $m['private_root']===$doc||!str_starts_with($m['runtime'],$m['private_root'].'/'))
        throw new RuntimeException('Deployment map does not match actual paths. Edit the private map and retry.');
    Dep\checkPath($m['pipe']);return $m;
}
function input(array $p,string $k,string $pattern):string {
    $v=$p[$k]??'';if(!is_string($v)||!preg_match($pattern,$v))throw new RuntimeException('Invalid field: '.$k);return $v;
}
function connect(array $w,string $state):PDO {
    $d=$w['db'];$pw=Store\readFile($state.'/wizard-db-password',4096);
    $pdo=new PDO($d['dsn'],$d['user'],$pw,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_EMULATE_PREPARES=>false,PDO::ATTR_TIMEOUT=>5]);
    $pdo->exec("SET time_zone='+00:00'");return $pdo;
}
function plan():array {
    $p=json_decode(file_get_contents(__DIR__.'/schema-plan.json'),true,32,JSON_THROW_ON_ERROR);
    if(!hash_equals($p['source_sha256'],hash_file('sha256',dirname(__DIR__).'/database/install.sql')))throw new RuntimeException('Schema plan differs from bundled SQL.');
    return $p;
}
function verifySchema(PDO $pdo,array $plan):void {
    $q=$pdo->query("SELECT TABLE_NAME, TABLE_TYPE FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()");
    $seen=[];foreach($q as $r)$seen[($r[1]==='VIEW'?'VIEW':'TABLE').':'.$r[0]]=true;
    foreach($pdo->query("SELECT TRIGGER_NAME FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA=DATABASE()") as $r)$seen['TRIGGER:'.$r[0]]=true;
    foreach($plan['objects'] as [$kind,$name])if(!isset($seen[$kind.':'.$name]))throw new RuntimeException('Required schema object missing: '.$name);
    foreach($plan['statements'] as $s)if(str_starts_with($s,'SELECT '))$pdo->query($s)->closeCursor();
}
function confirm(array $p):void {if(($p['confirm']??'')!=='1')throw new RuntimeException('Confirm the stated prerequisite before continuing.');}
function permissionRows(array $m,bool $apply):array {
    $rows=[];
    $roots=[$m['install']=>true,$m['runtime']=>true,dirname($m['pipe']).'/log-maintenance.php'=>true,$m['pipe']=>true,$m['setup']=>false,$m['admin']=>false,$m['mail']=>false,dirname(__DIR__).'/database'=>true];
    foreach($roots as $root=>$private){
        $list=[$root];if(is_dir($root)){
            $it=new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root,\FilesystemIterator::SKIP_DOTS),\RecursiveIteratorIterator::SELF_FIRST);
            foreach($it as $f){$path=$f->getPathname();if(str_starts_with($path,__DIR__.'/state/'))continue;$list[]=$path;}
        }
        foreach($list as $f){
            $dir=is_dir($f);Dep\checkPath($f,$dir);
            $secret=$private||str_contains($f,'/vendor/')||str_ends_with($f,'/vendor')||str_ends_with($f,'/bootstrap-path.php')||str_ends_with($f,'/vendor-lock.json');
            $want=$dir?($secret?0700:0755):(str_ends_with($f,'.cgi')||$f===$m['pipe']||str_ends_with($f,'/log-maintenance.php')?($private?0700:0755):($secret?0600:0644));
            $before=Dep\mode($f);$target=sprintf('%04o',$want);
            if($apply&&$before!==$target&&!str_starts_with($f,__DIR__.'/state'))@chmod($f,$want);
            $after=Dep\mode($f);$rows[]=[$f,$before,$target,$after,$after===$target?'Passed':'Manual'];
        }
    }
    return $rows;
}
function run(string $step,array $p,string $state,string $doc,string $setup,string $receiptId,bool $dep):string {
    return Store\withLock($state,function()use($step,$p,$state,$doc,$setup,$receiptId,$dep){
        $w=getState($state);
        if(!permitted($step,$w,$dep))throw new RuntimeException('Earlier checks are incomplete.');
        if(!empty($w['done'][$step]))return 'Already completed. No change made.';
        $m=paths($doc,$setup);$runtime=$m['runtime'];$config=$runtime.'/config.php';
        switch($step){
        case 'paths':break;
        case 'backup':
            confirm($p);$w['existing_config']=is_file($config);
            $w['backup_utc']=gmdate('c');break;
        case 'database':
            $host=input($p,'host','/\A[a-zA-Z0-9.-]{1,253}\z/D');
            $port=(int)input($p,'port','/\A[0-9]{1,5}\z/D');
            if($port<1||$port>65535)throw new RuntimeException('Invalid port.');
            $name=input($p,'name','/\A[a-zA-Z0-9_$-]{1,64}\z/D');
            $user=input($p,'user','/\A[a-zA-Z0-9_$.-]{1,80}\z/D');
            $pw=$p['password']??null;if(!is_string($pw)||$pw===''||strlen($pw)>4096||preg_match('/[\r\n\x00]/',$pw))throw new RuntimeException('Invalid database password.');
            $dsn="mysql:host=$host;port=$port;dbname=$name;charset=utf8mb4";
            $pdo=new PDO($dsn,$user,$pw,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_EMULATE_PREPARES=>false,PDO::ATTR_TIMEOUT=>5]);
            $count=(int)$pdo->query("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()")->fetchColumn();
            $version=(string)$pdo->query('SELECT VERSION()')->fetchColumn();
            if(!str_contains(strtolower($version),'mariadb')||!preg_match('/^(\d+)\.(\d+)/',$version,$ver)||version_compare($ver[1].'.'.$ver[2],'11.4','<'))throw new RuntimeException('MariaDB 11.4 or newer is required for this schema.');
            $mode=($p['mode']??'')==='existing'?'existing':'fresh';
            if($mode==='fresh'&&($count!==0||is_file($config)))throw new RuntimeException('Fresh construction is prohibited for a nonempty database or an existing configuration.');
            if($mode==='existing'&&$count===0)throw new RuntimeException('Existing mode requires an existing schema.');
            if(file_exists($state.'/wizard-db-password'))throw new RuntimeException('Staged password already exists; administrator review required.');
            Store\newFile($state.'/wizard-db-password',$pw);
            $w['db']=['dsn'=>$dsn,'user'=>$user,'name'=>$name,'mode'=>$mode,'version'=>$version,'objects_before'=>$count];break;
        case 'schema':
            $pdo=connect($w,$state);$plan=plan();
            if($w['db']['mode']==='existing'){verifySchema($pdo,$plan);break;}
            confirm($p);
            if(!empty($w['schema_pending']))throw new RuntimeException('A previous SQL operation may have partially committed. Review the database manually; automatic retry is blocked.');
            $i=(int)($w['schema_index']??0);
            if($i===0&&(int)$pdo->query("SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()")->fetchColumn()!==0)throw new RuntimeException('Database is no longer empty.');
            // Each request runs a bounded batch. Persist intent before each statement (DDL auto-commits).
            for($end=min($i+5,count($plan['statements']));$i<$end;$i++){
                $w['schema_pending']=$i+1;putState($state,$w);
                $pdo->query($plan['statements'][$i])->closeCursor();
                unset($w['schema_pending']);$w['schema_index']=$i+1;putState($state,$w);
            }
            if($i<count($plan['statements']))return 'Completed '.$i.' of '.count($plan['statements']).' SQL statements. Continue.';
            verifySchema($pdo,$plan);break;
        case 'configuration':
            if(is_file($config)){
                Store\safeFile($config);confirm($p);require_once $runtime.'/common.php';
                if(!hash_equals(DB_DSN,$w['db']['dsn'])||!hash_equals(DB_USER,$w['db']['user']))throw new RuntimeException('Existing configuration points to a different database or user. No changes made.');
                \validateConfig();verifySchema(\db(),plan());$w['config_preserved']=true;break;
            }
            if($w['db']['mode']!=='fresh')throw new RuntimeException('Existing database without its original configuration: restore the original encryption keys and config before proceeding.');
            $outer=input($p,'outer','/\A[^\s\x00-\x1f]{3,254}\z/D');
            if(!filter_var($outer,FILTER_VALIDATE_EMAIL))throw new RuntimeException('Invalid outer sender.');
            $host=input($p,'imap_host','/\A[a-zA-Z0-9.-]{1,253}\z/D');
            $php=input($p,'php_cli','~\A/[a-zA-Z0-9_./-]+\z~D');$gpg=input($p,'gpg','~\A/[a-zA-Z0-9_./-]+\z~D');
            if(!is_executable($php)||!is_executable($gpg))throw new RuntimeException('CLI PHP or GnuPG is not executable.');
            if(trim((string)file($m['pipe'])[0])!=='#!'.$php)throw new RuntimeException('PHP CLI must match the pipe shebang. Adjust the private pipe and public CGI shebangs for your hosting account before retrying.');
            $ret=(int)input($p,'retention','/\A[0-9]{1,4}\z/D');if($ret<1||$ret>3650)throw new RuntimeException('Invalid retention.');
            $sample=Store\readFile($runtime.'/config.php.example');
            $values=['IMAP_PASSWORD_ENCRYPTION_KEY'=>bin2hex(random_bytes(32)),'DELIVERY_TOKEN_KEY'=>bin2hex(random_bytes(32)),'ADMIN_POST_TOKEN'=>bin2hex(random_bytes(32)),'CONFIG_READY'=>true,'DB_DSN'=>$w['db']['dsn'],'DB_USER'=>$w['db']['user'],'GPG_EXECUTABLE'=>$gpg,'PHP_CLI'=>$php,'LOG_RETENTION_DAYS'=>$ret,'OUTER_FROM'=>$outer,'ALLOWED_IMAP_HOSTS'=>[$host],'ENABLE_ADMIN_CGI'=>true];
            foreach($values as $k=>$v){$sample=preg_replace_callback('/^const '.preg_quote($k,'/').' = .*?;/m',fn()=> 'const '.$k.' = '.var_export($v,true).';',$sample,1,$n);if($n!==1)throw new RuntimeException('Config template mismatch: '.$k);}
            $sample=Store\appendAgreedReceipt($sample,$state,$receiptId);
            $pwFile=$runtime.'/config/database-password.txt';
            if(file_exists($pwFile)||is_link($pwFile))throw new RuntimeException('Existing password file will not be overwritten.');
            Store\newFile($pwFile,Store\readFile($state.'/wizard-db-password',4096));
            Store\newFile($config,$sample);$w['config_sha256']=hash_file('sha256',$config);break;
        case 'permissions':
            $w['permissions']=permissionRows($m,true);
            if(in_array('Manual',array_column($w['permissions'],4),true)){putState($state,$w);throw new RuntimeException('Manual permission corrections remain.');}break;
        case 'imap':confirm($p);break;
        case 'routing':
            $recipient=input($p,'recipient','/\A[^\s\x00-\x1f]{3,254}\z/D');
            if(!filter_var($recipient,FILTER_VALIDATE_EMAIL))throw new RuntimeException('Invalid recipient.');
            require_once $runtime.'/routing.php';\validateConfig();
            $pdo=connect($w,$state);
            $s=$pdo->prepare(\routingMatchSql());$s->execute([$recipient]);
            $rows=\validateSqlMatches($s->fetchAll(PDO::FETCH_ASSOC));$s->closeCursor();
            if(!$rows)throw new RuntimeException('No active rules match this recipient. Configure routes in admin.');
            $w['preview']=array_map(fn($r)=>['priority'=>$r['ruleset_filter_order'],'destination'=>$r['destination_email'],'rule'=>$r['rule_id']],$rows);break;
        case 'integration':
            confirm($p);require_once $runtime.'/common.php';\validateConfig();verifySchema(\db(),plan());break;
        case 'cpanel':confirm($p);break;
        case 'activate':
            confirm($p);
            // Do not implicitly enable a pipe or alter existing production config.
            $w['activation']='Manual production activation pending; no delivery flag or cPanel rule changed.';break;
        case 'finish':
            confirm($p);$pw=$state.'/wizard-db-password';if(is_file($pw)){Store\safeFile($pw);unlink($pw);}break;
        default:throw new RuntimeException('Unknown step.');
        }
        $w['done'][$step]=gmdate('c');putState($state,$w);return 'Step recorded successfully.';
    });
}
