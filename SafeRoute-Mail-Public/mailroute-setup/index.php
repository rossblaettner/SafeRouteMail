<?php
declare(strict_types=1);
use SafeRoute\Installer\Legal as Legal;
use SafeRoute\Installer\ConsentStore as Store;
use SafeRoute\Installer\Preflight as Preflight;
use SafeRoute\Installer\Dependencies as Dep;
use SafeRoute\Installer\Wizard as Wiz;
umask(0077);
ini_set('display_errors','0');
ini_set('log_errors','0');
header('Content-Type: text/html; charset=UTF-8');
header('Cache-Control: no-store, max-age=0');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header("Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; script-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; frame-src 'self'; connect-src 'self'");
header('X-Frame-Options: DENY');
function e(string $s):string{return htmlspecialchars($s,ENT_QUOTES|ENT_SUBSTITUTE,'UTF-8');}
function deny(int $code,string $text):never{
    http_response_code($code);
    echo '<!doctype html><meta charset="utf-8"><title>SafeRoute Mail — installer unavailable</title><main><h1>Installer unavailable</h1><p>'.e($text).'</p></main>';
    exit;
}
function redirect(string $step):never{header('Location: ?step='.$step,true,303);exit;}
$https=in_array(strtolower((string)($_SERVER['HTTPS']??'')),['on','1'],true);
$identity=$_SERVER['REMOTE_USER']??null;
// Do not accept PHP_AUTH_USER or arbitrary forwarded headers as proof of Directory Privacy.
if(!$https||!is_string($identity)||$identity==='')deny(403,'HTTPS and cPanel Directory Privacy authentication are required. Configure the protected directory before opening the installer.');
if(PHP_VERSION_ID<80200)deny(503,'PHP 8.2 or newer is required.');
if(!extension_loaded('sodium'))deny(503,'PHP sodium is required to record digitally signed consent.');
try{
    $configured=__DIR__.'/bootstrap-path.php';
    if(is_link($configured))throw new RuntimeException('BOOTSTRAP_SYMLINK');
    $root=is_file($configured)? (require $configured) :dirname(__DIR__,2).'/private/install';
    if(!is_string($root)||!str_starts_with($root,'/'))throw new RuntimeException('BOOTSTRAP_PATH_INVALID');
    $docInput=$_SERVER['DOCUMENT_ROOT']??null;
    if(!is_string($docInput)||!str_starts_with($docInput,'/'))throw new RuntimeException('DOCUMENT_ROOT_REQUIRED');
    $real=realpath($root);$doc=realpath($docInput);
    if($real===false||$doc===false||is_link($root)||$real===$doc||str_starts_with($real,rtrim($doc,'/').'/'))throw new RuntimeException('PRIVATE_INSTALL_ROOT_NOT_OUTSIDE_WEBROOT');
    if((fileperms($real)&0777)!==0700)throw new RuntimeException('PRIVATE_INSTALL_ROOT_MODE');
    require_once $real.'/consent-store.php';
    require_once $real.'/preflight.php';
    require_once $real.'/dependencies.php';
    require_once $real.'/guides.php';
    require_once $real.'/wizard.php';
    $state=Store\stateDirectory(Store\privateRoot($root,$doc));
    $sessionDir=$state.'/sessions';
    if(!is_dir($sessionDir)&&!@mkdir($sessionDir,0700)&&!is_dir($sessionDir))throw new RuntimeException('SESSION_DIRECTORY');
    if(is_link($sessionDir)||realpath($sessionDir)!==$sessionDir||(fileperms($sessionDir)&0777)!==0700||(function_exists('posix_geteuid')&&fileowner($sessionDir)!==posix_geteuid()))throw new RuntimeException('SESSION_DIRECTORY_INVALID');
    ini_set('session.use_strict_mode','1');ini_set('session.use_only_cookies','1');ini_set('session.use_trans_sid','0');
    session_save_path($sessionDir);
    session_name('SAFEROUTE_INSTALL_SID');
    session_set_cookie_params(['lifetime'=>0,'path'=>'/','secure'=>true,'httponly'=>true,'samesite'=>'Strict']);
    if(!session_start())throw new RuntimeException('SESSION_UNAVAILABLE');
    $identityBinding=hash('sha256',$identity);
    if(($_SESSION['identity']??null)!==$identityBinding||time()-(int)($_SESSION['last']??0)>1800){
        $_SESSION=[];if(!session_regenerate_id(true))throw new RuntimeException('SESSION_ROTATION_FAILED');$_SESSION['identity']=$identityBinding;
    }
    $_SESSION['last']=time();
    $_SESSION['csrf']??=bin2hex(random_bytes(32));
    $terms=Legal\terms();$digest=Legal\termsDigest($terms);
    $notice=null;$receipt=null;$agreed=false;
    if(isset($_SESSION['receipt'])&&is_string($_SESSION['receipt'])){
        try{
            $receipt=Store\receipt($state,$_SESSION['receipt'],false);
            $agreed=$receipt['payload']['decision']==='agreed'&&hash_equals($digest,$receipt['payload']['terms_sha256']);
        }catch(Throwable){unset($_SESSION['receipt']);$notice='The previous receipt could not be verified. Review the license again.';}
    }
    $guideURL=null;
    try {
        $adminDir=Dep\adminRoot();
        $saved=@file_get_contents((require dirname(__DIR__).'/saferoute-paths.php')['runtime'].'/guide-path.txt');
        if($saved!==false)$guideURL=Dep\guideDirectory($adminDir,$doc,trim($saved));
    } catch(Throwable $e) { $guideURL=null; }
    $depsReady=$agreed&&Wiz\dependenciesReady($guideURL);
    $w=Wiz\getState($state);
    if(($_SERVER['REQUEST_METHOD']??'GET')==='POST'){
        if(empty($_POST)&&($_SERVER['CONTENT_LENGTH']??0)>0)deny(413,'Check PHP post_max_size. Use File Manager to place the archive in private/install/state/packages/ and retry.');
        if(!is_string($_POST['csrf']??null)||!hash_equals($_SESSION['csrf'],$_POST['csrf']))deny(403,'The installer session expired. Reload the page.');
        if(!is_string($_POST['terms_sha256']??null)||!hash_equals($digest,$_POST['terms_sha256']))deny(409,'License terms have changed. Reload and review the current agreement.');
        if(isset($_POST['wizard_step'])){
            $target=$_POST['wizard_step'];
            if(!is_string($target)||!isset(Wiz\STEPS[$target]))deny(400,'Unknown installation step.');
            if(!$agreed||in_array('Blocked',array_column(Preflight\checks($state),'status'),true))deny(403,'Complete preflight first.');
            try { $_SESSION['wizard_message']=Wiz\run($target,$_POST,$state,$doc,__DIR__,$_SESSION['receipt'],$depsReady); }
            catch(PDOException $err){$_SESSION['wizard_message']='Database operation failed (SQLSTATE '.preg_replace('/[^A-Z0-9]/','',(string)$err->getCode()).'). Check the database, privileges and schema progress. No automatic retry of uncertain DDL.';}
            catch(RuntimeException $err){$_SESSION['wizard_message']=$err instanceof Fault?'Runtime check failed: '.$err->event:$err->getMessage();}
            catch(Throwable){$_SESSION['wizard_message']='Operation failed. Review hosting settings and private state; no automatic retry.';}
            redirect($target);
        }
        if(isset($_POST['guide_path'])){
            if(!$agreed||in_array('Blocked',array_column(Preflight\checks($state),'status'),true))deny(403,'Complete hosting preflight first.');
            try {
                Dep\saveGuidePath(Dep\adminRoot(),$doc,$_POST['guide_path']);
                $_SESSION['depMessages']=['Verified the guides and saved their shared path.'];
            }catch(Throwable $err){
                $_SESSION['depMessages']=['Check the guide path, ownership, signed-in access and matching guide files. No changes saved.'];
            }
            redirect('dependencies');
        }
        if(isset($_POST['package'])){
            if(!$agreed||in_array('Blocked',array_column(Preflight\checks($state),'status'),true))deny(403,'Pass preflight and review the license first.');
            $name=$_POST['package'];
            if(!is_string($name)||($name!=='all'&&!isset(Dep\packages()[$name])))deny(400,'Unknown package.');
            $messages=[];
            foreach(Dep\packages() as $id=>$pkg){
                if($name!=='all'&&$name!==$id)continue;
                try{
                    $admin=Dep\adminRoot();
                    $_SESSION['before'][$id]=Dep\report($admin.'/vendor',$pkg);
                    $file=$_FILES['archive']??null;
                    if($file&&$file['error']!==UPLOAD_ERR_NO_FILE&&$file['error']!==UPLOAD_ERR_OK)
                        throw new RuntimeException('Upload failed. Check PHP limits or use File Manager.');
                    $result=Dep\install($admin,$state,$id,$file&&$file['error']===UPLOAD_ERR_OK?$file['tmp_name']:null,isset($_POST['online']));
                    $messages[]=$id.' · '.$result.' verified.';
                }catch(Throwable $err){
                    $messages[]=$id.' · '.($err instanceof RuntimeException?$err->getMessage():'Manual upload required. Check the file list.');
                }
            }
            $_SESSION['depMessages']=$messages;
            session_write_close();redirect('dependencies');
        }
        unset($_SESSION['before'],$_SESSION['depMessages']);
        $action=$_POST['decision']??null;
        if(!in_array($action,['agreed','declined'],true))deny(400,'Choose Agree or Decline.');
        if($action==='agreed'&&($_POST['agreement']??null)!=='1')deny(400,'You must check the agreement box before continuing.');
        // Only the server-observed address is recorded, never X-Forwarded-For or a browser-supplied IP.
        $ip=$_SERVER['REMOTE_ADDR']??'';
        if(!is_string($ip)||filter_var($ip,FILTER_VALIDATE_IP)===false)deny(503,'The server could not identify the connection IP. No consent was recorded.');
        $r=Store\record($state,$action,$ip,$digest);
        $_SESSION['receipt']=$r['id'];$_SESSION['csrf']=bin2hex(random_bytes(32));
        session_write_close();
        redirect($action==='agreed'?'preflight':'license');
    }
    if(($_SERVER['REQUEST_METHOD']??'GET')!=='GET')deny(405,'Unsupported installer request.');
    $step=$_GET['step']??'hello';
    if(!is_string($step)||(!in_array($step,['hello','license','preflight','dependencies'],true)&&!isset(Wiz\STEPS[$step])))$step='hello';
    if((in_array($step,['preflight','dependencies'],true)||isset(Wiz\STEPS[$step]))&&!$agreed)redirect('license');
    if(($_GET['download']??'')==='public-key'){
        if($receipt===null)deny(404,'Record a consent decision first.');
        header('Content-Type: text/plain; charset=UTF-8');
        header('Content-Disposition: attachment; filename="saferoute-consent-public.ed25519.b64"');
        echo base64_encode($receipt['public'])."\n";exit;
    }
    $checks=$agreed?Preflight\checks($state):[];
    $ready=$agreed&&!in_array('Blocked',array_column($checks,'status'),true);
    if(($step==='dependencies'||isset(Wiz\STEPS[$step]))&&!$ready)redirect('preflight');
    if(isset(Wiz\STEPS[$step])&&!Wiz\permitted($step,$w,$depsReady))redirect('dependencies');
    $wizardMessage=$_SESSION['wizard_message']??null;unset($_SESSION['wizard_message']);
    $messages=$_SESSION['depMessages']??[];unset($_SESSION['depMessages']);
    $before=$_SESSION['before']??[];
    $consent=$receipt['payload']??null;
    $guideURL=null;
    try {
        $adminDir=Dep\adminRoot();
        $saved=@file_get_contents((require dirname(__DIR__).'/saferoute-paths.php')['runtime'].'/guide-path.txt');
        if($saved!==false)$guideURL=Dep\guideDirectory($adminDir,$doc,trim($saved));
    } catch(Throwable $e) { $guideURL=null; }
    $csrf=$_SESSION['csrf'];
    session_write_close();
}catch(Throwable $ex){
    // Do not expose paths, credentials, raw exception text or stack trace.
    deny(503,'Installer bootstrap or signed receipt operation failed. Check private installation path, owner-only permissions, PHP sodium, session storage and installation lock. No application configuration has been activated.');
}
?><!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>SafeRoute Mail · Installation wizard</title>
<link rel="icon" href="favicon.png" type="image/png"><link rel="stylesheet" href="brand.css"><link rel="stylesheet" href="installer.css">
<script src="installer.js" defer></script><?php if($guideURL): ?><link rel="stylesheet" href="<?=e($guideURL)?>context-help.css"><script src="<?=e($guideURL)?>context-help.js" data-page="installer" defer></script><?php endif; ?></head>
<body>
<div class="shell">
<aside><img class="aside-logo" src="saferoute-mail-light.svg" alt="SafeRoute Mail"><p class="release">SafeRoute Mail · Installation wizard</p>
<nav aria-label="Installation steps">
<a class="<?= $step==='hello'?'current':'' ?>" href="?step=hello">1. Hello</a>
<a class="<?= $step==='license'?'current':'' ?>" href="?step=license">2. License &amp; privacy</a>
<?php if($agreed): ?><a class="<?= $step==='preflight'?'current':'' ?>" href="?step=preflight">3. Hosting preflight</a><?php else: ?><span class="locked">3. Hosting preflight · locked</span><?php endif; ?>
<?php if($ready): ?><a class="<?= $step==='dependencies'?'current':'' ?>" href="?step=dependencies">4. Browser libraries</a><?php else: ?><span class="locked">4. Browser libraries · locked</span><?php endif; ?>
<?php $i=5;foreach(Wiz\STEPS as $key=>$label): ?>
<?php if($ready&&Wiz\permitted($key,$w,$depsReady)): ?><a class="<?= $step===$key?'current':'' ?>" href="?step=<?=e($key)?>"><?= $i ?>. <?=e($label)?> <?=isset($w['done'][$key])?'✓':''?></a><?php else: ?><span class="locked"><?= $i ?>. <?=e($label)?></span><?php endif; $i++; ?>
<?php endforeach; ?></nav>
<div class="aside-footer">Protected HTTPS session<br>Server-side consent enforcement</div></aside>
<main>
<header><span>Setup / <?= e((['hello'=>'Hello','license'=>'License & privacy','preflight'=>'Hosting preflight','dependencies'=>'Browser libraries']+Wiz\STEPS)[$step]) ?></span><span class="status">Authenticated</span></header>
<div class="body">
<?php if($step==='hello'): ?>
<section class="hero"><img src="saferoute-mail-light.svg" alt="SafeRoute Mail — Your email. Sorted and secure.">
<h1>Hello.</h1><p class="lede">Set up your own secure, database-driven mail routing and delivery system.</p>
<div class="features">
<article><strong>Intelligent routing</strong><p>Ordered SQL regular-expression rules and priority failover.</p></article>
<article><strong>Secure delivery</strong><p>TLS-validated IMAP with policy-based OpenPGP encryption.</p></article>
<article><strong>Keys &amp; recovery</strong><p>Manage public keys and review historical mail conversion.</p></article>
<article><strong>Visibility &amp; control</strong><p>Troubleshooting logs, routing previews and delivery diagnostics.</p></article>
</div>
<p class="note">Complete the ordered installation checks. Existing databases and configurations are preserved; production delivery is enabled only after review.</p></section>
<div class="footer"><span></span><a class="button primary" href="?step=license">Next: License &amp; privacy →</a></div>
<?php elseif($step==='license'): ?>
<h1>Software license &amp; privacy</h1><p class="lede">Free noncommercial use and customization under the SafeRoute Mail source-available license.</p>
<section class="panel"><h2>Source-available noncommercial license</h2><p class="copyright">Copyright © <?= Legal\START_YEAR ?>–<?= e((string)$terms['copyright_end_year']) ?> BITS</p>
<pre class="license" tabindex="0"><?= e($terms['license_text']) ?></pre></section>
<section class="panel"><h2>Your privacy matters.</h2><p class="privacy-lead">It's simple: <em>your data belongs to you</em>, and <em>stays with you</em>.</p>
<p><?= e(explode("\n\n",$terms['privacy_text'])[1]) ?></p><p><?= e(explode("\n\n",$terms['privacy_text'])[2]) ?></p></section>
<?php if($notice): ?><p class="notice"><?= e($notice) ?></p><?php endif; ?>
<?php if($consent): ?><div class="notice <?= $agreed?'success':'warning' ?>">Latest recorded decision: <strong><?= e($consent['decision']) ?></strong> · <?= e($consent['utc']) ?> (UTC). <?= $agreed?'The current terms are accepted.':'Installation cannot continue without a new agreement.' ?>
<a href="?download=public-key">Export receipt public key</a></div><?php endif; ?>
<section class="panel"><h2>Agreement</h2>
<form method="post" action="?step=license" id="agreement-form">
<input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="terms_sha256" value="<?= e($digest) ?>">
<label class="agreement"><input type="checkbox" name="agreement" value="1" id="agreement" required><span>I have read and agree to the SafeRoute Mail source-available noncommercial license, including the no-warranty provision, and acknowledge the local privacy notice and consent record.</span></label>
<div class="footer"><a class="button" href="?step=hello">← Previous</a><button class="button primary" id="agree-next" type="submit" name="decision" value="agreed">Agree &amp; continue →</button></div>
</form>
<form method="post" action="?step=license" class="decline"><input type="hidden" name="csrf" value="<?= e($csrf) ?>"><input type="hidden" name="terms_sha256" value="<?= e($digest) ?>"><button class="button danger" type="submit" name="decision" value="declined">Decline and stop installation</button></form>
</section>
<?php elseif($step==='dependencies'): ?>
<?php require __DIR__.'/libraries.php'; ?>
<?php elseif(isset(Wiz\STEPS[$step])): ?>
<?php require __DIR__.'/wizard-view.php'; ?>
<?php else: ?>
<h1>Hosting preflight</h1><p class="lede">Actual PHP checks on this host. The verified agreement is required to reach this page.</p>
<div class="notice success">Signed agreement verified · <?= e($consent['utc']) ?> UTC. <a href="?download=public-key">Export installation public key</a></div>
<section class="panel"><h2>Environment checks</h2><table><thead><tr><th>Requirement</th><th>Observed</th><th>Result</th></tr></thead><tbody>
<?php foreach($checks as $row): ?><tr><td><?= e($row['label']) ?></td><td><?= e($row['observed']) ?></td><td class="<?= $row['status']==='Passed'?'pass':'warn' ?>"><?= e($row['status']) ?></td></tr><?php endforeach; ?>
</tbody></table></section>
<p class="note">The following steps verify paths, database structure, configuration and permissions. Hosting-controlled operations require your confirmation.</p>
<div class="footer"><a class="button" href="?step=license">← Previous</a><?php if($ready): ?><a class="button primary" href="?step=dependencies">Next · Browser libraries →</a><?php else: ?><button disabled class="button">Resolve blocked checks</button><?php endif; ?></div>
<?php endif; ?>
</div><p class="copyright bottom">Copyright © <?= Legal\START_YEAR ?>–<?= e((string)$terms['copyright_end_year']) ?> BITS</p>
</main></div></body></html>
