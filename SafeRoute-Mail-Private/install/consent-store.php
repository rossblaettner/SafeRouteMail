<?php
declare(strict_types=1);
namespace SafeRoute\Installer\ConsentStore;
use RuntimeException;
use function SafeRoute\Installer\Legal\{decode64,issue,block,envelopeFromConfig,verify,assertCurrentAgreement,terms,appendToGeneratedConfig};
require_once __DIR__.'/legal.php';

function inside(string $candidate,string $parent): bool {
    return $candidate===$parent || str_starts_with($candidate,rtrim($parent,DIRECTORY_SEPARATOR).DIRECTORY_SEPARATOR);
}
function privateRoot(string $path,string $documentRoot): string {
    $root=realpath($path); $doc=realpath($documentRoot);
    if($root===false || $doc===false || is_link($path) || inside($root,$doc) || !is_dir($root) || !is_writable($root)) throw new RuntimeException('PRIVATE_INSTALL_ROOT_INVALID');
    // Require the real directory and owner-only traversal. Never silently chmod an existing root.
    if(($s=@lstat($root))===false || ($s['mode']&0077)!==0 || ($s['mode']&0700)!==0700) throw new RuntimeException('PRIVATE_INSTALL_ROOT_PERMISSIONS');
    if(function_exists('posix_geteuid') && $s['uid']!==posix_geteuid()) throw new RuntimeException('PRIVATE_INSTALL_ROOT_OWNER_INVALID');
    return $root;
}
function stateDirectory(string $root): string {
    $dir=$root.'/state';
    if(!is_dir($dir) && !@mkdir($dir,0700) && !is_dir($dir)) throw new RuntimeException('STATE_CREATE_FAILED');
    if(is_link($dir) || realpath($dir)!==$dir || !is_dir($dir) || !is_writable($dir) || (fileperms($dir)&0777)!==0700) throw new RuntimeException('STATE_PERMISSIONS_INVALID');
    if(function_exists('posix_geteuid') && fileowner($dir)!==posix_geteuid()) throw new RuntimeException('STATE_OWNER_INVALID');
    return $dir;
}
function safeFile(string $path): void {
    clearstatcache(true,$path);
    $s=@lstat($path);
    if($s===false || (($s['mode']&0170000)!==0100000) || ($s['mode']&0777)!==0600 || $s['nlink']!==1) throw new RuntimeException('PRIVATE_FILE_INVALID');
    if(function_exists('posix_geteuid') && $s['uid']!==posix_geteuid()) throw new RuntimeException('PRIVATE_FILE_OWNER_INVALID');
}
function newFile(string $path,string $bytes): void {
    $f=@fopen($path,'x+b');
    if($f===false) throw new RuntimeException('PRIVATE_FILE_EXISTS_OR_CREATE_FAILED');
    $ok=false;
    try{
        if(!@chmod($path,0600)) throw new RuntimeException('PRIVATE_FILE_CHMOD_FAILED');
        safeFile($path);
        $offset=0; $length=strlen($bytes);
        while($offset<$length){
            $n=fwrite($f,substr($bytes,$offset)); if($n===false || $n===0) throw new RuntimeException('PRIVATE_FILE_WRITE_FAILED'); $offset+=$n;
        }
        if(!fflush($f) || (function_exists('fsync') && !fsync($f))) throw new RuntimeException('PRIVATE_FILE_SYNC_FAILED');
        $ok=true;
    }finally{fclose($f);if(!$ok)@unlink($path);}
}
function readFile(string $path,int $max=131072): string {
    safeFile($path);
    $s=@file_get_contents($path,false,null,0,$max+1);
    if($s===false || strlen($s)>$max) throw new RuntimeException('PRIVATE_FILE_READ_FAILED');
    return $s;
}
function withLock(string $state,callable $fn): mixed {
    $lock=$state.'/consent.lock';
    if(!file_exists($lock) && !is_link($lock)){
        try{newFile($lock,'');}catch(RuntimeException $e){if(!is_file($lock))throw $e;}
    }
    safeFile($lock);
    $f=@fopen($lock,'r+b'); if($f===false) throw new RuntimeException('INSTALL_LOCK_UNAVAILABLE');
    try{if(!flock($f,LOCK_EX|LOCK_NB)) throw new RuntimeException('INSTALL_LOCK_BUSY');return $fn();}
    finally{flock($f,LOCK_UN);fclose($f);}
}
function trustedPublic(string $state): string {
    return decode64(trim(readFile($state.'/consent-signing.pub',128)),SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES);
}
function getKeypair(string $state): array {
    $sk=$state.'/consent-signing.secret';$pk=$state.'/consent-signing.pub';
    $hasSk=file_exists($sk)||is_link($sk);$hasPk=file_exists($pk)||is_link($pk);
    if($hasSk!==$hasPk) throw new RuntimeException('SIGNING_KEYPAIR_INCOMPLETE_REPAIR_REQUIRED');
    if(!$hasSk){
        $pair=sodium_crypto_sign_keypair();
        $secret=sodium_crypto_sign_secretkey($pair);$public=sodium_crypto_sign_publickey($pair);
        try{newFile($sk,base64_encode($secret)."\n");newFile($pk,base64_encode($public)."\n");}
        catch(\Throwable $e){sodium_memzero($secret);throw $e;}
        finally{sodium_memzero($pair);}
        return [$secret,$public];
    }
    $secret=decode64(trim(readFile($sk,192)),SODIUM_CRYPTO_SIGN_SECRETKEYBYTES);$public=trustedPublic($state);
    if(!hash_equals(sodium_crypto_sign_publickey_from_secretkey($secret),$public)){sodium_memzero($secret);throw new RuntimeException('SIGNING_KEYPAIR_MISMATCH');}
    return [$secret,$public];
}
function record(string $state,string $decision,string $ip,string $shownTermsDigest): array {
    return withLock($state,static function()use($state,$decision,$ip,$shownTermsDigest):array{
        $legal=terms();
        if(!hash_equals(\SafeRoute\Installer\Legal\termsDigest($legal),$shownTermsDigest))throw new RuntimeException('TERMS_CHANGED');
        [$secret,$public]=getKeypair($state);
        try{
            $envelope=issue($legal,$decision,$ip,$secret,$public);
            $p=verify($envelope,$public);
            $path=$state.'/consent-'.$p['receipt_id'].'.config.php';
            // Inert PHP configuration receipt; does not create or overwrite live config.php.
            newFile($path,"<?php\n// Private installer consent receipt; no application configuration values.\n\n".block($envelope,$public));
            // Re-read and verify the exact bytes written, including human-readable comments.
            envelopeFromConfig(readFile($path),$public);
            return ['id'=>$p['receipt_id'],'decision'=>$p['decision'],'utc'=>$p['utc'],'fingerprint'=>$p['public_key_sha256']];
        }finally{sodium_memzero($secret);}
    });
}
function receipt(string $state,string $id,bool $requireAgreement=true): array {
    if(!preg_match('/\A[0-9a-f]{32}\z/D',$id))throw new RuntimeException('CONSENT_REQUIRED');
    $public=trustedPublic($state);
    $envelope=envelopeFromConfig(readFile($state.'/consent-'.$id.'.config.php'),$public);
    $payload=$requireAgreement?assertCurrentAgreement($envelope,$public):verify($envelope,$public);
    if(!hash_equals($id,$payload['receipt_id']))throw new RuntimeException('RECEIPT_ID_MISMATCH');
    return ['envelope'=>$envelope,'payload'=>$payload,'public'=>$public];
}
// Future config writer calls this immediately before linting and atomic activation.
// No path argument from a browser, no filesystem overwrite, no credential serialization here.
function appendAgreedReceipt(string $stagedConfig,string $state,string $id): string {
    $r=receipt($state,$id,true);
    return appendToGeneratedConfig($stagedConfig,$r['envelope'],$r['public']);
}
