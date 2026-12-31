<?php
declare(strict_types=1);
namespace SafeRoute\Installer\Dependencies;
use RuntimeException;

function guideDirectory(string $admin,string $doc,string $input):string {
    $url=rtrim(trim($input),'/').'/';
    if(!preg_match('~\A/(?:[A-Za-z0-9_-]+/)+\z~D',$url))throw new RuntimeException('Invalid guide path');
    $folder=rtrim($doc,'/').rtrim($url,'/');
    if(!str_starts_with($folder,$admin.'/') || realpath($folder)!==$folder)throw new RuntimeException('Invalid guide directory');
    checkPath($folder,true);
    return $url;
}
function saveGuidePath(string $admin,string $doc,string $input):void {
    $url=guideDirectory($admin,$doc,$input);
    $files=json_decode(file_get_contents(__DIR__.'/guide-lock.json'),true,8,JSON_THROW_ON_ERROR);
    if(!$files)throw new RuntimeException('Missing guide manifest');
    foreach($files as $name=>$hash){
        $file=rtrim($doc,'/').$url.$name;
        checkPath($file);
        if(!hash_equals($hash,hash_file('sha256',$file)))throw new RuntimeException('Guide mismatch');
    }
    $deployment=require dirname(__DIR__).'/saferoute-paths.php';
    if ($deployment['admin']!==$admin) throw new RuntimeException('Admin mapping mismatch');
    $private=$deployment['runtime'];
    checkPath($private,true);
    checkPath($private.'/guides.php');
    $tmp=$private.'/.guide-'.bin2hex(random_bytes(12));
    $stream=fopen($tmp,'xb');
    if(!$stream)throw new RuntimeException('Guide path unavailable');
    try {
        if(fwrite($stream,$url)!==strlen($url)||!fflush($stream)||!chmod($tmp,0600)||!rename($tmp,$private.'/guide-path.txt'))
            throw new RuntimeException('Saving guide path failed');
    } finally {
        fclose($stream);
        if(is_file($tmp))unlink($tmp);
    }
}
