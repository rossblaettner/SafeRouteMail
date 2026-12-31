<?php
declare(strict_types=1);
namespace SafeRoute\Installer\Dependencies;
use RuntimeException;

function packages(): array {
    return json_decode(file_get_contents(__DIR__.'/vendor-lock.json'),true,32,JSON_THROW_ON_ERROR);
}

function adminRoot(): string {
    $config=__DIR__.'/admin-path.php';
    $path=is_file($config)?require $config:dirname(__DIR__,3).'/solution/admin';
    if(!is_string($path)||realpath($path)!==$path||!is_file($path.'/tools.cgi')||
       !is_file($path.'/vendor-lock.json')||hash_file('sha256',$path.'/vendor-lock.json')!==hash_file('sha256',__DIR__.'/vendor-lock.json'))
        throw new RuntimeException('Check private/install/admin-path.php and the matching admin files.');
    return $path;
}

function checkPath(string $path,bool $directory=false): void {
    clearstatcache(true,$path);
    $s=@lstat($path);
    if(!$s||realpath($path)!==$path||($s['mode']&0170000)!==($directory?0040000:0100000)||
       (!$directory&&$s['nlink']!==1)||(function_exists('posix_geteuid')&&$s['uid']!==posix_geteuid()))
        throw new RuntimeException('Check file ownership, path and links.');
}

function mode(string $path): string {
    clearstatcache(true,$path);
    return file_exists($path)?sprintf('%04o',fileperms($path)&07777):'missing';
}

function secure(string $path,bool $dir=false): void {
    checkPath($path,$dir);
    $want=$dir?0700:0600;
    if(mode($path)!==sprintf('%04o',$want)&&!@chmod($path,$want))
        throw new RuntimeException('Set permissions in File Manager and retry.');
    if(mode($path)!==sprintf('%04o',$want)||!is_readable($path))
        throw new RuntimeException('Permission verification failed.');
}

function valid(string $path,array $f): bool {
    if(!is_file($path)||realpath($path)!==$path||!is_readable($path))return false;
    checkPath($path);
    return filesize($path)===$f['size']&&hash_file('sha256',$path)===$f['sha256'];
}

function download(array $pkg): string {
    if(!function_exists('curl_init'))throw new RuntimeException('PHP cURL unavailable. Use manual upload.');
    $name=explode('-'.$pkg['version'].'.tgz',$pkg['archive'])[0];
    $c=curl_init('https://registry.npmjs.org/'.$name.'/-/'.$pkg['archive']);
    $data='';
    curl_setopt_array($c,[CURLOPT_PROTOCOLS=>CURLPROTO_HTTPS,CURLOPT_FOLLOWLOCATION=>false,
        CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_SSL_VERIFYHOST=>2,CURLOPT_CONNECTTIMEOUT=>6,CURLOPT_TIMEOUT=>20,
        CURLOPT_WRITEFUNCTION=>static function($c,$chunk)use(&$data,$pkg){
            if(strlen($data)+strlen($chunk)>$pkg['size'])return 0;
            $data.=$chunk;return strlen($chunk);
        }]);
    if(!curl_exec($c)||curl_getinfo($c,CURLINFO_RESPONSE_CODE)!==200)
        throw new RuntimeException('Registry unavailable or unexpected response. Use manual upload.');
    return $data;
}

// Only read byte ranges recorded for this exact npm archive. Never interpret tar paths or links.
function unpack(array $pkg,string $data): array {
    if(strlen($data)!==$pkg['size']||'sha512-'.base64_encode(hash('sha512',$data,true))!==$pkg['integrity'])
        throw new RuntimeException('Archive verification failed. Replace it with the exact pinned npm archive.');
    if(!function_exists('gzdecode'))throw new RuntimeException('Enable PHP zlib or upload expanded files.');
    $tar=@gzdecode($data,24000000);
    if($tar===false)throw new RuntimeException('Could not decompress the package.');
    $files=[];
    foreach($pkg['files'] as $target=>$f){
        $bytes=substr($tar,$f['offset'],$f['size']);
        if(hash('sha256',$bytes)!==$f['sha256'])throw new RuntimeException('Package member failed verification.');
        $files[$target]=$bytes;
    }
    return $files;
}

function directories(array $pkg): array {
    $dirs=[''=>true];
    foreach($pkg['files'] as $rel=>$f){
        $part='';
        foreach(explode('/',dirname($rel)) as $d){
            if($d==='.')continue;
            $part.='/'.$d;$dirs[$part]=true;
        }
    }
    return array_keys($dirs);
}

function report(string $root,array $pkg): array {
    $rows=[];
    foreach(directories($pkg) as $dir){
        $path=$root.$dir;
        if(is_link($path))throw new RuntimeException('Remove vendor directory symlinks.');
        if(is_dir($path))checkPath($path,true);
        $rows['vendor'.$dir.'/']=[mode($path),'0700',is_dir($path)&&mode($path)==='0700'&&is_executable($path)];
    }
    foreach($pkg['files'] as $rel=>$f){
        $path=$root.'/'.$rel;
        $rows['vendor/'.$rel]=[mode($path),'0600',valid($path,$f)&&mode($path)==='0600'];
    }
    return $rows;
}

function install(string $admin,string $state,string $name,?string $upload=null,bool $online=true): string {
    $pkg=packages()[$name]??throw new RuntimeException('Choose a listed package.');
    $lock=fopen($state.'/dependencies.lock','c');
    if(!$lock||!flock($lock,LOCK_EX|LOCK_NB))throw new RuntimeException('Another installation is running.');
    try{
        $root=$admin.'/vendor';
        report($root,$pkg);
        $cache=$state.'/packages';
        $source='Installed files';$files=[];
        if($upload!==null){
            if(!is_uploaded_file($upload)||filesize($upload)!==$pkg['size'])throw new RuntimeException('Check the selected archive and PHP upload limit.');
            $files=unpack($pkg,file_get_contents($upload));$source='Browser upload';
        }else{
            foreach($pkg['files'] as $rel=>$f){
                if(valid($root.'/'.$rel,$f))continue;
                $path=$cache.'/'.$name.'-'.$pkg['version'].'/'.$f['source'];
                if(valid($path,$f)){
                    $files[$rel]=file_get_contents($path);$source='Expanded package';continue;
                }
                $archive=$cache.'/'.$pkg['archive'];
                if(is_file($archive)){
                    checkPath($archive);
                    if(filesize($archive)!==$pkg['size'])throw new RuntimeException('Replace the incorrect cached archive.');
                    $data=file_get_contents($archive);$source='Local archive';
                }else{
                    if(!$online)throw new RuntimeException('Missing package in offline mode.');
                    $data=download($pkg);$source='npm registry';
                }
                $files=unpack($pkg,$data);break;
            }
        }
        foreach(directories($pkg) as $dir){
            $path=$root.$dir;
            if(!is_dir($path)&&!@mkdir($path,0700))throw new RuntimeException('Create the vendor folder and its subfolders in File Manager.');
            secure($path,true);
        }
        foreach($pkg['files'] as $rel=>$f){
            $path=$root.'/'.$rel;
            if(!valid($path,$f)){
                if(file_exists($path)||is_link($path)){
                    checkPath($path);
                    // Never silently replace local customizations.
                    $backup=$state.'/vendor-backup-'.str_replace('/','_',$rel).'-'.bin2hex(random_bytes(10));
                    if(!@copy($path,$backup))throw new RuntimeException('Could not back up the previous file.');
                    secure($backup);
                }
                $tmp=dirname($path).'/.stage-'.bin2hex(random_bytes(16));
                try{
                    \SafeRoute\Installer\ConsentStore\newFile($tmp,$files[$rel]);
                    if(!valid($tmp,$f)||!@rename($tmp,$path))throw new RuntimeException('Could not publish verified file.');
                }finally{if(is_file($tmp))@unlink($tmp);}
            }
            secure($path);
        }
        if(in_array(false,array_column(report($root,$pkg),2),true))throw new RuntimeException('Recheck file contents and permissions.');
        return $source;
    }finally{fclose($lock);}
}
