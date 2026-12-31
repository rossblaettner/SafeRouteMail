<?php
declare(strict_types=1);
namespace SafeRoute\Installer\Preflight;
function checks(string $state): array {
    $rows=[];
    $add=static function(string $label,string $observed,bool $pass,bool $blocking=true)use(&$rows):void{
        $rows[]=['label'=>$label,'observed'=>$observed,'status'=>$pass?'Passed':($blocking?'Blocked':'Manual review')];
    };
    $add('PHP 8.2 or newer',PHP_VERSION,PHP_VERSION_ID>=80200);
    $add('PHP server handler',PHP_SAPI,PHP_SAPI!=='cli');
    foreach(['pdo_mysql','sodium','openssl'] as $ext)$add('PHP extension: '.$ext,extension_loaded($ext)?'Available':'Missing',extension_loaded($ext));
    $add('Process execution',function_exists('proc_open')?'proc_open available':'proc_open unavailable',function_exists('proc_open'));
    $add('Private state directory','Owner-only, writable',(fileperms($state)&0777)===0700&&is_writable($state));
    $add('GnuPG executable','Default /usr/bin/gpg checked; configurable later',is_executable('/usr/bin/gpg'),false);
    $add('CLI PHP interpreter','Must test actual configured cPanel interpreter separately',false,false);
    $add('MariaDB connection / grants','Not tested; next implementation phase',false,false);
    $add('Apache overrides / private HTTP denial','Require explicit host verification',false,false);
    return $rows;
}
