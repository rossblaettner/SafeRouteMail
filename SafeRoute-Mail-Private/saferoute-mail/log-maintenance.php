#!/opt/alt/php82/usr/bin/php
<?php
declare(strict_types=1);
if(PHP_SAPI!=='cli'||getenv('REQUEST_METHOD')!==false||getenv('GATEWAY_INTERFACE')!==false) exit(1);
require __DIR__.'/private/common.php';
$log=new Logger(null,uuid());
try {
    ensurePrivateDir(PRIVATE_ROOT.'/logs');
    $p=db();
    $log=new Logger($p,$log->op);
    validateConfig();
    $deleted=$log->purgeIfDue();
    if($deleted!==null) $log->write('runtime','status','LOG_RETENTION_MAINTENANCE_COMPLETED',['deleted_rows'=>$deleted]);
    exit(0);
} catch(Throwable $e) { $log->fault($e); exit(1); }
