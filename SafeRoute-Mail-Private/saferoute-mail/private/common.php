<?php
declare(strict_types=1);
require_once __DIR__.'/config.php';
require_once __DIR__.'/log-events.php';
umask(0077);
ini_set('display_errors','0');
// Never allow raw PHP warnings to escape into Exim stderr/browser or expose credentials.
ini_set('log_errors','0');
date_default_timezone_set('UTC');
final class Fault extends RuntimeException {
    public function __construct(public readonly string $event, public readonly string $channel='runtime', public readonly string $level='error', public readonly array $details=[]) { parent::__construct($event); }
}
function uuid(): string { $b=random_bytes(16); $b[6]=chr((ord($b[6])&15)|64); $b[8]=chr((ord($b[8])&63)|128); $h=bin2hex($b); return substr($h,0,8).'-'.substr($h,8,4).'-'.substr($h,12,4).'-'.substr($h,16,4).'-'.substr($h,20); }
function keyBytes(string $hex): string { if (!preg_match('/\A[0-9a-fA-F]{64}\z/D',$hex)) throw new Fault('INVALID_GLOBAL_SECRET','runtime','critical'); return hex2bin($hex); }
function validateConfig(): void {
    if (!CONFIG_READY) throw new Fault('CONFIG_NOT_ENABLED','runtime','critical');
    keyBytes(IMAP_PASSWORD_ENCRYPTION_KEY); keyBytes(DELIVERY_TOKEN_KEY);
    if (hash_equals(strtolower(IMAP_PASSWORD_ENCRYPTION_KEY),strtolower(DELIVERY_TOKEN_KEY))) throw new Fault('GLOBAL_SECRETS_NOT_INDEPENDENT','runtime','critical');
    if (!array_key_exists(LOG_LEVEL, Logger::LEVELS) || LOG_RETENTION_DAYS<1 || LOG_RETENTION_DAYS>3650) throw new Fault('INVALID_LOG_CONFIGURATION','runtime','critical');
    foreach (['pdo_mysql','sodium','openssl'] as $ext) if(!extension_loaded($ext)) throw new Fault('REQUIRED_EXTENSION_MISSING','runtime','critical',['extension'=>$ext]);
    if (!function_exists('proc_open') || !is_executable(GPG_EXECUTABLE)) throw new Fault('GPG_UNAVAILABLE','pgp','critical');
}
function db(): PDO {
    $pw=@file_get_contents(DB_PASSWORD_FILE); if($pw===false || rtrim($pw,"\r\n")==='') throw new Fault('DB_PASSWORD_FILE_MISSING','runtime','critical');
    try { $p=new PDO(DB_DSN,DB_USER,rtrim($pw,"\r\n"),[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION,PDO::ATTR_EMULATE_PREPARES=>false,PDO::ATTR_TIMEOUT=>5]); $p->exec("SET time_zone='+00:00'"); return $p; }
    catch(Throwable $e) { throw new Fault('DATABASE_CONNECTION_FAILED','runtime','critical',['exception'=>get_class($e)]); }
    finally { unset($pw); }
}
function query(PDO $p,string $sql,array $args=[]): PDOStatement { $s=$p->prepare($sql); $s->execute($args); return $s; }
final class Logger {
    const LEVELS=['critical'=>0,'error'=>1,'warning'=>2,'status'=>3,'debug'=>4];
    const CHANNELS=['runtime','routing','credential','pgp','tls','imap','email_delivery'];
    // Only explicit non-secret fields from call sites. Never pass exception messages, protocol transcripts, message content or passwords.
    public function __construct(private ?PDO $pdo, public readonly string $op, private array $context=[]) {}
    private function fallback(string $c,string $level,string $event,?int $m,?int $s,array $data): void {
        $line=json_encode(['utc'=>gmdate('c'),'operation_uuid'=>$this->op,'channel'=>$c,'level'=>$level,'event'=>$event,'mailbox_id'=>$m,'server_id'=>$s,'details'=>$data],JSON_INVALID_UTF8_SUBSTITUTE|JSON_UNESCAPED_SLASHES);
        if ($line!==false) @file_put_contents(PRIVATE_ROOT.'/logs/database-fallback.log',$line.PHP_EOL,FILE_APPEND|LOCK_EX);
    }
    // Shared by cron and authenticated diagnostics. NULL means skipped, zero is a completed purge.
    public function purgeIfDue(): ?int {
        $p=$this->pdo;
        if(!$p || $p->inTransaction()) throw new RuntimeException('Maintenance connection unavailable');
        if(LOG_RETENTION_DAYS<1 || LOG_RETENTION_DAYS>3650) throw new RuntimeException('Invalid retention');
        $p->beginTransaction();
        try {
            $due=query($p,'SELECT (last_completed_at IS NULL OR last_completed_at <= UTC_TIMESTAMP(6) - INTERVAL 24 HOUR)
                FROM forwarder_log_retention WHERE id=1 FOR UPDATE')->fetchColumn();
            if($due===false) throw new Fault('LOG_RETENTION_STATE_MISSING');
            if((int)$due!==1) {
                $p->commit();
                return null;
            }
            $deleted=query($p,'DELETE FROM forwarder_log WHERE logged_at < UTC_TIMESTAMP(6) - INTERVAL ? DAY',
                [(int)LOG_RETENTION_DAYS])->rowCount();
            query($p,'UPDATE forwarder_log_retention SET last_completed_at=UTC_TIMESTAMP(6) WHERE id=1');
            $p->commit();
            return $deleted;
        } catch(Throwable $e) {
            if($p->inTransaction()) $p->rollBack();
            throw $e;
        }
    }
    public function write(string $c,string $level,string $event,array $data=[],?int $m=null,?int $s=null,?string $description=null): void {
        [$c,$level]=logClassification($event,$c,$level,$data);
        if(!isset(self::LEVELS[$level],self::LEVELS[LOG_LEVEL]) || self::LEVELS[$level]>self::LEVELS[LOG_LEVEL]) return;
        $data += $this->context;
        $description ??= match ($event) {
            'PRIORITY_PLAN_RESOLVED'=>'MariaDB evaluated the active rules. Counts show matches before duplicate destinations are combined.',
            'PRIORITY_GROUP_SELECTED'=>'The router selected this priority group for delivery checks.',
            'PRIORITY_GROUP_ACCEPTED'=>'All destinations in this priority group were satisfied. Lower priorities were skipped.',
            'PRIORITY_GROUP_BLOCKED'=>'Delivery stopped because a result was uncertain or a fatal error occurred.',
            'REPROCESS_PREVIEW_RESULT'=>'These destinations match the current rules. Preview made no mailbox changes.',
            'REPROCESS_SOURCE_REMOVAL_STARTED'=>'The removal intent was recorded. Source removal still needs confirmation.',
            'REPROCESS_SOURCE_REMOVED'=>'The source UID was confirmed absent after targeted removal.',
            'REPROCESS_MESSAGE_BLOCKED'=>'Processing stopped for this message. Review the recorded reason before retrying.',
            'REPROCESS_JOB_FINISHED'=>'The browser reported these final counts for the initial folder snapshot.',
            'DELIVERY_RESULT'=>match ($data['reprocess_existing']??null) {
                'source_folder'=>'The selected destination is the source folder. No additional copy was needed there.',
                'verified_prior_delivery'=>'The existing destination copy was verified. No additional copy was needed there.',
                default=>null
            },
            default=>null
        };
        if($description!==null && trim($description)!=='') $data['description']=$description;
        // Attribute shared routing events to the source mailbox in administrative reprocessing.
        // Explicit destination mailbox/server arguments still take precedence.
        if($m===null&&isset($this->context['source_mailbox_id'])){
            $m=(int)$this->context['source_mailbox_id'];$s??=$this->context['source_server_id']??null;
        }
        try {
            if(!$this->pdo || $this->pdo->inTransaction()) throw new RuntimeException('Logging connection unavailable');
            $detail=$data===[]?null:json_encode($data,JSON_THROW_ON_ERROR|JSON_INVALID_UTF8_SUBSTITUTE);
            query($this->pdo,'INSERT INTO forwarder_log(logged_at,subsystem,log_level,operation_uuid,imap_mailbox_id,imap_server_id,event_code,detail) VALUES(UTC_TIMESTAMP(6),?,?,?,?,?,?,?)',
                [$c,$level,$this->op,$m,$s,$event,$detail]);
        } catch(Throwable $e) { $this->fallback('runtime','critical','DATABASE_LOGGING_FAILED',null,null,['target'=>$c]); $this->fallback($c,$level,$event,$m,$s,$data); }
    }
    public function fault(Throwable $e,?int $m=null,?int $s=null): void {
        if($e instanceof Fault) $this->write($e->channel,$e->level,$e->event,$e->details,$m,$s);
        else { $info=['exception'=>get_class($e)]; if($e instanceof PDOException) { $info['sqlstate']=(string)$e->getCode(); $info['driver_code']=$e->errorInfo[1]??null; } $this->write('runtime',$e instanceof PDOException?'critical':'error','UNEXPECTED_FAILURE',$info,$m,$s); }
    }
}
function validAddress(string $v): string { if(strlen($v)>254 || preg_match('/[\x00-\x20\x7f-\xff]/',$v) || str_starts_with($v,'-') || !filter_var($v,FILTER_VALIDATE_EMAIL)) throw new Fault('INVALID_ENVELOPE_ADDRESS','routing'); return strtolower($v); }
function ensurePrivateDir(string $dir): void { if(!is_dir($dir) && !@mkdir($dir,0700,true) && !is_dir($dir)) throw new Fault('PRIVATE_DIRECTORY_UNAVAILABLE','runtime','critical'); if(is_link($dir) || !is_writable($dir) || (fileperms($dir)&0077)!==0) throw new Fault('PRIVATE_DIRECTORY_PERMISSIONS','runtime','critical'); }
function removeTree(string $d): void { if(!is_dir($d) || is_link($d)) return; foreach(scandir($d)?:[] as $n) { if($n==='.'||$n==='..') continue; $p=$d.'/'.$n; if(is_dir($p)&&!is_link($p)) removeTree($p); else @unlink($p); } @rmdir($d); }
