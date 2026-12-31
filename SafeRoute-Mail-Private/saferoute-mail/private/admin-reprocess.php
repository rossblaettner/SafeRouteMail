<?php
declare(strict_types=1);
require_once __DIR__.'/admin-conversion.php';
require_once __DIR__.'/delivery.php';

// A signed folder snapshot binds each request to the physical source, its UID namespace,
// a high-water mark, and any explicit legacy envelope override. Browser counts are advisory.
function reprocessSnapshotToken(array $m,string $folder,array $job): string {
    return hash_hmac('sha256',json_encode(['reprocess-job-v1',(int)$m['imap_mailbox_id'],reprocessPhysical($m,$folder),$job['id'],$job['uidvalidity'],$job['uidnext'],$job['exists'],$job['legacy'],$job['disposition']],JSON_THROW_ON_ERROR),keyBytes(DELIVERY_TOKEN_KEY));
}
function reprocessJob(array $m,string $folder,mixed $job): array {
    if(!is_array($job)||!is_string($job['id']??null)||!preg_match('/\A[0-9a-f-]{36}\z/D',$job['id'])||
        !is_int($job['exists']??null)||$job['exists']<0||!is_string($job['legacy']??null)||!is_string($job['ticket']??null)) throw new Fault('REPROCESS_JOB_INVALID','routing');
    reprocessDisposition($job['disposition']??null);
    adminUid($job['uidvalidity']??null); adminUid($job['uidnext']??null);
    if(!hash_equals(reprocessSnapshotToken($m,$folder,$job),$job['ticket'])) throw new Fault('REPROCESS_JOB_SCOPE_CHANGED','routing','warning');
    return $job;
}
function reprocessDisposition(mixed $mode): string {
    if(!in_array($mode,['preview','copy','move'],true))throw new Fault('REPROCESS_MODE_INVALID','routing');
    if($mode==='move'&&(!defined('ENABLE_ADMIN_REPROCESS_MOVE')||ENABLE_ADMIN_REPROCESS_MOVE!==true))throw new Fault('REPROCESS_MOVE_DISABLED','routing','warning');
    return $mode;
}
function reprocessRecipient(string $recipient): string {
    $recipient=validAddress($recipient);
    if(ALLOWED_RECIPIENTS&&!in_array($recipient,ALLOWED_RECIPIENTS,true)) throw new Fault('ENVELOPE_RECIPIENT_NOT_ALLOWED','routing');
    return $recipient;
}
function reprocessSource(PDO $p,array $m,string $folder,string $validity,string $uid,string $stored,string $legacy): array {
    $physical=reprocessPhysical($m,$folder);
    $rows=query($p,"SELECT id,reprocess_removal_state,reprocess_recipient,reprocess_lineage,reprocess_original_sha256,reprocess_stored_sha256 FROM imap_delivery_state WHERE reprocess_physical=? AND uidvalidity=? AND message_uid=? AND state='accepted' LIMIT 2",[$physical,$validity,$uid])->fetchAll(PDO::FETCH_ASSOC);
    if(count($rows)>1) throw new Fault('REPROCESS_PROVENANCE_AMBIGUOUS','routing','warning');
    if(!$rows) {
        if($legacy==='') throw new Fault('REPROCESS_RECIPIENT_UNKNOWN','routing','warning');
        // Explicit operator-supplied envelope; never derive it from arbitrary message headers.
        $recipient=reprocessRecipient($legacy);$digest=hash('sha256',$stored);
        return ['recipient'=>$recipient,'lineage'=>reprocessLineage($recipient,$stored),'original_sha256'=>$digest,'recovery'=>false,'legacy'=>true];
    }
    $r=$rows[0];if(($r['reprocess_removal_state']??'retained')!=='retained')throw new Fault('REPROCESS_REMOVAL_RECONCILIATION_REQUIRED','imap','warning');$digest=hash('sha256',$stored);
    if(!hash_equals((string)$r['reprocess_stored_sha256'],$digest)) throw new Fault('REPROCESS_SOURCE_CONTENT_MISMATCH','routing','warning');
    return ['source_id'=>$r['id']??null,'recipient'=>reprocessRecipient($r['reprocess_recipient']),'lineage'=>$r['reprocess_lineage'],'original_sha256'=>$r['reprocess_original_sha256'],'recovery'=>!hash_equals($r['reprocess_original_sha256'],$digest),'legacy'=>false];
}
function reprocessVerifyDestination(PDO $p,array $m,array $row,Logger $log): void {
    if(!$row['uidvalidity']||!$row['message_uid']||!$row['reprocess_stored_sha256']) throw new Fault('REPROCESS_DESTINATION_RECONCILIATION_REQUIRED','imap','warning');
    $imap=adminConnection($p,$m,$log);
    try {
        $snap=$imap->examineFolder($m['destination_folder']);
        if($snap['uidvalidity']!==(string)$row['uidvalidity']) throw new Fault('REPROCESS_DESTINATION_RECONCILIATION_REQUIRED','imap','warning');
        $raw=$imap->fetchMessageUid((string)$row['message_uid'],MAX_BYTES);
        if(!hash_equals($row['reprocess_stored_sha256'],hash('sha256',$raw))) throw new Fault('REPROCESS_DESTINATION_RECONCILIATION_REQUIRED','imap','warning');
    } finally {$imap->close();}
}
// Preview evaluates configured destination identities in priority order, not network success.
function reprocessPreview(PDO $p,array $source,string $folder,array $origin,Logger $log): array {
    $groups=[];$sourcePhysical=reprocessPhysical($source,$folder);
    foreach(checkedGroups($p,routeBatches($p,$origin['recipient'],$log)) as $g){
        $targets=[];
        foreach($g['destinations'] as $d){
            $target=['destination'=>$d['destination'],'folder'=>null,'same_source'=>null,'configuration'=>'unresolved'];
            try {
                $m=mailboxConfig($p,$d['destination']);
                if((int)$m['imap_mailbox_id']!==$d['mailbox_id'])throw new Fault('MAILBOX_MAPPING_CHANGED','routing');
                $target['folder']=$m['destination_folder'];$target['same_source']=hash_equals($sourcePhysical,reprocessPhysical($m,$m['destination_folder']));$target['configuration']='configured';
            } catch(Fault $e){$target['configuration']=$e->event;}
            $targets[]=$target;
        }
        $groups[]=['priority'=>$g['priority'],'destinations'=>$targets];
    }
    return ['flag'=>'previewed','priority'=>$groups[0]['priority']??null,'groups'=>$groups,'copies'=>0,'existing'=>0,'moved'=>false];
}
// Re-read exact accepted destination records. Only retained rows may satisfy a move.
function reprocessAcceptedRows(PDO $p,string $lineage,string $physical): array {
    return query($p,"SELECT uidvalidity,message_uid,reprocess_stored_sha256 FROM imap_delivery_state WHERE reprocess_lineage=? AND reprocess_physical=? AND state='accepted' AND reprocess_removal_state='retained' ORDER BY id DESC LIMIT 2",[$lineage,$physical])->fetchAll(PDO::FETCH_ASSOC);
}
// Source removal is deliberately journaled before UID STORE, never auto-retried after uncertainty.
function reprocessRemoveSource(PDO $p,array $source,string $folder,array $origin,array $snapshot,Logger $log): void {
    $id=$origin['source_id']??null;
    if(!$id||$origin['legacy'])throw new Fault('REPROCESS_MOVE_PROVENANCE_REQUIRED','routing','warning');
    $imap=adminConnection($p,$source,$log);
    try {
        $selected=$imap->selectRemovalFolder($folder);
        if($selected['uidvalidity']!==$snapshot['uidvalidity'])throw new Fault('ADMIN_SOURCE_UIDVALIDITY_CHANGED','imap','warning');
        $stored=$imap->fetchMessageUid($snapshot['uid'],MAX_BYTES);
        if(!hash_equals($snapshot['digest'],hash('sha256',$stored)))throw new Fault('REPROCESS_SOURCE_CONTENT_MISMATCH','imap','warning');
        if(query($p,"UPDATE imap_delivery_state SET reprocess_removal_state='removing',reprocess_removal_operation=?,reprocess_removal_at=UTC_TIMESTAMP(6) WHERE id=? AND reprocess_removal_state='retained' AND state='accepted' AND reprocess_physical=? AND uidvalidity=? AND message_uid=? AND reprocess_stored_sha256=?",[$log->op,$id,reprocessPhysical($source,$folder),$snapshot['uidvalidity'],$snapshot['uid'],$snapshot['digest']])->rowCount()!==1)throw new Fault('REPROCESS_REMOVAL_RECONCILIATION_REQUIRED','imap','warning');
        $log->write('routing','status','REPROCESS_SOURCE_REMOVAL_STARTED',['delivery_id'=>$id]);
        $imap->expungeVerifiedUid($snapshot['uid']);
        if(query($p,"UPDATE imap_delivery_state SET reprocess_removal_state='removed',reprocess_removal_at=UTC_TIMESTAMP(6) WHERE id=? AND reprocess_removal_state='removing' AND reprocess_removal_operation=?",[$id,$log->op])->rowCount()!==1)throw new Fault('REPROCESS_REMOVAL_RECONCILIATION_REQUIRED','imap','warning');
        $log->write('routing','status','REPROCESS_SOURCE_REMOVED',['delivery_id'=>$id]);
    } finally {$imap->close();}
}
function reprocessPlan(PDO $p,array $source,string $folder,array $origin,string $raw,Logger $log,string $disposition,array $snapshot): array {
    $recipient=$origin['recipient'];$lineage=reprocessLineage($recipient,$raw);
    if(!hash_equals($origin['lineage'],$lineage)) throw new Fault('REPROCESS_ORIGINAL_CONTENT_MISMATCH','pgp','warning');
    // Same whole-message lock as Exim ingress; tokens for new targets are separate from Exim retries.
    $lock='sfp:'.substr(messageHmac("priority-v1\0".$recipient."\0",$raw),0,60);
    if((int)query($p,'SELECT GET_LOCK(?,5)',[$lock])->fetchColumn()!==1) throw new Fault('MESSAGE_LOCK_UNAVAILABLE','email_delivery');
    $counts=['new'=>0,'existing'=>0];$successful=[];$sourcePhysical=reprocessPhysical($source,$folder);
    try {
        // Recheck source provenance under the original-message lock (another job may have moved it).
        if(isset($origin['source_id'])&&query($p,"SELECT reprocess_removal_state FROM imap_delivery_state WHERE id=? AND state='accepted'",[$origin['source_id']])->fetchColumn()!=='retained')throw new Fault('REPROCESS_REMOVAL_RECONCILIATION_REQUIRED','imap','warning');
        // A previous uncertain APPEND anywhere for this original must be reconciled before replay.
        $uncertain=query($p,"SELECT 1 FROM imap_delivery_state WHERE reprocess_lineage=? AND (state IN ('appending','uncertain') OR reprocess_removal_state='removing') LIMIT 1",[$lineage])->fetchColumn();
        $ingressStates=existingMessageStates($p,$recipient,$raw);
        if($uncertain || array_filter($ingressStates,fn($s)=>in_array($s['state'],['appending','uncertain'],true))) throw new Fault('REPROCESS_RECONCILIATION_REQUIRED','email_delivery','warning');
        $groups=checkedGroups($p,routeBatches($p,$recipient,$log));
        // Fresh lookup and priority zero index on every message; never reuse original retry priority.
        $result=processPriorityGroups($groups,0,function(array $d)use($p,$recipient,$raw,$log,$lineage,$sourcePhysical,$ingressStates,&$counts,&$successful){
            $mid=$d['mailbox_id'];
            if($mid===null) return deliveryResult($log,DELIVERY_FATAL_FAILURE,null,null,$d,'MAILBOX_CONFIGURATION_MISSING_OR_AMBIGUOUS',null);
            try {$m=mailboxConfig($p,$d['destination']);}
            catch(Throwable $e) {
                $log->fault($e,$mid);
                return deliveryResult($log,classifyDeliveryFailure($e,'config',false),$mid,null,$d,$e instanceof Fault?$e->event:'UNEXPECTED_FAILURE',null);
            }
            $sid=(int)$m['imap_server_id'];
            if((int)$m['imap_mailbox_id']!==$mid) throw new Fault('MAILBOX_MAPPING_CHANGED','routing');
            $physical=reprocessPhysical($m,$m['destination_folder']);
            if(hash_equals($sourcePhysical,$physical)){
                $counts['existing']++;$successful[$d['priority']][$physical]=null;
                return deliveryResult($log,DELIVERY_ALREADY_ACCEPTED,$mid,$sid,$d,null,null,['reprocess_existing'=>'source_folder']);
            }
            $rows=reprocessAcceptedRows($p,$lineage,$physical);
            if($rows) {
                try {
                    if(count($rows)!==1) throw new Fault('REPROCESS_DESTINATION_RECONCILIATION_REQUIRED','imap','warning');
                    reprocessVerifyDestination($p,$m,$rows[0],$log);
                } catch(Throwable $e) {
                    $log->fault($e,$mid,$sid);
                    return deliveryResult($log,DELIVERY_UNCERTAIN,$mid,$sid,$d,'REPROCESS_DESTINATION_RECONCILIATION_REQUIRED',null);
                }
                $counts['existing']++;$successful[$d['priority']][$physical]=$m;
                return deliveryResult($log,DELIVERY_ALREADY_ACCEPTED,$mid,$sid,$d,null,null,['reprocess_existing'=>'verified_prior_delivery']);
            }
            // A pre-migration Exim acceptance for this logical destination may be a
            // duplicate; its old physical folder is unknown. Require reconciliation.
            if(($ingressStates[$mid]['state']??null)==='accepted'){
                $old=query($p,'SELECT reprocess_physical FROM imap_delivery_state WHERE delivery_token=?',[deliveryToken($recipient,$raw,$mid)])->fetchColumn();
                if(!$old) return deliveryResult($log,DELIVERY_UNCERTAIN,$mid,$sid,$d,'REPROCESS_DESTINATION_RECONCILIATION_REQUIRED',null);
            }
            $retired=query($p,"SELECT MAX(id) FROM imap_delivery_state WHERE reprocess_lineage=? AND reprocess_physical=? AND reprocess_removal_state='removed'",[$lineage,$physical])->fetchColumn();
            $r=deliver($p,$m,$recipient,$raw,$log,$d,reprocessToken($lineage,$physical,$retired===null||$retired===false?null:(string)$retired));
            if($r['flag']===DELIVERY_ACCEPTED){$counts['new']++;$successful[$d['priority']][$physical]=$m;}
            elseif($r['flag']===DELIVERY_ALREADY_ACCEPTED) {
                // Should be impossible: accepted state with no matching provenance must not count as verified.
                return deliveryResult($log,DELIVERY_UNCERTAIN,$mid,$sid,$d,'REPROCESS_DESTINATION_RECONCILIATION_REQUIRED',null);
            }
            return $r;
        },fn($event,$level,$details)=>$log->write('routing',$level,$event,$details));
        $result+=['copies'=>$counts['new'],'existing'=>$counts['existing'],'moved'=>false];
        if($disposition==='move'&&deliverySucceeded($result)){
            $targets=$successful[$result['priority']]??[];
            // A winning group containing the source must retain it, even if other destinations were added.
            if(!$targets||array_key_exists($sourcePhysical,$targets))return $result;
            try {
                foreach($targets as $physical=>$m){
                    $rows=reprocessAcceptedRows($p,$lineage,$physical);
                    if(count($rows)!==1)throw new Fault('REPROCESS_DESTINATION_RECONCILIATION_REQUIRED','imap','warning');
                    reprocessVerifyDestination($p,$m,$rows[0],$log);
                }
                $log->write('routing','status','REPROCESS_MOVE_DESTINATIONS_VERIFIED',['priority'=>$result['priority'],'destinations'=>count($targets)]);
                reprocessRemoveSource($p,$source,$folder,$origin,$snapshot,$log);
                $result['moved']=true;
            }catch(Throwable $e){
                $log->fault($e);
                $result['flag']=DELIVERY_UNCERTAIN;$result['reason']='REPROCESS_REMOVAL_RECONCILIATION_REQUIRED';
                $log->write('routing','warning','REPROCESS_MOVE_BLOCKED',['reason'=>$e instanceof Fault?$e->event:'UNEXPECTED_FAILURE']);
            }
        }
        return $result;
    } finally {query($p,'SELECT RELEASE_LOCK(?)',[$lock]);}
}
function adminReprocess(PDO $p,array $q,string $action,Logger $requestLog): array {
    if(!reprocessEnabled()) throw new Fault('REPROCESS_DISABLED','routing','warning');
    $m=adminMailbox($p,$q['mailbox']??null);$mid=(int)$m['imap_mailbox_id'];$sid=(int)$m['imap_server_id'];$folder=adminFolder($q['source']??null);
    // Check migration before any side-effect. No DDL at runtime.
    query($p,'SELECT reprocess_lineage,reprocess_recipient,reprocess_physical,reprocess_original_sha256,reprocess_stored_sha256,reprocess_removal_state,reprocess_removal_operation,reprocess_removal_at FROM imap_delivery_state LIMIT 0');
    $job=$action==='reprocess_begin'?null:reprocessJob($m,$folder,$q['job']??null);
    $disposition=$job?$job['disposition']:reprocessDisposition($q['disposition']??'copy');
    if($disposition!=='preview'&&!ENABLE_DELIVERY)throw new Fault('DELIVERY_DISABLED','runtime','warning');
    $log=new Logger($p,$requestLog->op,['reprocess_disposition'=>$disposition,'reprocess_job'=>$job['id']??null,'source_mailbox_id'=>$mid,'source_server_id'=>$sid,'source_folder'=>$folder,'source_uidvalidity'=>$job['uidvalidity']??null]);
    if($action==='reprocess_finish'){
        $status=$q['status']??null;
        if(!in_array($status,['completed','stopped','blocked','snapshot_changed'],true)) throw new Fault('REPROCESS_JOB_INVALID','routing');
        $summary=$q['summary']??null;
        if(!is_array($summary))throw new Fault('REPROCESS_JOB_INVALID','routing');
        $counts=[];foreach(['routed','satisfied','blocked','failed','uncertain','copies','previewed','moved'] as $k){
            if(!is_int($summary[$k]??null)||$summary[$k]<0)throw new Fault('REPROCESS_JOB_INVALID','routing');
            $counts[$k]=$summary[$k];
        }
        $log->write('routing',$status==='completed'?'status':'warning','REPROCESS_JOB_FINISHED',['client_reported_status'=>$status,'client_reported_counts'=>$counts,'snapshot_count'=>$job['exists']],$mid,$sid);
        return ['recorded'=>true];
    }
    $imap=null;$uid=null;
    try {
        $imap=adminConnection($p,$m,$log);$snap=$action==='reprocess_begin'&&$disposition==='move'?$imap->selectRemovalFolder($folder):$imap->examineFolder($folder);
        if($action==='reprocess_begin'){
            $legacy=$q['legacy']??'';
            if(!is_string($legacy)) throw new Fault('REPROCESS_JOB_INVALID','routing');
            if($legacy!=='')$legacy=reprocessRecipient($legacy);
            if($disposition==='move'&&($q['confirm_move']??false)!==true)throw new Fault('REPROCESS_MOVE_CONFIRMATION_REQUIRED','routing','warning');
            if($disposition==='move'&&$legacy!=='')throw new Fault('REPROCESS_MOVE_PROVENANCE_REQUIRED','routing','warning');
            $job=['id'=>uuid(),'uidvalidity'=>$snap['uidvalidity'],'uidnext'=>$snap['uidnext'],'exists'=>$snap['exists'],'legacy'=>$legacy,'disposition'=>$disposition];
            $job['ticket']=reprocessSnapshotToken($m,$folder,$job);
            $log->write('routing','status','REPROCESS_JOB_STARTED',['reprocess_job'=>$job['id'],'source_uidvalidity'=>$job['uidvalidity'],'snapshot_count'=>$job['exists'],'uidnext'=>$job['uidnext'],'legacy_override'=>$legacy!==''?$legacy:null],$mid,$sid);
            return $job;
        }
        if($snap['uidvalidity']!==$job['uidvalidity']) throw new Fault('ADMIN_SOURCE_UIDVALIDITY_CHANGED','imap','warning');
        if($action==='reprocess_uids'){
            return adminSearchPage($imap,$q,$job);
        }
        $uid=adminUid($q['uid']??null);
        if((int)$uid>=(int)$job['uidnext']) throw new Fault('ADMIN_UID_WINDOW_INVALID','imap');
        $log=new Logger($p,$requestLog->op,['reprocess_job'=>$job['id'],'reprocess_disposition'=>$disposition,'source_mailbox_id'=>$mid,'source_server_id'=>$sid,'source_folder'=>$folder,'source_uidvalidity'=>$job['uidvalidity'],'source_uid'=>$uid]);
        if($action==='reprocess_blocked'){
            $code=$q['code']??null;
            if(!is_string($code)||!preg_match('/\A[A-Z0-9_]{3,80}\z/D',$code))throw new Fault('REPROCESS_JOB_INVALID','routing');
            $log->write('routing','warning','REPROCESS_MESSAGE_BLOCKED',['client_reported_reason'=>$code],$mid,$sid);
            return ['recorded'=>true];
        }
        if($action!=='reprocess_run')throw new Fault('ADMIN_ACTION_UNKNOWN');
        $stored=$imap->fetchMessageUid($uid,MAX_BYTES);$imap->close();$imap=null;
        $log->write('routing','status','REPROCESS_MESSAGE_STARTED',[],$mid,$sid);
        $origin=reprocessSource($p,$m,$folder,$job['uidvalidity'],$uid,$stored,$job['legacy']);
        if($disposition==='preview'){
            $r=reprocessPreview($p,$m,$folder,$origin,$log);$log->write('routing','status','REPROCESS_PREVIEW_RESULT',$r,$mid,$sid);return $r+['operation'=>$log->op];
        }
        if($disposition==='move'&&($origin['legacy']||!$origin['source_id']))throw new Fault('REPROCESS_MOVE_PROVENANCE_REQUIRED','routing','warning');
        if($origin['recovery']){
            if(!isset($q['original'])){
                // Keep browser request bounded to its existing 10 MiB decryption limit.
                if(strlen($stored)>ADMIN_COPY_LIMIT)throw new Fault('REPROCESS_RECOVERY_SIZE_LIMIT','pgp','warning');
                $log->write('routing','status','REPROCESS_ORIGINAL_KEY_REQUIRED',['recipient'=>$origin['recipient']],$mid,$sid);
                return ['flag'=>'recovery_required','raw'=>base64_encode($stored),'original_sha256'=>$origin['original_sha256']];
            }
            if(!is_string($q['original'])||strlen($q['original'])>4*ceil(ADMIN_COPY_LIMIT/3))throw new Fault('REPROCESS_RECOVERY_SIZE_LIMIT','pgp');
            $raw=base64_decode($q['original'],true);
            if($raw===false||!hash_equals($origin['original_sha256'],hash('sha256',$raw)))throw new Fault('REPROCESS_ORIGINAL_CONTENT_MISMATCH','pgp','warning');
        } else {$raw=$stored;}
        // Exactly original bytes (or explicitly authorized as-stored legacy MIME); no To/Cc inference.
        $checked=captureMessage($raw,$log);
        if($checked!==$raw)throw new Fault('REPROCESS_ORIGINAL_CONTENT_MISMATCH','routing');
        $log->write('routing','status','REPROCESS_RULES_REEVALUATING',['recipient'=>$origin['recipient'],'legacy_override'=>$origin['legacy']],$mid,$sid);
        $r=reprocessPlan($p,$m,$folder,$origin,$raw,$log,$disposition,['uid'=>$uid,'uidvalidity'=>$job['uidvalidity'],'digest'=>hash('sha256',$stored)]);
        $log->write('routing',deliverySucceeded($r)?'status':'warning','REPROCESS_MESSAGE_RESULT',$r,$mid,$sid);
        return $r+['operation'=>$log->op];
    } catch(Throwable $e) {
        $log->fault($e,$mid,$sid);
        if($uid!==null)$log->write('routing','warning','REPROCESS_MESSAGE_BLOCKED',['reason'=>$e instanceof Fault?$e->event:'UNEXPECTED_FAILURE'],$mid,$sid);
        throw $e;
    } finally {if($imap)$imap->close();}
}
