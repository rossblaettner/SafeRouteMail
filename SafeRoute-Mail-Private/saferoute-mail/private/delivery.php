<?php
declare(strict_types=1);
require_once __DIR__.'/credentials.php';
require_once __DIR__.'/routing.php';
require_once __DIR__.'/encryption-policy.php';
require_once __DIR__.'/pgp.php';
require_once __DIR__.'/imap.php';
require_once __DIR__.'/reprocess-identity.php';
// Shared incremental HMAC; avoids allocating a second full-size MIME string.
function messageHmac(string $prefix,string $raw): string {
    $h=hash_init('sha256',HASH_HMAC,keyBytes(DELIVERY_TOKEN_KEY));
    hash_update($h,$prefix);
    hash_update($h,$raw);
    return hash_final($h);
}
function deliveryToken(string $source,string $raw,int $mid): string {
    return messageHmac("v1\0".$source."\0".$mid."\0",$raw);
}
// Delivery result flags: mutually exclusive strings, never boolean or bitmask.
const DELIVERY_ACCEPTED='accepted';
const DELIVERY_ALREADY_ACCEPTED='already_accepted';
const DELIVERY_SAFE_FAILURE='safe_failure';
const DELIVERY_UNCERTAIN='uncertain';
const DELIVERY_FATAL_FAILURE='fatal_failure';
function deliverySucceeded(array $r): bool { return in_array($r['flag'],[DELIVERY_ACCEPTED,DELIVERY_ALREADY_ACCEPTED],true); }
function deliveryResult(Logger $log,string $flag,?int $mid,?int $sid,array $rule,?string $reason,?string $effective,array $context=[]): array {
    $r=['flag'=>$flag,'reason'=>$reason,'mailbox_id'=>$mid,'effective_policy'=>$effective];
    // email_delivery/status, warning or error: one outcome per attempted or skipped mailbox.
    if($flag===DELIVERY_ACCEPTED && isset($rule['ingress_recipient'])) {
        $context['ingress_recipient']=$rule['ingress_recipient'];
        $context['matched_patterns']=$rule['matched_patterns'];
    }
    $log->write('email_delivery',deliverySucceeded($r)?'status':($flag===DELIVERY_UNCERTAIN?'warning':'error'),'DELIVERY_RESULT',[
        'result_flag'=>$flag,'reason'=>$reason,'effective_policy'=>$effective,'priority'=>$rule['priority']??null,'forwarder_ids'=>$rule['forwarder_ids']??[]
    ]+$context,$mid,$sid);
    return $r;
}
function classifyDeliveryFailure(Throwable $e,string $phase,bool $possiblyTransmitted): string {
    if($possiblyTransmitted || ($e instanceof Fault && in_array($e->event,['DELIVERY_RECONCILIATION_REQUIRED','IMAP_PREMATURE_APPEND_OK','DELIVERY_ACCEPTED_STATE_WRITE_FAILED'],true))) return DELIVERY_UNCERTAIN;
    if(!$e instanceof Fault) return DELIVERY_FATAL_FAILURE;
    if($phase==='encryption' && pgpOperationalFailure($e)) return DELIVERY_SAFE_FAILURE;
    if($phase==='config' && $e->event==='MAILBOX_OR_SERVER_INACTIVE') return DELIVERY_SAFE_FAILURE;
    if(in_array($phase,['connection','folder','append'],true) && in_array($e->event,[
        'IMAP_TCP_CONNECT_FAILED','TLS_HANDSHAKE_OR_VALIDATION_FAILED','IMAP_STARTTLS_REJECTED',
        'IMAP_AUTHENTICATION_REJECTED','IMAP_READ_FAILED_OR_TIMEOUT','IMAP_WRITE_FAILED_OR_TIMEOUT','IMAP_TIMEOUT','IMAP_SERVER_BYE',
        'IMAP_FOLDER_LIST_FAILED','IMAP_FOLDER_NOT_SELECTABLE','IMAP_FOLDER_CREATION_FAILED','IMAP_APPEND_REJECTED'
    ],true)) return DELIVERY_SAFE_FAILURE;
    return DELIVERY_FATAL_FAILURE;
}
function deliver(PDO $p,array $m,string $source,string $raw,Logger $log,array $rule=[],?string $token=null,bool $acceptedOnly=false): array {
    $mid=(int)$m['imap_mailbox_id']; $sid=isset($m['imap_server_id'])?(int)$m['imap_server_id']:null;
    // Internal callers may reuse a token computed for this exact source/raw/mailbox.
    $token??=deliveryToken($source,$raw,$mid);
    $lock='sf:'.substr($token,0,60); $locked=false; $literalStarted=false; $accepted=false; $phase='state'; $effective=null; $imap=null; $secret=null;
    try {
        if((int)query($p,'SELECT GET_LOCK(?,5)',[$lock])->fetchColumn()!==1) throw new Fault('DELIVERY_LOCK_UNAVAILABLE','email_delivery'); $locked=true;
        $state=query($p,'SELECT * FROM imap_delivery_state WHERE delivery_token=?',[$token])->fetch(PDO::FETCH_ASSOC);
        if(($state['state']??null)==='accepted') {
            if(isset($rule['priority']) && ($state['accepted_priority']===null || (int)$state['accepted_priority']!==(int)$rule['priority'])) {
                // Under the mailbox lock, the priority is known to differ. Verify the durable UPDATE.
                $n=query($p,"UPDATE imap_delivery_state SET accepted_priority=? WHERE delivery_token=? AND state='accepted'",[(int)$rule['priority'],$token])->rowCount();
                if($n!==1) throw new Fault('DELIVERY_PRIORITY_STATE_WRITE_FAILED','email_delivery','critical');
            }
            return deliveryResult($log,DELIVERY_ALREADY_ACCEPTED,$mid,$sid,$rule,null,null,['delivery_id'=>$state['id']]);
        }
        if($state && $state['state']!=='pending') throw new Fault('DELIVERY_RECONCILIATION_REQUIRED','email_delivery','warning',['delivery_id'=>$state['id'],'state'=>$state['state'],'outer_message_id'=>$state['outer_message_id'],'outer_message_id_may_be_unused'=>true]);
        if($acceptedOnly) throw new Fault('DELIVERY_STATE_CHANGED','email_delivery','critical');
        // Resolve only a destination that actually needs delivery. Direct diagnostics may supply full config.
        if($sid===null) {
            $phase='config';
            $m=mailboxConfig($p,$rule['destination']); $sid=(int)$m['imap_server_id'];
            if((int)$m['imap_mailbox_id']!==$mid) throw new Fault('MAILBOX_MAPPING_CHANGED','routing');
        }
        $phase='state';
        if(!$state) {
            $outer='sf-'.bin2hex(random_bytes(24)).'@'.substr(strrchr(OUTER_FROM,'@'),1);
            query($p,'INSERT INTO imap_delivery_state(delivery_token,imap_mailbox_id,operation_uuid,outer_message_id) VALUES(?,?,?,?) ON DUPLICATE KEY UPDATE id=id',[$token,$mid,$log->op,$outer]);
            $state=query($p,'SELECT * FROM imap_delivery_state WHERE delivery_token=?',[$token])->fetch(PDO::FETCH_ASSOC);
            if(!$state || $state['state']!=='pending') throw new Fault('DELIVERY_STATE_CHANGED','email_delivery','critical');
        }
        $log->write('email_delivery','status','DELIVERY_STARTED',['delivery_id'=>$state['id']],$mid,$sid);
        $phase='encryption'; $policy=$m['pgp_encryption_policy']??null;
        $payload=selectRoutePayload($m,$raw,
            fn()=>encryptedMessage($p,$m,$raw,$state['outer_message_id'],$log),
            function(string $event,?Fault $e) use($log,$mid,$sid,$raw,$rule,$policy) {
                if($e) $log->fault($e,$mid,$sid);
                // pgp/warning: only explicit DB policy or matched-rule exception permits plaintext.
                $log->write('pgp','warning',$event,['bytes'=>strlen($raw),'mailbox_policy'=>$policy,'effective_policy'=>'disabled','reason'=>$e?->event,'priority'=>$rule['priority']??null,'forwarder_ids'=>$rule['forwarder_ids']??[]],$mid,$sid);
            },$rule);
        $message=$payload['message']; $effective=$payload['effective_policy'];
        $phase='credential';
        $secret=mailboxPassword($p,$mid,$log);
        $phase='connection'; $imap=ImapConnection::authenticated($p,$m,$log,$secret); sodium_memzero($secret); $secret=null;
        query($p,'UPDATE imap_mailboxes SET last_verified_at=UTC_TIMESTAMP() WHERE id=?',[$mid]);
        $log->write('imap','status','IMAP_AUTHENTICATED',[],$mid,$sid);
        $folderAudit=fn($event,$level)=>$log->write('imap',$level,$event,['folder'=>$m['destination_folder']],$mid,$sid);
        $provenance=reprocessEnabled()?reprocessProvenance($m,$source,$raw,$message):null;
        $beforeLiteral=function() use($p,$token,&$literalStarted,$log,$mid,$sid,$provenance) {
            // Persist provenance in the same durable transition as the APPEND guard.
            $extra=$provenance?',reprocess_lineage=?,reprocess_recipient=?,reprocess_physical=?,reprocess_original_sha256=?,reprocess_stored_sha256=?':'';
            $n=query($p,"UPDATE imap_delivery_state SET state='appending',operation_uuid=?$extra WHERE delivery_token=? AND state='pending'",array_merge([$log->op],$provenance??[],[$token]))->rowCount();
            if($n!==1) throw new Fault('DELIVERY_STATE_TRANSITION_FAILED','email_delivery','critical');
            $literalStarted=true; $log->write('imap','debug','IMAP_APPEND_LITERAL_START',[],$mid,$sid);
        };
        // The protocol adapter handles LIST/CREATE/retry; this callback alone resets durable state.
        $onRejected=function() use($p,$token,&$literalStarted): void {
            if(!$literalStarted) return;
            $n=query($p,"UPDATE imap_delivery_state SET state='pending' WHERE delivery_token=? AND state='appending'",[$token])->rowCount();
            if($n!==1) throw new Fault('DELIVERY_STATE_TRANSITION_FAILED','email_delivery','critical');
            $literalStarted=false;
        };
        $phase='append';
        $r=$imap->appendWithFolder($m['destination_folder'],$message,$beforeLiteral,$onRejected,$folderAudit);
        if($r['status']!=='OK') throw new Fault('IMAP_APPEND_REJECTED','imap','error',array_intersect_key($r,array_flip(['status','code'])));
        $accepted=true;
        $n=query($p,"UPDATE imap_delivery_state SET state='accepted',uidvalidity=?,message_uid=?,accepted_priority=? WHERE delivery_token=? AND state='appending'",[$r['uidvalidity']??null,$r['uid']??null,$rule['priority']??null,$token])->rowCount();
        if($n!==1) throw new Fault('DELIVERY_ACCEPTED_STATE_WRITE_FAILED','email_delivery','critical');
        $log->write('imap','status','IMAP_APPEND_ACCEPTED',['uidvalidity'=>$r['uidvalidity']??null,'uid'=>$r['uid']??null,'bytes'=>strlen($message)],$mid,$sid);
        return deliveryResult($log,DELIVERY_ACCEPTED,$mid,$sid,$rule,null,$effective,['delivery_id'=>$state['id'],'outer_message_id'=>$effective==='required'?$state['outer_message_id']:null,'pgp_policy'=>$policy]);
    } catch(Throwable $e) {
        if($literalStarted) { try { query($p,"UPDATE imap_delivery_state SET state='uncertain' WHERE delivery_token=? AND state='appending'",[$token]); } catch(Throwable $stateError) { $log->fault($stateError,$mid,$sid); }
            $log->write('email_delivery','warning','APPEND_OUTCOME_UNCERTAIN',['token'=>$token,'server_ok_seen'=>$accepted],$mid,$sid);
        }
        // A protocol-invalid premature OK is ambiguous even before the literal callback.
        if(!$literalStarted && $e instanceof Fault && $e->event==='IMAP_PREMATURE_APPEND_OK') {
            try {
                $extra=isset($provenance)?',reprocess_lineage=?,reprocess_recipient=?,reprocess_physical=?,reprocess_original_sha256=?,reprocess_stored_sha256=?':'';
                query($p,"UPDATE imap_delivery_state SET state='uncertain'$extra WHERE delivery_token=? AND state='pending'",array_merge($provenance??[],[$token]));
            }
            catch(Throwable $stateError) { $log->fault($stateError,$mid,$sid); }
        }
        $log->fault($e,$mid,$sid);
        $flag=classifyDeliveryFailure($e,$phase,$literalStarted||$accepted);
        // email_delivery: one structured attempt result; underlying subsystem fault logged above.
        return deliveryResult($log,$flag,$mid,$sid,$rule,$e instanceof Fault?$e->event:'UNEXPECTED_FAILURE',$effective,['phase'=>$phase,'delivery_id'=>$state['id']??null]);
    } finally { if(is_string($secret)) sodium_memzero($secret); if($imap) $imap->close(); if($locked) try { query($p,'SELECT RELEASE_LOCK(?)',[$lock]); } catch(Throwable $e) { $log->fault($e,$mid,$sid); } }
}
// routing/email_delivery: no logs used as authoritative retry state. Existing per-mailbox
// HMAC tokens remain unchanged. An accepted complete group resolves the whole invocation.
function retryDecision(array $groups,array $states): array {
    $membership=[]; $indices=[];
    foreach($groups as $i=>$g) {
        $indices[$g['priority']]=$i;
        foreach($g['destinations'] as $d) if($d['mailbox_id']!==null) $membership[$d['mailbox_id']][$g['priority']]=true;
    }
    foreach($states as $st) if(in_array($st['state'],['appending','uncertain'],true)) return ['flag'=>DELIVERY_UNCERTAIN,'start'=>null,'priority'=>null];
    $start=0;
    foreach($states as $mid=>$st) {
        if(!isset($membership[$mid]) || !in_array($st['state'],['accepted','pending'],true)) return ['flag'=>DELIVERY_FATAL_FAILURE,'start'=>null,'priority'=>null];
        $priority=$st['accepted_priority'];
        if($st['state']==='accepted' && $priority!==null) {
            if(!isset($membership[$mid][$priority],$indices[$priority])) return ['flag'=>DELIVERY_FATAL_FAILURE,'start'=>null,'priority'=>null];
            $start=max($start,$indices[$priority]);
        }
    }
    // A group is complete only if every member has durable acceptance attributed to it.
    // Legacy accepted rows without a priority can satisfy the first group only; no inferred fallback.
    foreach($groups as $i=>$g) {
        $complete=true; foreach($g['destinations'] as $d) {
            $st=$states[$d['mailbox_id']]??null;
            if($d['mailbox_id']===null || !$st || $st['state']!=='accepted' ||
               ($st['accepted_priority']===null ? $i!==0 : (int)$st['accepted_priority']!==$g['priority'])) {$complete=false;break;}
        }
        if($complete) return ['flag'=>DELIVERY_ALREADY_ACCEPTED,'start'=>$i,'priority'=>$g['priority']];
    }
    return ['flag'=>'resume','start'=>$start,'priority'=>$groups[$start]['priority']];
}
function existingMessageStates(PDO $p,string $source,string $raw,array &$tokens=[]): array {
    // Include historical mailboxes outside the current plan, but skip those with no delivery state at all.
    // The mailbox FK prevents orphaned history; EXISTS can use the FK index.
    $ids=query($p,'SELECT m.id FROM imap_mailboxes m WHERE EXISTS (SELECT 1 FROM imap_delivery_state s WHERE s.imap_mailbox_id=m.id) ORDER BY m.id LIMIT 1001')->fetchAll(PDO::FETCH_COLUMN);
    if(count($ids)>1000) throw new Fault('DELIVERY_STATE_SCAN_LIMIT','email_delivery');
    // Compute original mailbox-specific HMACs in bounded batches (same token format).
    $states=[]; foreach(array_chunk($ids,100) as $chunk) {
        $batch=[];
        foreach($chunk as $id) $batch[]=$tokens[(int)$id]??=deliveryToken($source,$raw,(int)$id);
        $q=implode(',',array_fill(0,count($batch),'?'));
        foreach(query($p,"SELECT imap_mailbox_id,state,accepted_priority FROM imap_delivery_state WHERE delivery_token IN ($q)",$batch)->fetchAll(PDO::FETCH_ASSOC) as $r) $states[(int)$r['imap_mailbox_id']]=['state'=>$r['state'],'accepted_priority'=>$r['accepted_priority']===null?null:(int)$r['accepted_priority']];
    }
    return $states;
}
function processPriorityGroups(iterable $groups,int $start,callable $attempt,callable $audit): array {
    $i=0; $previous=null;
    foreach($groups as $g) {
        if($i++<$start) continue;
        $priority=$g['priority'];
        if($previous!==null) $audit('NEXT_PRIORITY_SELECTED','status',['previous_priority'=>$previous,'next_priority'=>$priority]);
        // routing/status: group membership uses ruleset_filter_order only.
        $audit('PRIORITY_GROUP_SELECTED','status',['priority'=>$priority,'destination_count'=>count($g['destinations'])]);
        $all=true; $counts=[];
        foreach($g['destinations'] as $d) {
            $d['priority']=$priority; $r=$attempt($d); $flag=$r['flag'];
            $counts[$flag]=($counts[$flag]??0)+1;
            if(in_array($flag,[DELIVERY_UNCERTAIN,DELIVERY_FATAL_FAILURE],true) || (!deliverySucceeded($r)&&$flag!==DELIVERY_SAFE_FAILURE)) {
                // routing/warning: never fall back after possible acceptance or systemic failure.
                $audit('PRIORITY_GROUP_BLOCKED','warning',['priority'=>$priority,'result_flag'=>$flag,'counts'=>$counts]);
                return ['flag'=>in_array($flag,[DELIVERY_UNCERTAIN,DELIVERY_FATAL_FAILURE],true)?$flag:DELIVERY_FATAL_FAILURE,'priority'=>$priority];
            }
            if(!deliverySucceeded($r)) $all=false;
        }
        if($all) {
            // routing/status: complete group; stop before considering lower priority.
            $audit('PRIORITY_GROUP_ACCEPTED','status',['priority'=>$priority,'counts'=>$counts]);
            return ['flag'=>DELIVERY_ACCEPTED,'priority'=>$priority];
        }
        // routing/warning: one or more definitive failures, no unresolved uncertainty.
        $audit('PRIORITY_GROUP_EXHAUSTED','warning',['priority'=>$priority,'counts'=>$counts]);
        // routing/status: next lower-priority group selected, same original MIME.
        $previous=$priority;
    }
    return ['flag'=>DELIVERY_SAFE_FAILURE,'priority'=>$previous];
}
// Validate each selected batch before any delivery; remember physical identities across batches.
function validatePhysicalGroups(PDO $p,array $groups,array &$physical,array &$seen): void {
    // Check only distinct candidate mailbox mappings; O(destinations), not mailboxes x destinations.
    $ids=[];
    foreach($groups as $g) foreach($g['destinations'] as $d) {
        if($d['mailbox_id']!==null && !isset($seen[$d['mailbox_id']])) $ids[$d['mailbox_id']]=true;
    }
    if($ids) {
        $q=implode(',',array_fill(0,count($ids),'?'));
        foreach(query($p,"SELECT imap_mailbox_id,hostname,port,username,destination_folder FROM vw_imap_secure_delivery_configuration WHERE imap_mailbox_id IN ($q)",array_keys($ids))->fetchAll(PDO::FETCH_ASSOC) as $m) {
            $mid=(int)$m['imap_mailbox_id'];
            $identity=json_encode(mailboxLocation($m,$m['destination_folder']),JSON_THROW_ON_ERROR);
            if(isset($physical[$identity])&&$physical[$identity]!==$mid) throw new Fault('DUPLICATE_PHYSICAL_MAILBOX_MAPPING','routing');
            $physical[$identity]=$mid; $seen[$mid]=true;
        }
    }
}
// Fresh plans remain lazy. Retries still validate the entire plan before any new append.
function checkedGroups(PDO $p,iterable $groups): Generator {
    $physical=[];
    $seen=[];
    foreach($groups as $group) {
        validatePhysicalGroups($p,[$group],$physical,$seen);
        yield $group;
    }
}
function deliverPriorityPlan(PDO $p,iterable $groups,string $recipient,string $raw,Logger $log): array {
    $tokens=[]; $physical=[]; $seen=[];
    $states=existingMessageStates($p,$recipient,$raw,$tokens);
    // Historical uncertainty anywhere is fatal to replay, even if current rules no longer match.
    foreach($states as $st) if(in_array($st['state'],['appending','uncertain'],true)) {
        $log->write('routing','warning','PRIORITY_RETRY_DECISION',['result_flag'=>DELIVERY_UNCERTAIN,'priority'=>null]);
        return ['flag'=>DELIVERY_UNCERTAIN,'priority'=>null];
    }
    if($states || is_array($groups)) {
        // On retry, materialize membership to validate historical states before any APPEND.
        // No extra ingress regex scan: the same ordered SELECT feeds this iterator.
        if(!is_array($groups)) $groups=iterator_to_array($groups,false);
        $decision=retryDecision($groups,$states);
        if($decision['flag']!=='resume') {
            $log->write('routing',$decision['flag']===DELIVERY_ALREADY_ACCEPTED?'status':'warning','PRIORITY_RETRY_DECISION',['result_flag'=>$decision['flag'],'priority'=>$decision['priority']]);
            return $decision;
        }
        $start=$decision['start'];
        validatePhysicalGroups($p,$groups,$physical,$seen);
    } else {
        // Fresh message: resolve and preflight only the batch being attempted.
        $start=0;
        $groups=checkedGroups($p,$groups);
        $decision=['priority'=>null];
    }
    $log->write('routing','debug','PRIORITY_RETRY_DECISION',['result_flag'=>'resume','priority'=>$decision['priority']]);
    $attempt=function(array $d) use($p,$recipient,$raw,$log,&$states,&$tokens) {
        $mid=$d['mailbox_id'];
        if($mid===null) {
            $e=new Fault('MAILBOX_CONFIGURATION_MISSING_OR_AMBIGUOUS','routing');
            $log->fault($e);
            return deliveryResult($log,DELIVERY_FATAL_FAILURE,null,null,$d,$e->event,null);
        }
        $token=$tokens[$mid]??=deliveryToken($recipient,$raw,$mid);
        $wasAccepted=($states[$mid]['state']??null)==='accepted';
        $r=deliver($p,['imap_mailbox_id'=>$mid],$recipient,$raw,$log,$d,$token,$wasAccepted);
        if(deliverySucceeded($r)) $states[$mid]=['state'=>'accepted','accepted_priority'=>(int)$d['priority']];
        return $r;
    };
    return processPriorityGroups($groups,$start,$attempt,fn($event,$level,$details)=>$log->write('routing',$level,$event,$details));
}
function mailMain(): int {
    if(PHP_SAPI!=='cli'||getenv('REQUEST_METHOD')!==false||getenv('GATEWAY_INTERFACE')!==false) return 75;
    $log=new Logger(null,uuid());
    try {
        ensurePrivateDir(PRIVATE_ROOT.'/logs'); $p=db(); $log=new Logger($p,$log->op); validateConfig();
        $log->write('runtime','debug','PIPE_STARTED',['php_version'=>PHP_VERSION,'sapi'=>PHP_SAPI]);
        if(!ENABLE_DELIVERY) throw new Fault('DELIVERY_DISABLED','runtime','warning');
        $recipient=getenv('RECIPIENT'); if($recipient===false||$recipient==='') throw new Fault('EXIM_ENVELOPE_RECIPIENT_MISSING','routing'); $recipient=validAddress($recipient);
        if(ALLOWED_RECIPIENTS&&!in_array($recipient,ALLOWED_RECIPIENTS,true)) throw new Fault('ENVELOPE_RECIPIENT_NOT_ALLOWED','routing');
        $log->write('routing','debug','ENVELOPE_RECEIVED',['source'=>$recipient,'sender_present'=>getenv('SENDER')!==false]);
        $raw=stream_get_contents(STDIN,MAX_BYTES+1); if($raw===false) throw new Fault('MESSAGE_READ_FAILED','email_delivery'); $raw=captureMessage($raw,$log);
        // Serialize whole source/message routing plan as well as individual mailbox APPENDs.
        $lock='sfp:'.substr(messageHmac("priority-v1\0".$recipient."\0",$raw),0,60);
        if((int)query($p,'SELECT GET_LOCK(?,5)',[$lock])->fetchColumn()!==1) throw new Fault('MESSAGE_LOCK_UNAVAILABLE','email_delivery');
        try {
            $groups=routeBatches($p,$recipient,$log,true); $result=deliverPriorityPlan($p,$groups,$recipient,$raw,$log);
            $ok=deliverySucceeded($result);
            // email_delivery/status: application handling; Exim owns its own spool and retry events.
            $log->write('email_delivery',$ok?'status':'error',$ok?'MESSAGE_PRIORITY_RESOLVED':'MESSAGE_PARTIAL_OR_FAILED',['priority'=>$result['priority'],'result_flag'=>$result['flag']]);
            return $ok?0:75;
        } finally { try { query($p,'SELECT RELEASE_LOCK(?)',[$lock]); } catch(Throwable $e) { $log->fault($e); } }
    } catch(Throwable $e) { $log->fault($e); $log->write('email_delivery','error','PIPE_DEFERRED'); return 75; }
}
