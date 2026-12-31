<?php
declare(strict_types=1);
require_once __DIR__.'/common.php';
function validateMailboxPolicy(array $m): string {
    $policy=$m['pgp_encryption_policy']??null;
    if (!in_array($policy,['required','disabled','optional'],true)) throw new Fault('PGP_POLICY_UNSUPPORTED','pgp');
    if (!array_key_exists('pgp_sign_messages',$m) || !in_array($m['pgp_sign_messages'],[0,'0'],true)) throw new Fault('PGP_SIGNING_NOT_IMPLEMENTED','pgp');
    if ($policy==='disabled') {
        if (!defined('ALLOW_UNENCRYPTED_DELIVERY') || ALLOW_UNENCRYPTED_DELIVERY!==true) throw new Fault('PGP_BYPASS_NOT_AUTHORIZED','pgp');
    } else {
        if (!in_array($m['pgp_protect_original_headers']??null,[1,'1'],true) || !in_array($m['pgp_encryption_format']??null,['pgp_mime','encrypted_eml'],true)) throw new Fault('MANDATORY_PGP_POLICY_VIOLATION','pgp');
    }
    return $policy;
}
// Compatibility adapter for callers that do not supply rule-level authorization.
function selectDeliveryPayload(array $m,string $raw,callable $encrypt,callable $audit): string {
    return selectRoutePayload($m,$raw,$encrypt,fn($event,$fault)=>$audit())['message'];
}

// PGP subsystem: explicit operational-error allowlist. Integrity, malformed MIME,
// unknown errors, key mismatches and DB errors MUST NOT cause plaintext delivery.
function pgpOperationalFailure(Throwable $e): bool {
    return $e instanceof Fault && $e->channel==='pgp' && in_array($e->event,[
        'GPG_UNAVAILABLE','PROCESS_START_FAILED','PROCESS_TIMEOUT','PROCESS_STREAM_SELECT_FAILED',
        'PROCESS_INPUT_FAILED','PROCESS_OUTPUT_FAILED','PROCESS_OUTPUT_LIMIT',
        'PGP_PACKET_INSPECTION_FAILED','PGP_PUBLIC_KEY_INSPECTION_FAILED','PGP_IMPORT_FAILED',
        'PGP_LIST_FAILED','PGP_ENCRYPT_FAILED','PGP_ENCRYPT_STATUS_INVALID',
        'PGP_NO_APPROVED_RECIPIENT','PGP_NO_USABLE_ENCRYPTION_KEY','PGP_PRIMARY_KEY_INVALID'
    ],true);
}
// Only the delivery orchestrator supplies rule metadata; never accept it from an email or CGI parameter.
function selectRoutePayload(array $m,string $raw,callable $encrypt,callable $audit,array $rule=[]): array {
    $policy=validateMailboxPolicy($m);
    if(in_array($policy,['required','optional'],true)) {
        try { return ['message'=>$encrypt(),'effective_policy'=>'required']; }
        catch(Fault $e) {
            if(!pgpOperationalFailure($e) || ($policy!=='optional' && ($rule['allow_unencrypted_fallback']??false)!==true) ||
               !defined('ALLOW_UNENCRYPTED_DELIVERY') || ALLOW_UNENCRYPTED_DELIVERY!==true) throw $e;
            // pgp/warning: explicitly authorized operational failure, never integrity failure.
            $audit('PGP_UNENCRYPTED_FALLBACK_AUTHORIZED',$e);
        }
    } else $audit('PGP_BYPASSED_BY_POLICY',null);
    return ['message'=>$raw,'effective_policy'=>'disabled'];
}
