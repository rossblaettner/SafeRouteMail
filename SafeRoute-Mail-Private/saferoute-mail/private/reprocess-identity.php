<?php
declare(strict_types=1);
require_once __DIR__.'/routing.php';
// No private keys, plaintext message archive or new secret. Stable HMAC scope.
function reprocessEnabled(): bool {
    return defined('ENABLE_ADMIN_REPROCESS') && ENABLE_ADMIN_REPROCESS === true;
}
function reprocessPhysical(array $m,string $folder): string {
    return hash_hmac('sha256',json_encode(['reprocess-physical-v1',...mailboxLocation($m,$folder)],JSON_THROW_ON_ERROR),keyBytes(DELIVERY_TOKEN_KEY));
}
function reprocessLineage(string $recipient,string $raw): string {
    return messageHmac("reprocess-lineage-v1\0".$recipient."\0",$raw);
}
function reprocessToken(string $lineage,string $physical,?string $retired=null): string {
    return hash_hmac('sha256',"reprocess-target-v1:".$lineage.':'.$physical.($retired===null?'':':after-removal:'.$retired),keyBytes(DELIVERY_TOKEN_KEY));
}
function reprocessProvenance(array $m,string $recipient,string $raw,string $stored): array {
    return [reprocessLineage($recipient,$raw),$recipient,reprocessPhysical($m,$m['destination_folder']),hash('sha256',$raw),hash('sha256',$stored)];
}
