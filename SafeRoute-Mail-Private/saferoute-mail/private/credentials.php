<?php
declare(strict_types=1);
require_once __DIR__.'/common.php';
const CIPHER_PREFIX='enc:v1:';
function passwordKeyId(string $key): string { return hash('sha256',"imap-password-key-id:v1\0".$key); }
function passwordAad(int $id): string { return "imap_mailboxes.imap_password:v1\0".$id; }
function sealPassword(string $plain,int $id,string $key): string {
    if($plain==='' || strlen($plain)>4096) throw new Fault('INVALID_PASSWORD_LENGTH','credential');
    $nonce=random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
    return CIPHER_PREFIX.base64_encode($nonce.sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plain,passwordAad($id),$nonce,$key));
}
function openPassword(string $envelope,int $id,string $key): string {
    if(!str_starts_with($envelope,CIPHER_PREFIX)) throw new Fault('PASSWORD_MARKER_INCONSISTENT','credential');
    $raw=base64_decode(substr($envelope,strlen(CIPHER_PREFIX)),true); $n=SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
    if($raw===false || strlen($raw)<$n+17 || strlen($raw)>$n+4096+16) throw new Fault('PASSWORD_ENVELOPE_MALFORMED','credential');
    $plain=sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(substr($raw,$n),passwordAad($id),substr($raw,0,$n),$key);
    if($plain===false) throw new Fault('PASSWORD_AUTHENTICATION_FAILED','credential'); return $plain;
}
// Row lock + two writes in one transaction. Trigger clears timestamp on write 1;
// write 2 changes metadata only. Rollback never leaves a committed half-state.
function mailboxPassword(PDO $p,int $id,Logger $log): string {
    $key=keyBytes(IMAP_PASSWORD_ENCRYPTION_KEY); $kid=passwordKeyId($key); $sealed=false;
    try {
        $p->beginTransaction();
        $r=query($p,'SELECT imap_password,password_encrypted_at,password_encryption_key_id,authentication_type FROM imap_mailboxes WHERE id=? FOR UPDATE',[$id])->fetch(PDO::FETCH_ASSOC);
        if(!$r || $r['imap_password']===null || $r['imap_password']==='') throw new Fault('IMAP_PASSWORD_MISSING','credential');
        if(!in_array($r['authentication_type'],['password','app_password'],true)) throw new Fault('AUTHENTICATION_TYPE_UNSUPPORTED','credential');
        $value=(string)$r['imap_password'];
        if($r['password_encrypted_at']===null) {
            // A reserved ciphertext prefix is never treated as plaintext. Authenticate and reseal if timestamp was reset.
            $plain=str_starts_with($value,CIPHER_PREFIX)?openPassword($value,$id,$key):$value;
            $cipher=sealPassword($plain,$id,$key);
            query($p,'UPDATE imap_mailboxes SET imap_password=? WHERE id=?',[$cipher,$id]);
            query($p,'UPDATE imap_mailboxes SET password_encrypted_at=UTC_TIMESTAMP(6),password_encryption_key_id=? WHERE id=?',[$kid,$id]);
            $check=query($p,'SELECT password_encrypted_at,password_encryption_key_id FROM imap_mailboxes WHERE id=?',[$id])->fetch(PDO::FETCH_ASSOC);
            if(!$check || $check['password_encrypted_at']===null || !hash_equals($kid,(string)$check['password_encryption_key_id'])) throw new Fault('PASSWORD_TIMESTAMP_UPDATE_FAILED','credential');
            $sealed=true;
        } else {
            if(!hash_equals($kid,(string)$r['password_encryption_key_id'])) throw new Fault('PASSWORD_KEY_ID_MISMATCH','credential','critical');
            $plain=openPassword($value,$id,$key);
        }
        $p->commit();
        $log->write('credential',$sealed?'status':'debug',$sealed?'PASSWORD_ENCRYPTED':'PASSWORD_DECRYPTED',['key_id'=>$kid],$id);
        return $plain;
    } catch(Throwable $e) { if($p->inTransaction()) $p->rollBack(); throw $e; }
    finally { sodium_memzero($key); unset($value,$r,$cipher); }
}
