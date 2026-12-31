<?php
declare(strict_types=1);
namespace SafeRoute\Installer\Legal;

use RuntimeException;
use JsonException;

const BEGIN_RECEIPT = '// BEGIN SAFEROUTE MAIL SIGNED LEGAL RECEIPT v1';
const END_RECEIPT = '// END SAFEROUTE MAIL SIGNED LEGAL RECEIPT v1';
const SCHEMA = 1;
const START_YEAR = 2026;
const LICENSE_ID = 'LicenseRef-SafeRoute-Noncommercial-1.0';
const LICENSE_REVISION = 'SafeRoute-Noncommercial-1.0/privacy-1';

function jsonBytes(array $data): string {
    return json_encode($data, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
}
function decode64(string $value, ?int $length = null): string {
    $bytes = base64_decode($value, true);
    if ($bytes === false || base64_encode($bytes) !== $value || ($length !== null && strlen($bytes) !== $length)) {
        throw new RuntimeException('INVALID_BASE64');
    }
    return $bytes;
}
function terms(?int $year = null): array {
    $year ??= (int) gmdate('Y');
    if ($year < START_YEAR || $year > 9999) throw new RuntimeException('INVALID_SERVER_YEAR');
    $license = file_get_contents(__DIR__.'/LICENSE.template');
    $privacy = file_get_contents(__DIR__.'/PRIVACY.txt');
    if ($license === false || $privacy === false) throw new RuntimeException('LEGAL_TEXT_UNAVAILABLE');
    return [
        'license_id' => LICENSE_ID, 'license_revision' => LICENSE_REVISION,
        'copyright_start_year' => START_YEAR, 'copyright_end_year' => $year,
        'license_text' => trim(str_replace('{{YEARS}}', START_YEAR.'-'.$year, $license)),
        'privacy_text' => trim($privacy)
    ];
}
function termsDigest(array $terms): string { return hash('sha256', jsonBytes($terms)); }
function publicFingerprint(string $public): string { return hash('sha256', $public); }

function issue(array $terms, string $decision, string $remoteIp, string $secretKey, string $publicKey, ?string $utc = null, ?string $id = null): array {
    if (!in_array($decision, ['agreed','declined'], true)) throw new RuntimeException('INVALID_DECISION');
    if (filter_var($remoteIp, FILTER_VALIDATE_IP) === false) throw new RuntimeException('REMOTE_IP_UNAVAILABLE');
    if (!function_exists('sodium_crypto_sign_detached')) throw new RuntimeException('SODIUM_REQUIRED');
    if (strlen($secretKey) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES || strlen($publicKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES ||
        !hash_equals(sodium_crypto_sign_publickey_from_secretkey($secretKey), $publicKey)) throw new RuntimeException('KEYPAIR_MISMATCH');
    $utc ??= gmdate('Y-m-d\TH:i:s\Z');
    $id ??= bin2hex(random_bytes(16));
    if (!preg_match('/\A[0-9a-f]{32}\z/D', $id) || !preg_match('/\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\z/D', $utc)) throw new RuntimeException('INVALID_RECEIPT_METADATA');
    $payload = [
        'schema'=>SCHEMA, 'application'=>'SafeRoute Mail', 'receipt_id'=>$id,
        'decision'=>$decision, 'utc'=>$utc, 'remote_ip'=>$remoteIp, 'terms'=>$terms,
        'terms_sha256'=>termsDigest($terms), 'public_key_sha256'=>publicFingerprint($publicKey)
    ];
    $bytes = jsonBytes($payload);
    return ['payload_b64'=>base64_encode($bytes), 'public_key_b64'=>base64_encode($publicKey),
            'signature_b64'=>base64_encode(sodium_crypto_sign_detached($bytes, $secretKey))];
}
function verify(array $envelope, string $trustedPublicKey): array {
    if (strlen($trustedPublicKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) throw new RuntimeException('TRUSTED_PUBLIC_KEY_INVALID');
    foreach (['payload_b64','public_key_b64','signature_b64'] as $k) if (!isset($envelope[$k]) || !is_string($envelope[$k])) throw new RuntimeException('INVALID_ENVELOPE');
    $bytes = decode64($envelope['payload_b64']);
    if (strlen($bytes) > 32768) throw new RuntimeException('RECEIPT_TOO_LARGE');
    $public = decode64($envelope['public_key_b64'], SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES);
    $sig = decode64($envelope['signature_b64'], SODIUM_CRYPTO_SIGN_BYTES);
    if (!hash_equals($trustedPublicKey, $public) || !sodium_crypto_sign_verify_detached($sig, $bytes, $public)) throw new RuntimeException('SIGNATURE_INVALID');
    $data = json_decode($bytes, true, 16, JSON_THROW_ON_ERROR);
    if (!is_array($data) || ($data['schema']??null)!==SCHEMA || ($data['application']??null)!=='SafeRoute Mail' ||
        !is_string($data['receipt_id']??null) || !preg_match('/\A[0-9a-f]{32}\z/D', $data['receipt_id']) ||
        !in_array($data['decision']??null,['agreed','declined'],true) ||
        !is_string($data['utc']??null) || !preg_match('/\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\z/D',$data['utc']) ||
        !is_string($data['remote_ip']??null) || filter_var($data['remote_ip'],FILTER_VALIDATE_IP)===false ||
        !is_array($data['terms']??null) || !is_string($data['terms_sha256']??null) || !hash_equals(termsDigest($data['terms']),$data['terms_sha256']) ||
        !is_string($data['public_key_sha256']??null) || !hash_equals(publicFingerprint($public),$data['public_key_sha256'])) throw new RuntimeException('RECEIPT_METADATA_INVALID');
    foreach (['license_id','license_revision','license_text','privacy_text'] as $k) if (!is_string($data['terms'][$k]??null)) throw new RuntimeException('TERMS_INVALID');
    if (!in_array(($data['terms']['license_id']??null),[LICENSE_ID,'MIT'],true) || !is_int($data['terms']['copyright_start_year']??null) || !is_int($data['terms']['copyright_end_year']??null)) throw new RuntimeException('TERMS_INVALID');
    return $data;
}
function commentLines(string $text): string {
    // All lines are PHP single-line comments; prevent literal closing tags.
    if (str_contains($text,'?>') || str_contains($text,"\r") || str_contains($text,"\0")) throw new RuntimeException('UNSAFE_RECEIPT_TEXT');
    return implode("\n",array_map(static fn(string $line): string => '// '.$line,explode("\n",$text)));
}
function block(array $envelope, string $trustedPublicKey): string {
    $p=verify($envelope,$trustedPublicKey);
    return BEGIN_RECEIPT."\n"
      .'// Receipt ID: '.$p['receipt_id']."\n"
      .'// Decision: '.$p['decision']."\n"
      .'// UTC: '.$p['utc']."\n"
      .'// Server-observed IP: '.$p['remote_ip']."\n"
      .'// License: '.$p['terms']['license_id']."\n"
      .'// Terms SHA-256: '.$p['terms_sha256']."\n"
      .'// Public key SHA-256: '.$p['public_key_sha256']."\n"
      ."//\n".commentLines($p['terms']['license_text'])."\n//\n"
      .commentLines($p['terms']['privacy_text'])."\n//\n"
      .'// Payload (base64): '.$envelope['payload_b64']."\n"
      .'// Ed25519 public key (base64): '.$envelope['public_key_b64']."\n"
      .'// Ed25519 detached signature (base64): '.$envelope['signature_b64']."\n"
      .END_RECEIPT."\n";
}
function envelopeFromConfig(string $source, string $trustedPublicKey): array {
    if (substr_count($source,BEGIN_RECEIPT)!==1 || substr_count($source,END_RECEIPT)!==1) throw new RuntimeException('RECEIPT_BLOCK_COUNT_INVALID');
    $start=strpos($source,BEGIN_RECEIPT);
    if ($start===false) throw new RuntimeException('RECEIPT_BLOCK_MISSING');
    $actual=substr($source,$start);
    $envelope=[];
    foreach (['payload_b64'=>'Payload (base64)', 'public_key_b64'=>'Ed25519 public key (base64)', 'signature_b64'=>'Ed25519 detached signature (base64)'] as $key=>$label) {
        if (!preg_match('/^\/\/ '.preg_quote($label,'/').': ([A-Za-z0-9+\/=]+)$/m',$actual,$m)) throw new RuntimeException('RECEIPT_FIELD_MISSING');
        $envelope[$key]=$m[1];
    }
    // Verify the visible comment text too, including its positioning at EOF.
    if (!hash_equals(block($envelope,$trustedPublicKey),$actual)) throw new RuntimeException('RECEIPT_COMMENT_TAMPERED');
    return $envelope;
}
function assertCurrentAgreement(array $envelope,string $trustedPublicKey): array {
    $p=verify($envelope,$trustedPublicKey);
    if($p['decision']!=='agreed') throw new RuntimeException('CONSENT_REQUIRED');
    if(!hash_equals(termsDigest(terms()),$p['terms_sha256'])) throw new RuntimeException('TERMS_CHANGED');
    return $p;
}
function appendToGeneratedConfig(string $config,array $envelope,string $trustedPublicKey): string {
    assertCurrentAgreement($envelope,$trustedPublicKey);
    if(!str_starts_with($config,'<?php') || str_contains($config,BEGIN_RECEIPT) || str_contains($config,END_RECEIPT)) throw new RuntimeException('UNEXPECTED_CONFIG_FORMAT');
    // Do not execute or include the config during receipt processing.
    foreach(token_get_all($config) as $t) if(is_array($t) && in_array($t[0],[T_CLOSE_TAG,T_INLINE_HTML,T_HALT_COMPILER],true)) throw new RuntimeException('UNEXPECTED_CONFIG_TOKEN');
    return rtrim($config)."\n\n".block($envelope,$trustedPublicKey);
}
