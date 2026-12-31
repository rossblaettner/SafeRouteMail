<?php
declare(strict_types=1);
if(PHP_SAPI!=='cli'){http_response_code(403);exit;}
require_once __DIR__.'/legal.php';
use SafeRoute\Installer\Legal as Legal;
if($argc!==3){fwrite(STDERR,"Usage: php verify-consent.php CONFIG_OR_RECEIPT.php TRUSTED_PUBLIC_KEY.b64\n");exit(2);}
try{
    $source=file_get_contents($argv[1]);$pk=file_get_contents($argv[2]);
    if($source===false||$pk===false)throw new RuntimeException('Cannot read required files');
    $public=Legal\decode64(trim($pk),SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES);
    $p=Legal\verify(Legal\envelopeFromConfig($source,$public),$public);
    echo "VALID SIGNATURE\nDecision: ".$p['decision']."\nUTC: ".$p['utc']."\nReceipt: ".$p['receipt_id']."\nPublic key SHA-256: ".$p['public_key_sha256']."\n";
    // A signed decline is valid evidence of decline, never authorization to continue.
    exit(0);
}catch(Throwable){fwrite(STDERR,"INVALID OR UNVERIFIED LEGAL RECEIPT\n");exit(1);}
