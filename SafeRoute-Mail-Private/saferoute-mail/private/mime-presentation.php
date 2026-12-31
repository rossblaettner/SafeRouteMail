<?php
declare(strict_types=1);
// Only allowlisted outer headers; never copy Bcc, trace, DKIM or authentication results.
function presentationFlag(array $m,string $name): bool {
    if(!array_key_exists($name,$m)||!in_array($m[$name],[0,1,'0','1'],true)) throw new Fault('PGP_PRESENTATION_CONFIG_INVALID','pgp');
    return (int)$m[$name]===1;
}
function parsePresentationHeaders(string $raw): array {
    $parts=preg_split('/\r?\n\r?\n/',$raw,2);
    if(count($parts)!==2||strlen($parts[0])>262144) throw new Fault('MIME_HEADER_INVALID','pgp');
    $lines=explode("\n",str_replace("\r\n","\n",$parts[0])); $headers=[]; $last=null;
    foreach($lines as $line) {
        if(strlen($line)>998||preg_match('/[\x00-\x08\x0a-\x1f\x7f]/',$line)) throw new Fault('MIME_HEADER_INVALID','pgp');
        if(preg_match('/^[ \t]/',$line)) { if($last===null) throw new Fault('MIME_HEADER_INVALID','pgp'); $headers[$last][count($headers[$last])-1].="\r\n".$line; continue; }
        if(!preg_match('/^([!-9;-~]+):[ \t]*(.*)$/D',$line,$match)) throw new Fault('MIME_HEADER_INVALID','pgp');
        $last=strtolower($match[1]); $headers[$last][]=$line;
    }
    return [$headers,$parts[1]];
}
function preparePresentation(array $m,string $raw): array {
    $enc= presentationFlag($m,'pgp_encapsulate_original_eml');
    $flags=['subject'=>'pgp_expose_original_subject','from'=>'pgp_preserve_original_from','to'=>'pgp_preserve_original_to','cc'=>'pgp_preserve_original_cc','reply-to'=>'pgp_preserve_original_reply_to','date'=>'pgp_preserve_original_date'];
    $visible=[]; foreach($flags as $h=>$flag) if(presentationFlag($m,$flag)) $visible[]=$h;
    $format=$m['pgp_encryption_format'];
    if(!$enc && $format!=='pgp_mime') throw new Fault('PGP_NATIVE_REQUIRES_MIME','pgp');
    if($enc && !$visible) return ['payload'=>$format==='encrypted_eml'?$raw:mimeEntity($raw),'headers'=>[],'encapsulated'=>true];
    [$headers,$body]=parsePresentationHeaders($raw); $outer=[];
    foreach($visible as $h) {
        if(!isset($headers[$h])) continue;
        if(count($headers[$h])!==1) throw new Fault('MIME_DUPLICATE_VISIBLE_HEADER','pgp');
        // RFC 2047 encoded words are retained. Raw UTF-8 requires SMTPUTF8-aware handling, not silently rewritten.
        if(preg_match('/[\x80-\xff]/',$headers[$h][0])) throw new Fault('MIME_RAW_UTF8_OUTER_HEADER_UNSUPPORTED','pgp');
        $outer[$h]=$headers[$h][0];
    }
    if($enc) return ['payload'=>$format==='encrypted_eml'?$raw:mimeEntity($raw),'headers'=>$outer,'encapsulated'=>true];
    $content=[];
    foreach($headers as $h=>$values) if(str_starts_with($h,'content-')) {
        if(count($values)!==1) throw new Fault('MIME_DUPLICATE_CONTENT_HEADER','pgp');
        $content[]=$values[0];
    }
    if(!isset($headers['content-type'])) $content[]='Content-Type: text/plain; charset=us-ascii';
    // RFC 3156 canonical CRLF. Refuse binary transfer encoding and bare CR; never corrupt binary data.
    if(preg_match('/(?:^|\n)Content-Transfer-Encoding:[ \t]*(?:\r?\n[ \t]+)*binary[ \t]*(?:\r?\n|$)/i',$raw)||preg_match('/\r(?!\n)/',$body)||str_contains($body,"\0")) throw new Fault('MIME_BINARY_CANONICALIZATION_UNSAFE','pgp');
    $body=preg_replace('/(?<!\r)\n/',"\r\n",$body);
    return ['payload'=>implode("\r\n",$content)."\r\n\r\n".$body,'headers'=>$outer,'encapsulated'=>false];
}
