<?php
declare(strict_types=1);
require_once __DIR__.'/common.php';
function certInfo(OpenSSLCertificate $cert): array {
    if(!openssl_x509_export($cert,$pem)) throw new Fault('TLS_CERTIFICATE_EXPORT_FAILED','tls');
    $x=openssl_x509_parse($cert,false); $k=openssl_pkey_get_public($cert); $d=$k?openssl_pkey_get_details($k):false;
    if(!$x||!$d||empty($x['validFrom_time_t'])||empty($x['validTo_time_t'])) throw new Fault('TLS_CERTIFICATE_PARSE_FAILED','tls');
    $spki=base64_decode(preg_replace('/-----[^-]+-----|\s+/','',$d['key']),true); $fp=openssl_x509_fingerprint($cert,'sha256');
    if($spki===false||$fp===false) throw new Fault('TLS_FINGERPRINT_FAILED','tls');
    return ['pem'=>$pem,'fp'=>strtolower($fp),'spki'=>hash('sha256',$spki),'subject'=>json_encode($x['subject']??[],JSON_INVALID_UTF8_SUBSTITUTE),'issuer'=>json_encode($x['issuer']??[],JSON_INVALID_UTF8_SUBSTITUTE),'serial'=>$x['serialNumberHex']??null,'san'=>$x['extensions']['subjectAltName']??null,'sig'=>$x['signatureTypeSN']??null,'alg'=>match($d['type']){OPENSSL_KEYTYPE_RSA=>'RSA',OPENSSL_KEYTYPE_EC=>'EC',OPENSSL_KEYTYPE_DSA=>'DSA',default=>'other'},'bits'=>$d['bits']??null,'from'=>gmdate('Y-m-d H:i:s',$x['validFrom_time_t']),'until'=>gmdate('Y-m-d H:i:s',$x['validTo_time_t']),'ca'=>isset($x['extensions']['basicConstraints'])?(int)str_contains($x['extensions']['basicConstraints'],'CA:TRUE'):null];
}
function captureTLS(PDO $p,$socket,array $m,Logger $log): void {
    $sid=(int)$m['imap_server_id']; $mid=(int)$m['imap_mailbox_id']; $opts=stream_context_get_options($socket)['ssl']??[];
    if(!isset($opts['peer_certificate'])) throw new Fault('TLS_PEER_CERTIFICATE_MISSING','tls');
    $chain=[]; foreach(array_merge([$opts['peer_certificate']],$opts['peer_certificate_chain']??[]) as $c) { $i=certInfo($c); $chain[$i['fp']]=$i; }
    $chain=array_values($chain); $leaf=$chain[0]; $hash=hash('sha256',implode('',array_map(fn($c)=>hex2bin($c['fp']),$chain)));
    $crypto=stream_get_meta_data($socket)['crypto']??[];
    $log->write('tls','debug','TLS_CHAIN_HOSTNAME_VALIDATED',['chain_sha256'=>$hash,'leaf_fingerprint'=>$leaf['fp'],'spki_sha256'=>$leaf['spki'],'chain_length'=>count($chain),'protocol'=>$crypto['protocol']??null,'cipher'=>$crypto['cipher_name']??null],$mid,$sid);
    // Record observed certificate chain, not a claim that this is the exact trust path.
    foreach($chain as $pos=>$i) {
        query($p,'INSERT INTO tls_certificates(certificate_pem,certificate_fingerprint_sha256,public_key_fingerprint_sha256,subject_dn,issuer_dn,serial_number,subject_alternative_names,signature_algorithm,public_key_algorithm,public_key_bits,valid_from,valid_until,is_ca,first_seen_at,last_seen_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,UTC_TIMESTAMP(),UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE last_seen_at=UTC_TIMESTAMP()',array_values($i));
        $cid=query($p,'SELECT id FROM tls_certificates WHERE certificate_fingerprint_sha256=?',[$i['fp']])->fetchColumn();
        query($p,'INSERT INTO imap_server_certificates(imap_server_id,certificate_id,chain_fingerprint_sha256,chain_position,certificate_role,first_seen_at,last_seen_at) VALUES(?,?,?,?,?,UTC_TIMESTAMP(),UTC_TIMESTAMP()) ON DUPLICATE KEY UPDATE last_seen_at=UTC_TIMESTAMP()',[$sid,$cid,$hash,$pos,$pos===0?'leaf':'unknown']);
        if(strtotime($i['until'])-time()<(int)$m['certificate_warning_days']*86400) $log->write('tls','warning','TLS_CERTIFICATE_EXPIRING',['fingerprint'=>$i['fp'],'valid_until'=>$i['until']],$mid,$sid);
    }
    $policy=$m['tls_validation_policy'];
    if(in_array($policy,['system_ca_and_certificate_pin','system_ca_and_public_key_pin'],true)) {
        $type=$policy==='system_ca_and_certificate_pin'?'certificate':'spki'; $actual=$type==='certificate'?$leaf['fp']:$leaf['spki'];
        $pins=query($p,'SELECT fingerprint_sha256 FROM imap_tls_approved_pins WHERE imap_server_id=? AND pin_type=? AND approved_at<=UTC_TIMESTAMP() AND revoked_at IS NULL AND (effective_until IS NULL OR effective_until>UTC_TIMESTAMP())',[$sid,$type])->fetchAll(PDO::FETCH_COLUMN);
        if(!array_filter($pins,fn($pin)=>hash_equals(strtolower($pin),$actual))) throw new Fault('TLS_APPROVED_PIN_MISMATCH','tls','error',['pin_type'=>$type,'observed_fingerprint'=>$actual]);
    }
    query($p,'UPDATE imap_servers SET last_tls_verified_at=UTC_TIMESTAMP() WHERE id=?',[$sid]);
    $log->write('tls','status','TLS_VALIDATED',['policy'=>$policy,'protocol'=>$crypto['protocol']??null,'cipher'=>$crypto['cipher_name']??null,'chain_sha256'=>$hash],$mid,$sid);
}
final class ImapConnection {
    private $socket=null; private int $tag=0; private bool $removalSelected=false;
    public function __construct(private int $timeout) { if($timeout<1||$timeout>60) throw new Fault('IMAP_TIMEOUT_INVALID','imap'); }
    private function tag(): string { return 'A'.str_pad((string)++$this->tag,5,'0',STR_PAD_LEFT); }
    private function timeout(float $deadline): void { $left=$deadline-microtime(true); if($left<=0) throw new Fault('IMAP_TIMEOUT','imap'); stream_set_timeout($this->socket,(int)$left,(int)(($left-floor($left))*1000000)); }
    private function read(float $deadline): string { $this->timeout($deadline); $s=@fgets($this->socket,65537); if($s===false||!str_ends_with($s,"\r\n")) throw new Fault('IMAP_READ_FAILED_OR_TIMEOUT','imap'); return substr($s,0,-2); }
    private function write(string $s,float $deadline): void { $o=0; $len=strlen($s); while($o<$len) { $this->timeout($deadline); $n=@fwrite($this->socket,substr($s,$o,65536)); if($n===false||$n===0) throw new Fault('IMAP_WRITE_FAILED_OR_TIMEOUT','imap'); $o+=$n; } }
    private static function quote(string $s): string { if(preg_match('/[^\x20-\x7e]/',$s)||strlen($s)>4096) throw new Fault('IMAP_QUOTED_VALUE_UNSUPPORTED','imap'); return '"'.addcslashes($s,'"\\').'"'; }
    private function response(string $tag,float $deadline,bool $continuation=false,bool $collectList=false,bool $collectCapability=false): array {
         $untagged=[];
        for($i=0;$i<512;$i++) { $l=$this->read($deadline);
            if(preg_match('/\A'.preg_quote($tag,'/').' (OK|NO|BAD)(?: |$)/i',$l,$m)) { $r=['status'=>strtoupper($m[1])]; if(preg_match('/\[APPENDUID ([0-9]+) ([0-9]+)\]/i',$l,$u)) $r+=['uidvalidity'=>$u[1],'uid'=>$u[2]]; if(preg_match('/\[(TRYCREATE|OVERQUOTA|AUTHENTICATIONFAILED|NOPERM|UNAVAILABLE|ALERT|LIMIT)\]/i',$l,$c)) $r['code']=strtoupper($c[1]); if($untagged) $r['untagged']=$untagged; return $r; }
            if($continuation && str_starts_with($l,'+')) return ['status'=>'CONTINUE'];
            if(preg_match('/^\* BYE(?: |$)/i',$l)) throw new Fault('IMAP_SERVER_BYE','imap');
            // No FETCH/SELECT issued; literal-bearing unsolicited replies are unsupported; fail closed.
            if(!str_starts_with($l,'* ')||preg_match('/\{\d+\+?\}$/',$l)) throw new Fault('IMAP_UNEXPECTED_RESPONSE','imap');
            if(($collectList && str_starts_with(strtoupper($l),'* LIST '))||($collectCapability && str_starts_with(strtoupper($l),'* CAPABILITY '))) $untagged[]=$l;
        } throw new Fault('IMAP_RESPONSE_LIMIT','imap');
    }
    private function command(string $cmd): array { $tag=$this->tag(); $d=microtime(true)+$this->timeout; $this->write($tag.' '.$cmd."\r\n",$d); return $this->response($tag,$d,false,str_starts_with($cmd,'LIST '),$cmd==='CAPABILITY'); }
    public static function authenticated(PDO $p,array $m,Logger $log,string $secret): self {
        $imap=new self((int)$m['timeout_seconds']);
        try {
            $imap->connect($p,$m,$log);
            $imap->login($m['username'],$secret);
            return $imap;
        } catch(Throwable $error) {
            $imap->close();
            throw $error;
        }
    }
    public function connect(PDO $p,array $m,Logger $log): void {
        $host=strtolower($m['hostname']); $port=(int)$m['port']; $policy=$m['tls_validation_policy'];
        if(!in_array($host,ALLOWED_IMAP_HOSTS,true)||!preg_match('/\A[a-z0-9.-]+\z/',$host)||$port<1||$port>65535) throw new Fault('IMAP_HOST_NOT_APPROVED','tls');
        if(!in_array($policy,['system_ca','system_ca_and_certificate_pin','system_ca_and_public_key_pin','custom_ca'],true)) throw new Fault('TLS_POLICY_UNSUPPORTED','tls');
        if(!in_array($m['minimum_tls_version'],['1.2','1.3'],true)) throw new Fault('TLS_MINIMUM_INVALID','tls');
        $method=STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT; if($m['minimum_tls_version']==='1.2') $method|=STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT;
        $ssl=['verify_peer'=>true,'verify_peer_name'=>true,'allow_self_signed'=>false,'peer_name'=>$host,'SNI_enabled'=>true,'capture_peer_cert'=>true,'capture_peer_cert_chain'=>true,'crypto_method'=>$method,'disable_compression'=>true];
        if($policy==='custom_ca') { $path=realpath((string)$m['custom_ca_bundle_path']); $root=realpath(PRIVATE_ROOT.'/config'); if(!$path||!$root||!str_starts_with($path,$root.'/')||!is_readable($path)) throw new Fault('TLS_CUSTOM_CA_UNAVAILABLE','tls'); $ssl['cafile']=$path; }
        $context=stream_context_create(['ssl'=>$ssl]); $this->socket=@stream_socket_client("tcp://$host:$port",$errno,$err,$this->timeout,STREAM_CLIENT_CONNECT,$context);
        if(!is_resource($this->socket)) throw new Fault('IMAP_TCP_CONNECT_FAILED','tls','error',['socket_errno'=>$errno]);
        stream_set_timeout($this->socket,$this->timeout);
        $mode=$m['encryption_type']; if($mode==='starttls') {
            if(!preg_match('/^\* OK(?: |$)/i',$this->read(microtime(true)+$this->timeout))) throw new Fault('IMAP_GREETING_INVALID','imap');
            $r=$this->command('STARTTLS'); if($r['status']!=='OK') throw new Fault('IMAP_STARTTLS_REJECTED','tls');
        } elseif($mode!=='implicit_tls') throw new Fault('IMAP_TLS_MODE_UNSUPPORTED','tls');
        if(@stream_socket_enable_crypto($this->socket,true,$method)!==true) throw new Fault('TLS_HANDSHAKE_OR_VALIDATION_FAILED','tls');
        captureTLS($p,$this->socket,$m,$log);
        if($mode==='implicit_tls'&&!preg_match('/^\* OK(?: |$)/i',$this->read(microtime(true)+$this->timeout))) throw new Fault('IMAP_GREETING_INVALID','imap');
    }
    public function login(string $username,string $password): void { $r=$this->command('LOGIN '.self::quote($username).' '.self::quote($password)); if($r['status']!=='OK') throw new Fault('IMAP_AUTHENTICATION_REJECTED','imap','error',$r); }
    // IMAP subsystem: exact configured server-side folder names only, never input-derived.
    // LIST patterns interpret '*' and '%' even when quoted; reject those names rather than broaden matching.
    private function folderName(string $folder): string {
        if($folder==='' || strlen($folder)>255 || strpbrk($folder,'*%')!==false) throw new Fault('IMAP_FOLDER_NAME_UNSUPPORTED','imap');
        return self::quote($folder);
    }
    public static function parseFolderList(array $response,string $folder): bool {
        if(($response['status']??null)!=='OK') throw new Fault('IMAP_FOLDER_LIST_FAILED','imap');
        foreach($response['untagged']??[] as $line) {
            // Accept atom or quoted mailbox names, with escaped quote/backslash. Literal replies fail closed in response().
            if(!preg_match('/^\* LIST \(([^)]*)\) (?:NIL|"(?:[^"\\\\]|\\\\["\\\\])*") (.+)$/iD',$line,$m)) throw new Fault('IMAP_FOLDER_LIST_UNSUPPORTED','imap');
            $name=$m[2];
            if(str_starts_with($name,'"')) {
                if(!preg_match('/^"(?:[^"\\\\]|\\\\["\\\\])*"$/D',$name)) throw new Fault('IMAP_FOLDER_LIST_UNSUPPORTED','imap');
                $name=preg_replace('/\\\\(["\\\\])/','$1',substr($name,1,-1));
            } elseif(!preg_match('/^[^\x00-\x20\x7f(){}"\\\\]+$/D',$name)) throw new Fault('IMAP_FOLDER_LIST_UNSUPPORTED','imap');
            if($name!==$folder && !(strcasecmp($name,'INBOX')===0 && strcasecmp($folder,'INBOX')===0)) continue;
            $flags=preg_split('/\s+/',strtolower(trim($m[1])));
            if(in_array('\\noselect',$flags,true)||in_array('\\nonexistent',$flags,true)) throw new Fault('IMAP_FOLDER_NOT_SELECTABLE','imap');
            return true;
        }
        return false;
    }
    public function ensureFolder(string $folder,?callable $audit=null): void {
        $q=$this->folderName($folder);
        // INBOX is defined by IMAP; APPEND still verifies server acceptance.
        if(strcasecmp($folder,'INBOX')===0) return;
        if(self::parseFolderList($this->command('LIST "" '.$q),$folder)) {
            if($audit) $audit('IMAP_FOLDER_EXISTS','debug'); return;
        }
        // imap/debug: LIST confirmed missing; imap/status: CREATE verified.
        if($audit) $audit('IMAP_FOLDER_MISSING','debug');
        $r=$this->command('CREATE '.$q);
        // Re-LIST even on tagged NO: a concurrent worker may have created it.
        if(!self::parseFolderList($this->command('LIST "" '.$q),$folder)) throw new Fault('IMAP_FOLDER_CREATION_FAILED','imap');
        if($audit) $audit($r['status']==='OK'?'IMAP_FOLDER_CREATED':'IMAP_FOLDER_CREATED_CONCURRENTLY','status');
    }
    // IMAP subsystem: only a tagged rejection permits resetting the DB transmission state.
    // Keep proactive LIST because live server TRYCREATE behavior has not been verified.
    public function appendWithFolder(string $folder,string $message,callable $beforeLiteral,
        callable $onRejected,callable $audit): array {
        $this->ensureFolder($folder,$audit);
        for($attempt=0;$attempt<2;$attempt++) {
            $r=$this->append($folder,$message,$beforeLiteral);
            if($r['status']==='OK') return $r;
            $onRejected();
            if($attempt!==0 || $r['status']!=='NO' || ($r['code']??null)!=='TRYCREATE') return $r;
            $audit('IMAP_APPEND_TRYCREATE_RETRY','status');
            $this->ensureFolder($folder,$audit);
        }
        throw new LogicException('Unreachable APPEND retry state');
    }
    public function append(string $folder,string $message,callable $beforeLiteral): array {
        $tag=$this->tag(); $d=microtime(true)+$this->timeout;
        $this->write($tag.' APPEND '.self::quote($folder).' {'.strlen($message)."}\r\n",$d);
        $r=$this->response($tag,$d,true); if($r['status']!=='CONTINUE') { if($r['status']==='OK') throw new Fault('IMAP_PREMATURE_APPEND_OK','imap'); return $r; }
        // Commit durable state BEFORE any message bytes are sent. Uncertain operations cannot auto-retry.
        $beforeLiteral(); $d=microtime(true)+$this->timeout;
        $this->write($message."\r\n",$d); return $this->response($tag,$d);
    }
    // Admin-only read primitives. Production APPEND parser and entry point remain unchanged.
    public function listFolders(): array {
        $r=$this->command('LIST "" "*"');
        if($r['status']!=='OK') throw new Fault('IMAP_FOLDER_LIST_FAILED','imap');
        $out=[];
        foreach($r['untagged']??[] as $line) {
            if(!preg_match('/^\* LIST \(([^)]*)\) (NIL|"(?:[^"\\\\]|\\\\["\\\\])*") (.+)$/iD',$line,$m)) throw new Fault('IMAP_FOLDER_LIST_UNSUPPORTED','imap');
            $name=$m[3];
            if(str_starts_with($name,'"')) {
                if(!preg_match('/^"(?:[^"\\\\]|\\\\["\\\\])*"$/D',$name)) throw new Fault('IMAP_FOLDER_LIST_UNSUPPORTED','imap');
                $name=preg_replace('/\\\\(["\\\\])/','$1',substr($name,1,-1));
            } elseif(!preg_match('/^[^\x00-\x20\x7f(){}"\\\\]+$/D',$name)) throw new Fault('IMAP_FOLDER_LIST_UNSUPPORTED','imap');
            $flags=preg_split('/\s+/',strtolower(trim($m[1])));
            if(in_array('\\noselect',$flags,true)||in_array('\\nonexistent',$flags,true)) continue;
            if($name===''||strlen($name)>255||strpbrk($name,'*%')!==false||preg_match('/[^\x20-\x7e]/',$name)) continue;
            $out[]=['name'=>$name,'delimiter'=>$m[2]==='NIL'?null:stripcslashes(substr($m[2],1,-1))];
        }
        return $out;
    }
    // EXAMINE never marks messages read. Return immutable UID namespace and a snapshot upper bound.
    public function examineFolder(string $folder): array {$this->removalSelected=false;return $this->folderSnapshot($folder,false);}
    // A destructive request requires UIDPLUS and a positively read-write selection.
    public function selectRemovalFolder(string $folder): array {
        $this->removalSelected=false;$r=$this->command('CAPABILITY');$cap=[];
        foreach($r['untagged']??[] as $line)$cap=array_merge($cap,preg_split('/ +/',strtoupper(trim(substr($line,13)))));
        if($r['status']!=='OK'||!in_array('UIDPLUS',$cap,true))throw new Fault('REPROCESS_UIDPLUS_REQUIRED','imap','warning');
        $snap=$this->folderSnapshot($folder,true);$this->removalSelected=true;return $snap;
    }
    private function folderSnapshot(string $folder,bool $writable): array {
        $tag=$this->tag(); $d=microtime(true)+$this->timeout;
        $this->write($tag.($writable?' SELECT ':' EXAMINE ').$this->folderName($folder)."\r\n",$d);
        $valid=null; $next=null; $exists=null;
        for($i=0;$i<512;$i++) {
            $line=$this->read($d);
            if(preg_match('/^'.preg_quote($tag,'/').' (OK|NO|BAD)(?: |$)/i',$line,$m)) {
                if(strtoupper($m[1])!=='OK'||!$valid||!$next||$exists===null) throw new Fault('IMAP_EXAMINE_FAILED','imap');
                if($writable&&!preg_match('/\[READ-WRITE\]/i',$line))throw new Fault('REPROCESS_SOURCE_NOT_WRITABLE','imap','warning');
                return ['uidvalidity'=>$valid,'uidnext'=>$next,'exists'=>$exists];
            }
            if(!str_starts_with($line,'* ')||preg_match('/^\* BYE|\{\d+\+?\}$/i',$line)) throw new Fault('IMAP_EXAMINE_UNSUPPORTED','imap');
            if(preg_match('/^\* OK \[UIDVALIDITY ([0-9]+)\]/i',$line,$m)) $valid=self::validUid($m[1]);
            if(preg_match('/^\* OK \[UIDNEXT ([0-9]+)\]/i',$line,$m)) $next=self::validUid($m[1]);
            if(preg_match('/^\* ([0-9]+) EXISTS$/i',$line,$m)) $exists=(int)$m[1];
        }
        throw new Fault('IMAP_RESPONSE_LIMIT','imap');
    }
    public static function validUid(mixed $uid,string $event='IMAP_UID_INVALID'): string {
        if(!is_string($uid)||!preg_match('/\A[1-9][0-9]{0,9}\z/D',$uid)||(int)$uid>4294967295) throw new Fault($event,'imap');
        return $uid;
    }
    // UID SEARCH on bounded numeric windows, avoiding an unbounded SEARCH ALL response.
    // A sequence page addresses existing messages by position but still returns stable UIDs.
    // Only snapshots use it. Targeted checks and removal always use literal UID bounds.
    public function searchUidWindow(string $low,string $high,?string $beforeUid=null): array {
        if($beforeUid!==null) self::validUid($beforeUid);
        $low=self::validUid($low); $high=self::validUid($high);
        if((int)$high<(int)$low||(int)$high-(int)$low>=500) throw new Fault('IMAP_UID_WINDOW_INVALID','imap');
        $tag=$this->tag(); $d=microtime(true)+$this->timeout;
        $prefix=$beforeUid===null ? ' UID SEARCH UID ' : ' UID SEARCH ';
        $this->write($tag.$prefix.$low.':'.$high."\r\n",$d); $out=[]; $seen=false;
        for($i=0;$i<512;$i++) {
            $line=$this->read($d);
            if(preg_match('/^'.preg_quote($tag,'/').' (OK|NO|BAD)(?: |$)/i',$line,$m)) {
                if(strtoupper($m[1])!=='OK'||!$seen) throw new Fault('IMAP_SEARCH_FAILED','imap');
                $out=array_values(array_unique($out)); usort($out,fn($a,$b)=>(int)$a<=>(int)$b); return $out;
            }
            if(preg_match('/^\* SEARCH(?: ([0-9 ]+))?$/iD',$line,$m)) {
                if($seen) throw new Fault('IMAP_SEARCH_UNSUPPORTED','imap'); $seen=true;
                foreach(preg_split('/ +/',trim($m[1]??''),-1,PREG_SPLIT_NO_EMPTY) as $u) {
                    $u=self::validUid($u);
                    $outside=$beforeUid===null
                        ? (int)$u<(int)$low || (int)$u>(int)$high
                        : (int)$u>=(int)$beforeUid || count($out)>(int)$high-(int)$low;
                    if($outside) throw new Fault('IMAP_SEARCH_UID_MISMATCH','imap');
                    $out[]=$u;
                }
                continue;
            }
            if(!str_starts_with($line,'* ')||preg_match('/^\* BYE|\{\d+\+?\}$/i',$line)) throw new Fault('IMAP_SEARCH_UNSUPPORTED','imap');
        }
        throw new Fault('IMAP_RESPONSE_LIMIT','imap');
    }
    // Read one RFC822 literal, without setting the Seen flag. Strict subset of FETCH responses:
    // UID can occur before or after BODY[]; reject other literal-bearing or ambiguous replies.
    public function fetchMessageUid(string $uid,int $maxBytes): string {
        $uid=self::validUid($uid);
        if($maxBytes<1||$maxBytes>65000000) throw new Fault('IMAP_FETCH_LIMIT_INVALID','imap');
        $tag=$this->tag(); $d=microtime(true)+$this->timeout;
        $this->write($tag.' UID FETCH '.$uid." (UID BODY.PEEK[])\r\n",$d);
        $body=null;
        for($i=0;$i<512;$i++) {
            $line=$this->read($d);
            if(preg_match('/^'.preg_quote($tag,'/').' (OK|NO|BAD)(?: |$)/i',$line,$m)) {
                if(strtoupper($m[1])!=='OK'||$body===null) throw new Fault('IMAP_FETCH_FAILED_OR_MISSING','imap'); return $body;
            }
            if(preg_match('/^\* [0-9]+ FETCH \((.*?)BODY\[\] \{([0-9]+)\}$/iD',$line,$m)) {
                if($body!==null||strlen($m[2])>8||(int)$m[2]>$maxBytes||(int)$m[2]<1) throw new Fault('IMAP_FETCH_LITERAL_LIMIT','imap');
                $remaining=(int)$m[2]; $body='';
                while($remaining>0) { $this->timeout($d); $chunk=@fread($this->socket,min(65536,$remaining)); if($chunk===false||$chunk==='') throw new Fault('IMAP_FETCH_LITERAL_TRUNCATED','imap'); $body.=$chunk; $remaining-=strlen($chunk); }
                $tail=$this->read($d);
                if(!str_ends_with($tail,')')) throw new Fault('IMAP_FETCH_RESPONSE_UNSUPPORTED','imap');
                $fields=trim($m[1].' '.substr($tail,0,-1));
                if(!preg_match('/^UID ([0-9]+)$/iD',$fields,$match)||self::validUid($match[1])!==$uid) throw new Fault('IMAP_FETCH_UID_MISMATCH','imap');
                continue;
            }
            if(!str_starts_with($line,'* ')||preg_match('/^\* BYE|\{\d+\+?\}$/i',$line)) throw new Fault('IMAP_FETCH_RESPONSE_UNSUPPORTED','imap');
        }
        throw new Fault('IMAP_RESPONSE_LIMIT','imap');
    }
    // Must be called only on the exact read-write selection after the caller has
    // verified source bytes, every accepted destination, and committed removal intent.
    public function expungeVerifiedUid(string $uid): void {
        if(!$this->removalSelected)throw new Fault('REPROCESS_SOURCE_NOT_WRITABLE','imap','warning');
        $this->removalSelected=false;$uid=self::validUid($uid);
        $r=$this->command('UID STORE '.$uid.' +FLAGS.SILENT (\\Deleted)');
        if($r['status']!=='OK')throw new Fault('REPROCESS_SOURCE_STORE_FAILED','imap','warning');
        $r=$this->command('UID EXPUNGE '.$uid);
        if($r['status']!=='OK'||$this->searchUidWindow($uid,$uid)!==[])throw new Fault('REPROCESS_SOURCE_EXPUNGE_UNCONFIRMED','imap','warning');
    }
    public function close(): void { $this->removalSelected=false;if(is_resource($this->socket)) fclose($this->socket); $this->socket=null; }
    public function __destruct() { $this->close(); }
}
