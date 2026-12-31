<?php
declare(strict_types=1);
require_once __DIR__.'/common.php';
require_once __DIR__.'/regex-sql.php';
// Shared rule evaluation for global ingress and exact-address alias chains.
function matchingRoutes(array $rows): iterable {
    $byForwarder=[];
    foreach($rows as $r) {
        if((int)$r['is_deliverable']!==1) continue;
        $id=(int)$r['forwarder_id'];
        if(isset($byForwarder[$id])) throw new Fault('AMBIGUOUS_RULESET','routing');
        $byForwarder[$id]=$r;
    }
    foreach($byForwarder as $r) {
        if(!in_array($r['match_state']??null,[0,1,'0','1'],true)) throw new Fault('SQL_REGEX_RESULT_INVALID','routing');
        if((int)$r['match_state']===1) yield $r;
    }
}
function resolveRoutes(string $recipient,callable $lookup,bool $chains,array $path,int &$budget): array {
    if(isset($path[$recipient])) throw new Fault('ROUTE_CYCLE','routing');
    if(count($path)>=MAX_DEPTH || --$budget<0) throw new Fault('ROUTE_COMPLEXITY_LIMIT','routing');
    $rows=array_values(array_filter($lookup($recipient),fn($r)=>strtolower((string)$r['source_email'])===$recipient));
    if(!$rows) { if($path) return [$recipient]; throw new Fault('NO_REGISTERED_ROUTE','routing'); }
    $path[$recipient]=true; $out=[];
    foreach(matchingRoutes($rows) as $r) {
        $dest=validAddress($r['destination_email']); if(isset($path[$dest])) throw new Fault('ROUTE_CYCLE','routing');
        foreach($chains?resolveRoutes($dest,$lookup,true,$path,$budget):[$dest] as $t) $out[$t]=true;
        if(count($out)>MAX_DESTINATIONS) throw new Fault('DESTINATION_LIMIT','routing');
    }
    if(!$out) throw new Fault('NO_ACTIVE_MATCHING_ROUTE','routing'); return array_keys($out);
}
// Routing subsystem: initial regex matching is global within trusted Exim recipients.
// Only ruleset_filter_order defines group membership; filter_sort_order is an intra-group sort.
// Direct routes may authorize plaintext fallback; alias chains never inherit that exception.
// Resolve only one ordered batch at a time. Shared chain cache and budgets span the invocation.
function priorityBatches(string $recipient,iterable $matched,callable $lookup,callable $isMailbox,bool $chains): Generator {
    $budget=MAX_LOOKUPS; $count=0; $cache=[]; $priority=null; $destinations=[];
    $chainLookup=function(string $a) use($lookup,$isMailbox,&$cache): array {
        return $cache[$a] ??= ($isMailbox($a)?[]:$lookup($a));
    };
    foreach($matched as $r) {
        $next=(int)$r['ruleset_filter_order'];
        if($priority!==null && $next!==$priority) {
            if($next<$priority) throw new Fault('ROUTE_PRIORITY_ORDER_INVALID','routing');
            yield ['priority'=>$priority,'destinations'=>array_values($destinations)];
            $destinations=[];
        }
        $priority=$next; $dest=validAddress($r['destination_email']);
        $direct=$isMailbox($dest); $targets=[$dest];
        if(!$direct && $chains) {
            if($dest===$recipient) throw new Fault('ROUTE_CYCLE','routing');
            $targets=resolveRoutes($dest,$chainLookup,true,[$recipient=>true],$budget);
        }
        $authorized=$direct && in_array($r['allow_unencrypted_fallback']??null,[1,'1'],true);
        foreach($targets as $t) {
            if(!isset($destinations[$t])) {
                if(++$count>MAX_DESTINATIONS) throw new Fault('DESTINATION_LIMIT','routing');
                $destinations[$t]=['destination'=>$t,'allow_unencrypted_fallback'=>$authorized,'forwarder_ids'=>[(int)$r['forwarder_id']]];
            } else {
                $destinations[$t]['allow_unencrypted_fallback']=$destinations[$t]['allow_unencrypted_fallback'] && $authorized;
                $destinations[$t]['forwarder_ids'][]=(int)$r['forwarder_id'];
            }
        }
    }
    if($priority===null) throw new Fault('NO_ACTIVE_MATCHING_ROUTE','routing');
    yield ['priority'=>$priority,'destinations'=>array_values($destinations)];
}
// MariaDB evaluates regex in one ingress SELECT (optimizer controls physical evaluation count). Guard rows are retained
// even if they would not match; filtering them away would hide ambiguous or malformed rules.
// Exact-source chain queries use the same SQL predicate but retain nonmatches/inactive rows
// to distinguish an unregistered terminal from a registered alias with no active match.
function routingMatchSql(bool $chain=false): string {
    $where=$chain?'CONVERT(v.source_email USING utf8mb4) COLLATE utf8mb4_unicode_ci=CONVERT(? USING utf8mb4) COLLATE utf8mb4_unicode_ci':'v.is_deliverable=1';
    $select=$chain?'':' WHERE match_state<>0';
    $match=sqlRegexMatch('r.recipient','c.address_regex','c.comparison_type');
    return "WITH candidates AS (
        SELECT v.forwarder_id,v.source_email,v.destination_email,v.address_regex,v.comparison_type,
               v.is_deliverable,v.ruleset_filter_order,v.filter_sort_order,v.rule_id,f.allow_unencrypted_fallback,
               SUM(CASE WHEN v.is_deliverable=1 THEN 1 ELSE 0 END) OVER (PARTITION BY v.forwarder_id) AS active_rule_count
        FROM vw_forwarder_delivery_routes v JOIN forwarders f ON f.id=v.forwarder_id
        WHERE $where
    ), evaluated AS (
        SELECT c.*, CASE
            WHEN c.is_deliverable<>1 THEN 0
            WHEN c.active_rule_count<>1 THEN -1
            WHEN c.address_regex IS NULL THEN -4
            WHEN OCTET_LENGTH(c.address_regex)>8192 THEN -2
            WHEN c.comparison_type IS NULL OR c.comparison_type NOT IN ('matches','does not match') THEN -3
            ELSE $match
        END AS match_state
        FROM candidates c CROSS JOIN (SELECT CONVERT(? USING utf8mb4) COLLATE utf8mb4_unicode_ci AS recipient) r
    ) SELECT forwarder_id,source_email,destination_email,is_deliverable,ruleset_filter_order,
             filter_sort_order,rule_id,allow_unencrypted_fallback,address_regex,match_state FROM evaluated$select
    ORDER BY ruleset_filter_order,COALESCE(filter_sort_order,0),forwarder_id,rule_id LIMIT 10001";
}
function validateSqlMatches(array $rows): array {
    if(count($rows)>10000) throw new Fault('ROUTE_SCAN_LIMIT','routing');
    foreach($rows as $r) {
        $flag=$r['match_state']??null;
        if(!in_array($flag,[0,1,'0','1'],true)) throw new Fault(match((string)$flag){'-1'=>'AMBIGUOUS_RULESET','-2'=>'REGEX_TOO_LONG','-3'=>'UNKNOWN_RULE_COMPARISON','-4'=>'INVALID_REGEX_OR_LIMIT',default=>'SQL_REGEX_RESULT_INVALID'},'routing');
    }
    return $rows;
}
function routeBatches(PDO $p,string $recipient,Logger $log,bool $recordIngress=false): Generator {
    // Fetch one bounded, ordered result set, close the statement before chain or delivery SQL.
    // PDO regex/query errors propagate to mailMain, which defers; never interpret them as no match.
    $s=query($p,routingMatchSql(),[$recipient]);
    $rows=validateSqlMatches($s->fetchAll(PDO::FETCH_ASSOC)); $s->closeCursor();
    if(!$rows) throw new Fault('NO_ACTIVE_MATCHING_ROUTE','routing');
    $counts=[]; foreach($rows as $r) $counts[(int)$r['ruleset_filter_order']]=($counts[(int)$r['ruleset_filter_order']]??0)+1;
    // routing/status: matched SQL row counts, not yet resolved/deduplicated destinations.
    $summary=[]; foreach($counts as $priority=>$n) $summary[]=['priority'=>$priority,'matched_rule_count'=>$n];
    $log->write('routing','status','PRIORITY_PLAN_RESOLVED',['groups'=>$summary,'matcher'=>'mariadb_regexp']);
    $s=$p->prepare(routingMatchSql(true));
    $lookup=function(string $a) use($s) { $s->execute([$a,$a]); $r=$s->fetchAll(PDO::FETCH_ASSOC); $s->closeCursor(); return validateSqlMatches($r); };
    $mailboxes=query($p,'SELECT e.email_address,m.id FROM imap_mailboxes m JOIN vw_email_addresses_full e ON e.email_address_id=m.email_address_id')->fetchAll(PDO::FETCH_ASSOC);
    $index=[]; foreach($mailboxes as $m) $index[strtolower($m['email_address'])][]=(int)$m['id'];
    $patterns=$recordIngress?array_column($rows,'address_regex','forwarder_id'):[];
    foreach(priorityBatches($recipient,$rows,$lookup,fn($a)=>isset($index[$a]),RESOLVE_CHAINS) as $g) {
        foreach($g['destinations'] as &$d) {
            if($recordIngress) {
                $d['ingress_recipient']=$recipient;
                foreach($d['forwarder_ids'] as $id) $d['matched_patterns'][]=['id'=>$id,'pattern'=>$patterns[$id]];
            }
            $ids=$index[$d['destination']]??[]; $d['mailbox_id']=count($ids)===1?$ids[0]:null;
        } unset($d);
        yield $g;
    }
}
// Browser preview deliberately resolves every group; no message delivery.
function route(PDO $p,string $recipient,Logger $log): array {
    return iterator_to_array(routeBatches($p,$recipient,$log),false);
}
// Connection availability only. Encryption policy belongs to the payload selector.
// Keep field order stable. Delivery and conversion IDs depend on this representation.
function mailboxLocation(array $m,string $folder): array {
    return [strtolower($m['hostname']), (int)$m['port'], $m['username'],
        strcasecmp($folder,'INBOX')===0 ? 'INBOX' : $folder];
}
function mailboxConfig(PDO $p,string $destination): array {
    $r=query($p,'SELECT * FROM vw_imap_secure_delivery_configuration WHERE CONVERT(email_address USING utf8mb4) COLLATE utf8mb4_unicode_ci=CONVERT(? USING utf8mb4) COLLATE utf8mb4_unicode_ci',[$destination])->fetchAll(PDO::FETCH_ASSOC);
    if(count($r)!==1) throw new Fault('MAILBOX_CONFIGURATION_MISSING_OR_AMBIGUOUS','routing'); $r=$r[0];
    if((int)$r['mailbox_enabled']!==1 || (int)$r['server_enabled']!==1 || (int)$r['domain_is_complete']!==1 || ($r['expires_at']!==null && strtotime($r['expires_at'])<=time()) || ($r['email_expires_at']!==null && strtotime($r['email_expires_at'])<=time())) throw new Fault('MAILBOX_OR_SERVER_INACTIVE','routing');
    return $r;
}
function captureMessage(string $raw,Logger $log): string {
    if($raw==='' || strlen($raw)>MAX_BYTES) throw new Fault('EMPTY_OR_OVERSIZED_MESSAGE','email_delivery');
    if(str_starts_with($raw,'From ')) { $i=strpos($raw,"\n"); if($i===false) throw new Fault('INVALID_MBOX_SEPARATOR','email_delivery'); $raw=substr($raw,$i+1); $log->write('email_delivery','debug','MBOX_SEPARATOR_REMOVED'); }
    $parts=preg_split('/\r?\n\r?\n/',$raw,2); if(count($parts)!==2 || $parts[0]==='') throw new Fault('MALFORMED_MESSAGE_HEADERS','email_delivery');
    $log->write('email_delivery','debug','MIME_CAPTURED',['bytes'=>strlen($raw),'has_to'=>(bool)preg_match('/^To:/mi',$parts[0]),'has_cc'=>(bool)preg_match('/^Cc:/mi',$parts[0]),'has_bcc'=>(bool)preg_match('/^Bcc:/mi',$parts[0]),'has_message_id'=>(bool)preg_match('/^Message-ID:/mi',$parts[0])]);
    return $raw;
}
