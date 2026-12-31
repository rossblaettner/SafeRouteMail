<?php
declare(strict_types=1);
// Included only after the tools endpoint has checked HTTPS, Directory Privacy and admin token.
function bulkSignature(array $session): string {
    return hash_hmac('sha256',json_encode(['bulk-log-v1',$session['id'],$session['mailbox'],$session['kind']],JSON_THROW_ON_ERROR),keyBytes(DELIVERY_TOKEN_KEY));
}
function bulkLogApi(PDO $p,string $action,array $b): never {
    $mid=$b['mailbox']??null;
    if(!is_int($mid)||$mid<1)throw new InvalidArgumentException();
    if($action==='bulk_begin'){
        $kind=$b['kind']??null;
        if(!in_array($kind,['encrypt','decrypt','discovery','inventory'],true))throw new InvalidArgumentException();
        $session=['id'=>uuid(),'mailbox'=>$mid,'kind'=>$kind];
        $session['ticket']=bulkSignature($session);
        (new Logger($p,uuid()))->write('imap','status','BULK_SESSION_STARTED',['bulk_session'=>$session['id'],'bulk_kind'=>$kind],$mid);
        toolsReply(['ok'=>true,'data'=>$session]);
    }
    $cutoff=gmdate('Y-m-d H:i:s',time()-LOG_RETENTION_DAYS*86400);
    // Identify sessions by their source. Destination events can carry a different mailbox ID.
    if($action==='bulk_history'){
        $before=$b['before']??'18446744073709551615';
        if(!is_string($before)||!preg_match('/\A[0-9]{1,20}\z/D',$before))throw new InvalidArgumentException();
        $rows=query($p,"SELECT bulk_session AS session_id,CAST(MIN(id) AS CHAR) AS cursor_id,MIN(logged_at) AS started,
          COALESCE(MAX(JSON_VALUE(detail,'$.bulk_kind')),MAX(JSON_VALUE(detail,'$.reprocess_disposition')),'reprocess') AS kind
          FROM forwarder_log WHERE imap_mailbox_id=? AND logged_at>=? AND bulk_session IS NOT NULL
          AND (JSON_VALUE(detail,'$.source_mailbox_id') IS NULL OR JSON_VALUE(detail,'$.source_mailbox_id')=?)
          GROUP BY bulk_session HAVING MIN(id) < CAST(? AS UNSIGNED) ORDER BY MIN(id) DESC LIMIT 51",[$mid,$cutoff,$mid,$before])->fetchAll(PDO::FETCH_ASSOC);
        toolsReply(['ok'=>true,'data'=>['rows'=>array_slice($rows,0,50),'more'=>count($rows)>50]]);
    }
    $id=$b['session_id']??null;
    if(!is_string($id)||!preg_match('/\A[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\z/D',$id))throw new InvalidArgumentException();
    $p->setAttribute(PDO::MYSQL_ATTR_USE_BUFFERED_QUERY,false);
    $stmt=query($p,"SELECT bulk_session,logged_at,subsystem,log_level,event_code,operation_uuid,imap_mailbox_id,imap_server_id,
       JSON_VALUE(detail,'$.source_uid'),JSON_VALUE(detail,'$.priority'),detail
       FROM forwarder_log WHERE bulk_session=? AND logged_at>=?
       AND COALESCE(JSON_VALUE(detail,'$.source_mailbox_id'),imap_mailbox_id)=?
       ORDER BY logged_at,id",[$id,$cutoff,$mid]);
    $row=$stmt->fetch(PDO::FETCH_NUM);
    if(!$row)toolsReply(['ok'=>false,'error'=>'NO_RETAINED_SESSION_EVENTS'],'404 Not Found');
    echo "Content-Disposition: attachment; filename=\"SafeRoute-$id.csv\"\r\n";
    toolsHeaders('text/csv; charset=UTF-8');
    $out=fopen('php://output','wb');
    fwrite($out,"\xEF\xBB\xBF");
    fputcsv($out,['session','timestamp_utc','subsystem','level','event','operation','mailbox_id','server_id','source_uid','priority','detail_json'],',','"','',"\r\n");
    try {
        do {
            foreach($row as $i=>$value)if(is_string($value)&&preg_match('/^[\x00-\x20]*[=+@-]/',$value))$row[$i]="'".$value;
            fputcsv($out,$row,',','"','',"\r\n");
        } while($row=$stmt->fetch(PDO::FETCH_NUM));
    } catch(Throwable $e){exit(1);}
    exit(0);
}
function bulkLogger(PDO $p,array $b): Logger {
    if(!isset($b['bulk']))return new Logger($p,uuid());
    $s=$b['bulk'];
    if(!is_array($s)||($s['mailbox']??null)!==($b['mailbox']??null)||!is_string($s['ticket']??null)
        ||!hash_equals(bulkSignature($s),$s['ticket']))throw new InvalidArgumentException();
    return new Logger($p,uuid(),['bulk_session'=>$s['id'],'bulk_kind'=>$s['kind'],'source_mailbox_id'=>$s['mailbox'],
        'source_uid'=>isset($b['uid'])?adminUid($b['uid']):null,'source_folder'=>isset($b['source'])?adminFolder($b['source']):null]);
}
