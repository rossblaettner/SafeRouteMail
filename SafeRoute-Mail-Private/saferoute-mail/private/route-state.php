<?php
declare(strict_types=1);
require_once __DIR__.'/common.php';

// NULL means active indefinitely; future expiry means active until that date.
// The expression accepts only developer-authored column references.
function routeActiveSql(string $column='expires_at'): string {
    return "($column IS NULL OR $column>UTC_TIMESTAMP())";
}
// Caller locks the route and checks its revision. Unchanged active routes retain
// scheduled expirations and their change timestamp.
function setForwarderActive(PDO $p,int $id,bool $active): bool {
    $state=routeActiveSql();
    return query($p,"UPDATE forwarders
        SET expires_at=IF(?,NULL,UTC_TIMESTAMP()),quick_changed_at=UTC_TIMESTAMP(6)
        WHERE id=? AND forwarder_id_replaced_by IS NULL AND $state<>?",
        [(int)$active,$id,(int)$active])->rowCount()===1;
}
