<?php
declare(strict_types=1);
// Only developer-authored SQL expressions are accepted here; no HTTP data is interpolated.
function sqlRegexMatch(string $recipient, string $pattern, string $comparison): string {
    $r="(CONVERT($recipient USING utf8mb4) COLLATE utf8mb4_unicode_ci)";
    $p="(CONVERT($pattern USING utf8mb4) COLLATE utf8mb4_unicode_ci)";
    return "CASE WHEN $comparison='matches' THEN IF($r REGEXP $p,1,0) WHEN $comparison='does not match' THEN IF($r NOT REGEXP $p,1,0) ELSE -3 END";
}
