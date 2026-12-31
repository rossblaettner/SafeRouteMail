<?php
declare(strict_types=1);
// Contains only a reference to the private deployment map; direct requests return no data.
if (realpath((string)($_SERVER['SCRIPT_FILENAME'] ?? '')) === __FILE__) {
    http_response_code(404);
    exit;
}
return require '/home/rossrtqa/private/saferoute-paths.php';
