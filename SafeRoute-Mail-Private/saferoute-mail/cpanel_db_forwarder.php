#!/opt/alt/php82/usr/bin/php
<?php
declare(strict_types=1);
// Exim only. No HTTP headers or stdout. Keep outside public_html and CGI aliases.
if(PHP_SAPI!=='cli'||getenv('REQUEST_METHOD')!==false||getenv('GATEWAY_INTERFACE')!==false) exit(75);
require __DIR__.'/private/delivery.php';
exit(mailMain());
