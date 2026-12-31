<?php
declare(strict_types=1);
// Canonical host paths; no credentials. Never serve this file over HTTP.
return [
    'public_root' => '/home/rossrtqa/public_html/domains/rossblaettner.com/email',
    'private_root' => '/home/rossrtqa/private',
    'setup' => '/home/rossrtqa/public_html/domains/rossblaettner.com/email/mailroute-setup',
    'admin' => '/home/rossrtqa/public_html/domains/rossblaettner.com/email/saferoute-admin',
    'mail' => '/home/rossrtqa/public_html/domains/rossblaettner.com/email/saferoute-mail',
    'install' => '/home/rossrtqa/private/install',
    'runtime' => '/home/rossrtqa/private/saferoute-mail/private',
    'pipe' => '/home/rossrtqa/private/saferoute-mail/cpanel_db_forwarder.php',
    'guide_url' => '/saferoute-admin/guides/',
];
