<?php
// Resolve private installation modules through the public locator.
return (require dirname(__DIR__).'/saferoute-paths.php')['install'];
