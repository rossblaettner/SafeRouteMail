<?php
declare(strict_types=1);
function guideBase(): string {
    $path=trim((string)@file_get_contents(__DIR__.'/guide-path.txt'));
    return preg_match('~\A/(?:[A-Za-z0-9_-]+/)+\z~D',$path) ? $path : (require dirname(__DIR__,2).'/saferoute-paths.php')['guide_url'];
}
function guideLinks(string $html): string {
    return str_replace('../../manuals/',guideBase(),$html);
}
