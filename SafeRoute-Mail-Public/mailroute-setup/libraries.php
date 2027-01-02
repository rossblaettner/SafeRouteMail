<?php
use SafeRoute\Installer\Dependencies as Dep;
if(!isset($ready,$csrf,$digest)||!$ready){http_response_code(403);exit;}
$reports=[];$passed=0;
try{
    $admin=Dep\adminRoot();
    foreach(Dep\packages() as $id=>$pkg){
        $reports[$id]=Dep\report($admin.'/vendor',$pkg);
        if(!in_array(false,array_column($reports[$id],2),true))$passed++;
    }
}catch(Throwable $e){
    echo '<h1>Check the administrator folder</h1><p>Set private/install/admin-path.php from its example. Verify the matching tools.cgi and vendor-lock.json, owner and real paths. Remove symlinks from vendor.</p><a href="?step=dependencies">Check again</a>';
    return;
}
function fields(string $csrf,string $digest,string $id):void{ ?>
<input type="hidden" name="csrf" value="<?=e($csrf)?>"><input type="hidden" name="terms_sha256" value="<?=e($digest)?>"><input type="hidden" name="package" value="<?=e($id)?>">
<?php } ?>
<h1 data-help="dependencies">Documentation and browser libraries</h1>
<section class="panel">
<h2>Shared documentation</h2>
<p>The full package includes the guides in saferoute-admin/guides/. Verify the supplied files in the Directory Privacy protected admin folder. Use a path from the same site's root. Setup verifies each guide before saving this path for admin, diagnostics and installer help.</p>
<form method="post" action="?step=dependencies">
<input type="hidden" name="csrf" value="<?=e($csrf)?>">
<input type="hidden" name="terms_sha256" value="<?=e($digest)?>">
<label>Guide URL path <input name="guide_path" required value="<?=e($guideURL??'/saferoute-admin/guides/')?>"></label>
<button class="button primary" type="submit">Verify and save guides</button>
</form>
<?php if($guideURL): ?><a href="<?=e($guideURL)?>SafeRoute-Mail-Admin-Setup.html" target="_blank" rel="noopener">Check guide access</a><?php endif; ?>
</section>
<p class="lede">Verify the bundled files before using the conversion tools. Setup checks the local vendor folder, expanded packages and saved archives first. Missing files can be retrieved from the npm registry over HTTPS.</p>
<section class="panel">
<h2><?= $passed ?> of 4 packages verified</h2>
<progress value="<?=$passed?>" max="4" aria-label="Verified packages"></progress>
<?php foreach($messages as $line): ?><p role="status"><?=e($line)?></p><?php endforeach; ?>
<form method="post"><?php fields($csrf,$digest,'all'); ?>
<label><input type="checkbox" name="online" checked> Retrieve missing packages from registry.npmjs.org</label>
<p>Setup sets directories to 0700 and files to 0600 for the account running PHP and the CGI. Changed files are backed up in private installer state.</p>
<button class="button primary">Install &amp; verify all</button> <a href="?step=dependencies">Refresh checks</a></form></section>
<p class="note">For manual setup, upload the matching .tgz here or put it in private/install/state/packages/ using File Manager. You can also place the extracted package there under name-version/package/ or copy the listed files into the administrator directory. Run verification again. PHP upload limit <?=e(ini_get('upload_max_filesize'))?>, POST limit <?=e(ini_get('post_max_size'))?>.</p>
<?php foreach(Dep\packages() as $id=>$pkg): $rows=$reports[$id];$ok=!in_array(false,array_column($rows,2),true); ?>
<section class="panel"><h2><?=e($id.' '.$pkg['version'])?> · <?= $ok?'Verified':'Action needed' ?></h2>
<details <?=$ok?'':'open'?>><summary>Files, permissions and manual upload</summary>
<form method="post" enctype="multipart/form-data"><?php fields($csrf,$digest,$id); ?>
<p><label><?=e($pkg['archive'])?> <input type="file" name="archive" accept=".tgz"></label></p>
<button class="button">Install local files &amp; verify</button> <button class="button" name="online" value="1">Allow npm retrieval &amp; retry</button></form>
<div class="library-table"><table><thead><tr><th>Destination under admin</th><th>Before</th><th>Required</th><th>Observed</th><th>Check</th></tr></thead><tbody>
<?php foreach($rows as $path=>[$now,$want,$valid]): ?>
<tr><td><?=e($path)?><?php if(isset($pkg['files'][substr($path,7)])): ?><br><small>From <?=e($pkg['files'][substr($path,7)]['source'])?></small><?php endif; ?></td><td><?=e($before[$id][$path][0]??$now)?></td><td><?=$want?></td><td><?=$now?></td><td class="<?=$valid?'pass':'warn'?>"><?=$valid?'Passed':($now!==$want?'Fix mode or upload':'Replace file')?></td></tr>
<?php endforeach; ?></tbody></table></div></details></section>
<?php endforeach; ?>
<p>Verify the guides and all four packages to continue. If files already match, Install & verify all also corrects directory modes.</p>
<div class="footer"><a class="button" href="?step=preflight">← Previous</a><?php if($depsReady): ?><a class="button primary" href="?step=paths">Next · Installation paths →</a><?php else: ?><button disabled class="button">Verify guides and all 4 libraries first</button><?php endif; ?></div>
