<?php
use SafeRoute\Installer\Wizard as Wiz;
$keys=array_keys(Wiz\STEPS);$idx=array_search($step,$keys,true);
$prev=$idx===0?'dependencies':$keys[$idx-1];$next=$keys[$idx+1]??null;$done=isset($w['done'][$step]);
$map=require dirname(__DIR__).'/saferoute-paths.php';
?>
<h1><?=e(Wiz\STEPS[$step])?></h1>
<p class="lede">Step <?=$idx+5?> of 16 · <?= $done?'Completed':'Action required' ?></p>
<progress value="<?=4+count($w['done']??[])?>" max="16"></progress>
<?php if($wizardMessage): ?><p class="notice"><?=e($wizardMessage)?></p><?php endif; ?>
<section class="panel">
<form method="post" action="?step=<?=e($step)?>">
<input type="hidden" name="csrf" value="<?=e($csrf)?>">
<input type="hidden" name="terms_sha256" value="<?=e($digest)?>">
<input type="hidden" name="wizard_step" value="<?=e($step)?>">
<?php if($step==='paths'): ?>
<p>These paths come from the shared deployment map. If incorrect, change the private map before testing. The setup checks paths and ownership, not HTTP authorization.</p>
<table><thead><tr><th>Purpose</th><th>Path</th></tr></thead><tbody>
<?php foreach($map as $k=>$v): ?><tr><td><?=e($k)?></td><td><?=e($v)?></td></tr><?php endforeach; ?>
</tbody></table>
<?php elseif($step==='backup'): ?>
<p>Back up your private and public files, database and original credential keys. Stop or isolate live forwarding before changes. The installer does not generate a full database backup.</p>
<label><input type="checkbox" name="confirm" value="1" required> I have a verified backup, and have isolated the intended installation.</label>
<?php elseif($step==='database'): ?>
<p>In cPanel, use Manage My Databases (or Database Wizard) to create a dedicated database and assign its user the required privileges. This installer connects to that database; it does not assume access to your hosting account API.</p>
<?php if(!$done): ?>
<p><label>Server <input required name="host" value="localhost"></label></p>
<p><label>Port <input required name="port" type="number" min="1" max="65535" value="3306"></label></p>
<p><label>Database name <input required name="name" autocomplete="off"></label></p>
<p><label>Database user <input required name="user" autocomplete="off"></label></p>
<p><label>Password <input required type="password" name="password" autocomplete="new-password"></label></p>
<p><label>Installation mode <select name="mode"><option value="existing">Inspect existing database (no schema writes)</option><option value="fresh">Build fresh, empty dedicated database</option></select></label></p>
<?php else: ?><p><?=e($w['db']['name'])?> · <?=e($w['db']['mode'])?> · <?=e($w['db']['version'])?></p><?php endif; ?>
<?php elseif($step==='schema'): $total=count(Wiz\plan()['statements']); ?>
<?php if(($w['db']['mode']??'')==='fresh'): ?>
<p>Build the bundled schema in batches of five operations. SQL DDL commits immediately. An uncertain or failed operation stops subsequent execution and needs manual inspection.</p>
<progress value="<?= (int)($w['schema_index']??0) ?>" max="<?=$total?>"></progress>
<p><?= (int)($w['schema_index']??0) ?> / <?=$total?> statements completed.</p>
<?php if(isset($w['schema_pending'])): ?><p class="notice warning">Stopped at operation <?= (int)$w['schema_pending'] ?>. Review database state with an administrator before retrying; no automatic replay.</p><?php endif; ?>
<label><input name="confirm" value="1" type="checkbox" required> Build only this empty dedicated database / continue the current build.</label>
<?php else: ?><p>Verify required tables, views, triggers and representative columns. No migration or schema alteration will run against your existing data.</p><?php endif; ?>
<?php elseif($step==='configuration'): ?>
<?php if(is_file($map['runtime'].'/config.php')): ?>
<p>Existing configuration detected. Its original keys and credentials will be preserved.</p><label><input name="confirm" value="1" type="checkbox" required> Keep existing configuration.</label>
<?php else: ?>
<p>Generate owner-only configuration and password file, independent random cryptographic secrets and signed consent. Delivery and destructive conversion remain disabled.</p>
<p><label>Outer sender email <input required type="email" name="outer"></label></p>
<p><label>Allowed IMAP host <input required name="imap_host"></label></p>
<p><label>PHP CLI executable <input required name="php_cli" value="/opt/alt/php82/usr/bin/php"></label></p>
<p><label>GnuPG executable <input required name="gpg" value="/usr/bin/gpg"></label></p>
<p><label>Log retention (days) <input type="number" required name="retention" min="1" max="3650" value="30"></label></p>
<?php endif; ?>
<?php elseif($step==='permissions'): ?>
<p>Apply and verify modes for the installed file trees. The cPanel-managed authentication contents and existing consent/session state are not rewritten.</p>
<?php if(isset($w['permissions'])): ?><details open><summary>File permission report</summary><table><thead><tr><th>File</th><th>Before</th><th>Required</th><th>Observed</th><th>Result</th></tr></thead><tbody><?php foreach($w['permissions'] as $row):?><tr><?php foreach($row as $cell):?><td><?=e($cell)?></td><?php endforeach;?></tr><?php endforeach;?></tbody></table></details><?php endif; ?>
<?php elseif($step==='imap'): ?>
<p>Open Advanced Admin. Configure the mailbox, TLS trust and encryption policy using Security / IMAP Test &amp; Save; use a disposable test folder. No real IMAP password or key is requested on this setup form.</p>
<p><a href="../saferoute-admin/admin.cgi" target="_blank" rel="noopener">Open protected Advanced Admin</a></p>
<label><input name="confirm" value="1" type="checkbox" required> I successfully tested the mailbox connection, verified encryption policy, and saved it in admin.</label>
<?php elseif($step==='routing'): ?>
<p>Configure an active route in Advanced Admin, then test its full envelope recipient below using the shared SQL matcher. This preview does not send mail.</p>
<p><label>Test envelope recipient <input type="email" name="recipient" required></label></p>
<?php if(isset($w['preview'])): ?><pre><?=e(json_encode($w['preview'],JSON_PRETTY_PRINT|JSON_INVALID_UTF8_SUBSTITUTE))?></pre><?php endif; ?>
<?php elseif($step==='integration'): ?>
<p>Run the diagnostic synthetic APPEND and verify the test message in the intended folder. Confirm decryption in the mail client if encrypted. Test the protected conversion utility's local sample and CGI permissions. Setup also checks runtime configuration and schema on submission.</p>
<p><a href="../saferoute-mail/admin-form.html" target="_blank" rel="noopener">Open protected diagnostics</a> · <a href="../saferoute-admin/tools.cgi" target="_blank" rel="noopener">Open protected conversion tools</a></p>
<label><input name="confirm" value="1" type="checkbox" required> I verified the diagnostic and browser sample results.</label>
<?php elseif($step==='cpanel'): ?>
<p>Use cPanel Forwarders, Default Address, or Email Filters to configure an isolated test pipe. Review the Admin Setup guide. Keep production unchanged until acceptance.</p>
<p><code><?=e($map['pipe'])?></code></p>
<label><input name="confirm" value="1" type="checkbox" required> I reviewed the pipe path and hosting configuration, and did not redirect production mail prematurely.</label>
<?php elseif($step==='activate'): ?>
<p>Review all prior results. This installer does not silently enable mail delivery or change cPanel rules. In the private configuration, review ENABLE_DELIVERY, ALLOWED_RECIPIENTS, ALLOWED_IMAP_HOSTS and encryption policy before manual activation. For a fresh system, first use a disposable recipient.</p>
<label><input name="confirm" value="1" type="checkbox" required> I understand production activation is a separate, deliberate operation.</label>
<?php elseif($step==='finish'): ?>
<p>Remove test files from protected folders, keep archives outside the document root, back up the generated configuration and keys, and disable installer access when no longer needed. Finishing removes the temporary staged DB password; the runtime credential file is preserved.</p>
<label><input name="confirm" value="1" type="checkbox" required> Finish setup and remove temporary database credential.</label>
<?php endif; ?>
<?php if(!$done): ?><p><button class="button primary" type="submit"><?=e(match($step){'paths'=>'Verify paths','database'=>'Test connection','schema'=>'Verify / continue SQL','configuration'=>'Generate / preserve configuration','permissions'=>'Apply & verify permissions','routing'=>'Run SQL preview','integration'=>'Verify integration','finish'=>'Finish',default=>'Confirm & continue'})?></button></p><?php else: ?><p class="notice success">Recorded <?=e($w['done'][$step])?> UTC.</p><?php endif; ?>
</form>
</section>
<div class="footer"><a class="button" href="?step=<?=e($prev)?>">← Previous</a><?php if($done&&$next):?><a class="button primary" href="?step=<?=e($next)?>">Next · <?=e(Wiz\STEPS[$next])?> →</a><?php elseif($done):?><a class="button primary" href="../saferoute-admin/admin.cgi">Open Admin →</a><?php else:?><button class="button" disabled>Next · complete this step first</button><?php endif;?></div>
