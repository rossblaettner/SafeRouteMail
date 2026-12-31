# SafeRoute Mail — two-archive hosting deployment

This is a deployment-shaped repackaging of the full release, with relocated public-to-private references. It is NOT a completed automatic database/configuration installer or production certification. No alteration of your live hosting account has been made.

**If you have already worked through the installer, do not reset it or overwrite signing keys, receipts, live configuration or existing database state.** Back up both trees first. Prefer staging or reviewed merge for existing installations. The archives omit live config.php, password files, session state and signing keys entirely.

## Extract exactly once, in two places

* SafeRoute-Mail-Private.zip: upload to /home/(account)/private/ and extract there, not under public\_html. Entries are install/, saferoute-mail/, database/, and saferoute-paths.php. Do NOT extract it into another private/ subfolder.
* SafeRoute-Mail-Public.zip: upload to /home/(account)/public\_html/domains/(domain.tld)/email/ and extract there. Entries are mailroute-setup/, saferoute-admin/, saferoute-mail/, and saferoute-paths.php. Do NOT extract into another public/ subfolder.
* Remove uploaded ZIP archives from the web root immediately; ideally use a separate staging location and move extracted files. Never expose the private archive via HTTP.
* ZIP directory modes are set explicitly; cPanel extract may override them. Ensure private/ and its subdirectories are 0700, private files 0600, private pipe and maintenance executable 0700. Public CGI files 0755, ordinary public web files 0644, vendor directories 0700 and vendor files 0600. Path-only files can be 0600 on this same-account PHP host. Account owner must match PHP/CGI identity.

## Directory Privacy

The three public folders include their own .htaccess with Basic Authentication pointing to the expected cPanel-generated password file for each folder, plus the existing application directives. No default username/password is supplied. Create users through cPanel Directory Privacy, verify the generated AuthUserFile and merge the application directives; keep only the cPanel-managed authentication block if it adds one (remove duplicated packaged AuthType/AuthName/AuthUserFile/Require valid-user lines, not the file-specific denials). Do not overwrite a functioning existing .htaccess. In particular do not overwrite your existing protected saferoute-admin or saferoute-setup .htaccess. The included credentials path is a convention, not a verified live passwd file. Test with no credentials (401) and correct credentials (200 / expected gated result); never proceed if a protected file is accessible without credentials. Vendor direct access must return 403, including with valid admin credentials. If CGI script source is returned, disable access and contact provider. Setup and admin remain independently protected. The sign-in page is located within the protected diagnostics area and targets the actual admin path; the browser may still challenge independently.

## Shared paths (no secrets)

Public root saferoute-paths.php points at private/saferoute-paths.php. The private map holds the absolute public root, setup, admin, diagnostics and private install/runtime/pipe paths. The public setup/bootstrap-path.php reads install from it; the private install/admin-path.php reads admin from it. The admin and diagnostic CGI require runtime modules via the same public locator. The installer reads/writes the shared guide path in the mapped private runtime directory, not under the public root. Pipe and maintenance scripts resolve their private sibling, outside public\_html.
If relocating this whole package, edit the public locator and private map together. The web URL of the installer is https://email.rossblaettner.com/mailroute-setup/. If you keep your already-working saferoute-setup name, change the setup entry in private map to that actual path and merge the two new installer PHP files there instead of copying into a new folder; the public locator is at the parent root in either case. No reconsent or deletion of existing state is required solely for renaming a path.

## Already installed? Smallest safe upgrade

If you already have the working saferoute-setup and saferoute-admin folders, keep their protected .htaccess files and current consent state. Instead of extracting over them blindly, merge the private archive into /home/rossrtqa/private after backup, preserving any existing live secrets/configuration and state; copy the public root saferoute-paths.php; copy the revised public mailroute-setup/index.php and bootstrap-path.php into the existing saferoute-setup; and copy the revised public saferoute-admin/{admin.cgi,quick.cgi,tools.cgi} into the existing admin directory. Update the setup entry in the private map, and add the guides folder and complete vendor folder only if not already present. Copy the public saferoute-mail directory fresh (protected), if it is not already deployed. Existing cPanel pipe, DB, and encrypted credential keys remain untouched. Use the revised installer/private files from the private archive, in particular install/admin-path.php and install/guides.php.

## After extraction

1. Verify existing protection and owner-only modes. The installer uses private/install/state automatically; do not delete or reset existing consent/session keys.
2. Open protected mailroute-setup, complete or recover verified consent, preflight, and Step 4. The 4 libraries are already bundled at correct locations; choose local-only Install \& verify all. All 24 manifest-listed dependency files were verified against the pinned bytes when packaged. Canonical documentation is bundled once under saferoute-admin/guides/; enter /saferoute-admin/guides/ and click Verify and save guides. This stores guide-path.txt in private/saferoute-mail/private/ only after successful checks.
3. Copy private/saferoute-mail/private/config.php.example to config.php if there is no existing config. Configure reviewed database credentials and file, generated keys or existing encrypted credential keys, appro­ved IMAP host/policy, and test flags per the manual. NEVER replace existing working encryption keys on upgrade. No live config or password file is in the archives, and delivery/admin enabling remains manual.
4. The SQL scripts under private/database are not web-accessible. Do not import fresh install.sql over an existing database. For an empty dedicated test database, use install.sql once; for existing DB apply reviewed missing migrations only. Do not activate the mail pipe or change catch-all until host testing is complete.
5. Test protected admin CGI, Quick Add and conversion tools, diagnostic form, DB, IMAP/TLS, and a disposable message. Only then set appropriate flags in configuration; review manuals and provider CGI requirements.
6. Mail pipe executable stays at /home/rossrtqa/private/saferoute-mail/cpanel\_db\_forwarder.php, not the public saferoute-mail folder. Point cPanel at the verified absolute pipe path only after acceptance; existing live pipe remains unchanged.

## Intentional limitations

The current installer automates consent, preflight, dependency verification/repair and guide path verification. DB creation/migrations, credential/configuration generation, initial cPanel Directory Privacy setup, and live routing activation are manual. This package resolves path and extraction errors; it does not add these unimplemented wizard operations. PHP CLI and MariaDB were unavailable in the packaging environment, so live execution and security acceptance remain required.

