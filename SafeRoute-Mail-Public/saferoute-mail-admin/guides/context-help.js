/* SafeRoute Mail contextual help: local allowlisted docs only. */
(()=>{'use strict';
const topics={"welcome":{"file":"SafeRoute-Mail-Admin-Setup.html","title":"Welcome to SafeRoute Mail","page":3},"release-status":{"file":"SafeRoute-Mail-Admin-Setup.html","title":"Scope and operating modes","page":4},"requirements":{"file":"SafeRoute-Mail-Admin-Setup.html","title":"Hosting and prerequisites","page":5},"wizard":{"file":"SafeRoute-Mail-Admin-Setup.html","title":"Wizard outline and dependency order","page":6},"license":{"file":"SafeRoute-Mail-Admin-Setup.html","title":"License, privacy and signed receipt","page":8},"paths":{"file":"SafeRoute-Mail-Admin-Setup.html","title":"Installation paths and document roots","page":9},"security":{"file":"SafeRoute-Mail-Admin-Setup.html","title":"HTTPS and administrative authentication","page":12},"backup":{"file":"SafeRoute-Mail-Admin-Setup.html","title":"Plan, backup, and safe rollback","page":13},"database":{"file":"SafeRoute-Mail-Admin-Setup.html","title":"Database connection and provisioning","page":14},"schema-build":{"file":"SafeRoute-Mail-Admin-Setup.html","title":"Schema creation and migration progress","page":17},"config-file":{"file":"SafeRoute-Mail-Admin-Setup.html","title":"Private configuration and locally generated secrets","page":19},"permissions":{"file":"SafeRoute-Mail-Admin-Setup.html","title":"File permissions, rename and verification","page":21},"dependencies":{"file":"SafeRoute-Mail-Admin-Setup.html","title":"JavaScript libraries and dependency checks","page":24},"validation":{"file":"SafeRoute-Mail-Admin-Setup.html","title":"End-to-end validation and acceptance","page":25},"cpanel":{"file":"SafeRoute-Mail-Admin-Setup.html","title":"cPanel forwarders, catch-all and filters","page":26},"rollback":{"file":"SafeRoute-Mail-Admin-Setup.html","title":"Activation, maintenance and recovery","page":28},"files":{"file":"SafeRoute-Mail-Admin-Setup.html","title":"Solution file map and deployment inventory","page":29},"start":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Welcome to your administrator console","page":3},"dashboard":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Main console at a glance","page":4},"mailbox":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Destination mailbox and folders","page":8},"imap-security":{"file":"SafeRoute-Mail-User-Configuration.html","title":"IMAP connection: Test & Save","page":9},"tls":{"file":"SafeRoute-Mail-User-Configuration.html","title":"TLS trust, certificates and pinning","page":13},"encryption":{"file":"SafeRoute-Mail-User-Configuration.html","title":"PGP/GnuPG delivery settings","page":14},"presentation":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Visible headers, MIME and attached EML","page":15},"routing":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Routing rules and priority groups","page":18},"regex":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Regex basics and safe examples","page":19},"regex-preview":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Live database regex test and preview","page":21},"failover":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Failover and encryption fallback","page":22},"keys":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Public and private keys","page":24},"catalog":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Public-key catalog and reconciliation","page":25},"repositories":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Public repositories and trust decisions","page":29},"inline":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Inline PGP, MIME and encrypted attachments","page":30},"signatures":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Signature outcomes and key mismatch","page":31},"bulk":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Bulk encryption or decryption","page":32},"reprocess":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Reprocess a folder with current rules","page":34},"logs":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Troubleshooting logs","page":35},"troubleshooting":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Troubleshoot from symptom to evidence","page":39},"routine":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Daily administration and safe change checklist","page":40},"quick-add":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Quick Add: create or find a forwarding address","page":41},"quick-status":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Quick Add: address activity and activation","page":43},"quick-import":{"file":"SafeRoute-Mail-User-Configuration.html","title":"Quick Add: import and export CSV","page":45}}, ids={"live":"dashboard","mailbox":"dashboard","discard":"dashboard","save":"dashboard","folder":"mailbox","newFolder":"mailbox","folders":"mailbox","source":"mailbox","destination":"mailbox","folderList":"mailbox","securityOpen":"imap-security","host":"imap-security","port":"imap-security","username":"imap-security","password":"imap-security","tls":"imap-security","auth":"security","minTLS":"imap-security","timeout":"imap-security","trust":"imap-security","warning":"imap-security","ca":"imap-security","pins":"imap-security","adminAuth":"imap-security","testOnly":"imap-security","testSave":"imap-security","continueSecurity":"imap-security","discardSecurity":"imap-security","confirmTest":"imap-security","imapuser":"imap-security","imappass":"imap-security","imapserver":"imap-security","imapport":"imap-security","tlsmode":"imap-security","tlsPolicy":"imap-security","encryptionOpen":"encryption","policy":"encryption","format":"encryption","pgpPolicy":"encryption","pgpFormat":"encryption","pubkey":"encryption","eml":"presentation","pubFile":"keys","publicKey":"keys","samplePub":"keys","checkPub":"keys","privFile":"keys","privateKey":"keys","reveal":"keys","samplePriv":"keys","unlock":"keys","clearPriv":"keys","passphrase":"keys","cancelUnlock":"keys","validateUnlock":"keys","clearKey":"keys","derivedPublic":"keys","signerFile":"keys","signerKeys":"keys","loadSigners":"keys","clearSigners":"keys","confirmUnlock":"keys","unprotected":"keys","refreshCounts":"bulk","bulkFolder":"bulk","bulkMode":"bulk","startBulk":"bulk","pauseBulk":"bulk","resumeBulk":"bulk","stopBulk":"bulk","mode":"bulk","snapshot":"bulk","low":"bulk","high":"bulk","scan":"bulk","start":"bulk","pause":"bulk","resume":"bulk","stop":"bulk","retryBlocked":"bulk","opportunistic":"signatures","autoLookup":"signatures","scanAccount":"signatures","stopAccount":"signatures","logsOpen":"logs","fromDate":"logs","fromTime":"logs","toDate":"logs","toTime":"logs","logSearch":"logs","sort":"logs","direction":"logs","allLogs":"logs","inverseLogs":"logs","noneLogs":"logs","deleteLogs":"logs","purgeLogs":"logs","addRule":"routing","resetRules":"routing","recipient":"regex-preview","preview":"regex-preview","domainSamples":"regex-preview","examples":"regex-preview","auto":"regex-preview","connect":"catalog","search":"catalog","find":"catalog","next":"catalog","export":"catalog","sender":"catalog","moreObs":"catalog","history":"catalog","moreHistory":"catalog","loadHistory":"catalog","repository":"repositories","kind":"repositories","lookup":"repositories","lookupSender":"repositories","retrieve":"repositories","lookupKind":"repositories","lookupValue":"repositories","loadRepositories":"repositories","lookupKey":"repositories","agreement-form":"security","token":"security","agreement":"license","agree-next":"license","legalAgree":"license","home":"paths","webroot":"paths","privateRoot":"paths","pipePath":"paths","phpCli":"paths","gpgPath":"paths","cfg":"paths","privateInstall":"paths","documentRoot":"paths","dbhost":"database","dbport":"database","dbname":"database","dbuser":"database","dbpass":"database","apiToken":"database","dsn":"database","level":"config-file","retention":"config-file","allowRecipients":"config-file","outerFrom":"config-file","noDelivery":"config-file","permFilter":"permissions","permSearch":"permissions","test_route":"validation","test_append":"validation"};
const script=document.currentScript, base=new URL('.',script.src);
const page=(script&&script.dataset.page)||'admin';
let dlg,frame,title,external,lastFocus;
const sectionByPage={admin:'dashboard',quick:'quick-add',tools:'bulk',catalog:'catalog',diagnostic:'troubleshooting',installer:'wizard',preview:'wizard'};
const stepTopics=['welcome','license','requirements','paths','backup','database','schema-build','config-file','permissions','imap-security','routing','validation','cpanel','rollback','rollback'];
function step(){let current=document.querySelector('#steps [aria-current="step"]');return current?stepTopics[Number(current.dataset.step)]:'wizard';}
function init(){
 if(document.getElementById('sr-help-dialog'))return;
 dlg=document.createElement('dialog');dlg.id='sr-help-dialog';dlg.className='sr-help-dialog';dlg.setAttribute('aria-labelledby','sr-help-title');
 const bar=document.createElement('div');bar.className='sr-help-bar';
 title=document.createElement('strong');title.id='sr-help-title';bar.append(title);
 external=document.createElement('a');external.target='_blank';external.rel='noopener';external.textContent='Open full guide ↗';bar.append(external);
 const close=document.createElement('button');close.type='button';close.textContent='Close ×';close.addEventListener('click',()=>dlg.close());bar.append(close);
 frame=document.createElement('iframe');frame.title='SafeRoute Mail documentation';frame.setAttribute('loading','eager');frame.referrerPolicy='no-referrer';
 dlg.append(bar,frame);document.body.append(dlg);
 dlg.addEventListener('click',e=>{if(e.target===dlg)dlg.close()});
 dlg.addEventListener('close',()=>{frame.removeAttribute('src');if(lastFocus&&lastFocus.isConnected)lastFocus.focus()});
}
function open(key,button){if(!Object.hasOwn(topics,key))return;init();lastFocus=button;const rec=topics[key],url=new URL(rec.file+'#'+key,base);
 if(url.origin!==base.origin)return;title.textContent=rec.title;external.href=url.href;frame.src=url.href;if(!dlg.open)dlg.showModal();
}
// Shared table help belongs to stable column headers, so adding or redrawing rows
// never multiplies the number of controls. One icon per distinct help topic.
const tableTopics={
 admin:{rules:[null,'routing',null,'regex',null,'mailbox','failover'],logRows:[]},
 tools:{routeRows:['routing','regex',null,'mailbox'],candidateRows:['repositories'],keyGroups:['signatures'],outcomes:['bulk'],reprocessResults:['reprocess']},
 catalog:{rows:['catalog'],observations:['catalog'],groups:['signatures']}
};
const helpButtons=new WeakMap();
function removeHelp(target){
 const b=helpButtons.get(target);if(b){b.remove();helpButtons.delete(target);}
}
function buttonFor(target,key){
 if(!target||!Object.hasOwn(topics,key))return;
 const previous=helpButtons.get(target);
 if(previous?.isConnected&&previous.dataset.topic===key)return;
 removeHelp(target);
 const b=document.createElement('button');b.type='button';b.className='sr-help-icon';b.dataset.topic=key;b.textContent='?';
 b.title='Help: '+topics[key].title;b.setAttribute('aria-label',b.title);b.addEventListener('click',e=>{e.preventDefault();e.stopPropagation();open(key,b)});
 if(target.matches('h2,h3,th'))target.append(b);
 else{const label=target.closest('label');(label||target).insertAdjacentElement('afterend',b);}
 helpButtons.set(target,b);
}
function sharedTableHelp(){
 for(const [id,keys] of Object.entries(tableTopics[page]||{})){
  const body=document.getElementById(id);const table=body?.closest('table');
  if(!table)continue;
  const headers=table.querySelectorAll('thead tr:first-child th');
  keys.forEach((key,index)=>{if(key&&headers[index])buttonFor(headers[index],key);});
 }
}
function attach(){
 sharedTableHelp();
 const elements=[...document.querySelectorAll('input:not([type=hidden]),select,textarea,button[data-action],button[id], [data-help], h2')];
 // Reserve heading help first; if the same article explains several controls in
 // an admin section, expose it only once in that section.
 if(page==='admin')elements.sort((a,b)=>Number(b.matches('h2,h3'))-Number(a.matches('h2,h3')));
 const usedBySection=new Map();
 for(const el of elements){
  if(el.closest('#sr-help-dialog')||el.classList.contains('sr-help-icon'))continue;
  const repeatedBody=el.closest('tbody');
  if(repeatedBody&&Object.hasOwn(tableTopics[page]||{},repeatedBody.id)){removeHelp(el);continue;}
  if(page==='admin'&&el.closest('#flags')){removeHelp(el);continue;}
  let key=el.dataset.help||null, identifier=el.id||el.dataset.field||el.dataset.check||el.name||'';
  if(!key&&page==='diagnostic')key=({token:'security',mailbox_id:'mailbox',recipient:'regex-preview',fingerprint:'keys',public_key:'keys',action:'validation'})[identifier]||'troubleshooting';
  if(!key&&['trust','warning','ca','pins','minTLS','tls','tlsPolicy'].includes(identifier))key='tls';
  if(!key&&page==='catalog'&&identifier==='mailbox')key='catalog';
  if(!key&&page==='tools'&&identifier==='mailbox')key='bulk';
  if(!key&&page==='admin'&&identifier==='auth')key='imap-security';
  if(!key&&page==='admin'&&identifier==='mailbox')key='mailbox';
  if(!key&&el.dataset.priority!==undefined)key='routing';
  if(!key&&el.dataset.flag!==undefined)key='presentation';
  if(!key&&['regex','comparison','pattern'].includes(el.dataset.field))key='regex';
  if(!key&&el.dataset.field==='priority')key='routing';
  if(!key&&page==='admin'&&el.dataset.field==='destination')key='mailbox';
  if(!key&&['allow_unencrypted_fallback','fallback'].includes(el.dataset.field))key='failover';
  if(!key&&el.dataset.field)key=ids[identifier]||(page==='preview'?step():null);
  if(!key&&el.dataset.check)key=ids[identifier]||(page==='preview'?step():'presentation');
  if(!key&&page==='quick')key=null;
  else if(!key)key=ids[identifier];
  if(!key&&el.matches('input,select,textarea')&&el.closest('table'))key=page==='tools'?'regex-preview':page==='admin'?'routing':sectionByPage[page];
  if(!key&&el.matches('input,select,textarea')&&page==='admin')key=el.closest('#logs')?'logs':el.closest('#security')?'imap-security':el.closest('#encryption')?'presentation':'dashboard';
  if(!key&&page!=='quick'&&el.tagName==='H2')key=page==='preview'?step():sectionByPage[page];
  if(!key&&el.matches('button[data-action]')&&page==='preview')key=step();
  if(!key||!Object.hasOwn(topics,key)){removeHelp(el);continue;}
  const scope=page==='admin'?el.closest('.kpi,.section,section.card,dialog,.footer,header'):null;
  if(scope){
   if(scope.matches('header,.footer')&&key==='dashboard'){removeHelp(el);continue;}
   let used=usedBySection.get(scope);if(!used){used=new Set();usedBySection.set(scope,used);}
   // Header topics already cover the recurring priority and routing controls.
   if(scope.querySelector('#rules')&&key==='routing'){removeHelp(el);continue;}
   if(used.has(key)){removeHelp(el);continue;}
   used.add(key);
  }
  buttonFor(el,key);
 }
 if(!document.querySelector('.sr-help-home')){
 const b=document.createElement('button');b.type='button';b.className='sr-help-home';b.textContent='?  Guide';b.title='Open documentation';b.addEventListener('click',()=>open(page==='preview'?step():sectionByPage[page],b));
 if(page==='admin'&&document.querySelector('header .row')){b.classList.add('sr-help-home-inline');document.querySelector('header .row').append(b);}else document.body.append(b);
 }
}
function start(){attach();let pending=false;new MutationObserver(()=>{if(pending)return;pending=true;queueMicrotask(()=>{pending=false;attach()})}).observe(document.body,{subtree:true,childList:true});}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',start,{once:true});else start();
})();
