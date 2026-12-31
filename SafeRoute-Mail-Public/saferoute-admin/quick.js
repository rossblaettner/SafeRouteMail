'use strict';
const $ = id => document.getElementById(id);
const live = document.documentElement.dataset.live === '1';
const option = (name, value=name) => new Option(name,value);
const compare = (a,b) => a.toLowerCase().localeCompare(b.toLowerCase(),'en');
const validLocal = s => s.length<=64 && /^(?!-)[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/i.test(s);
const exact = address => '^'+address.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+'$';
const now = () => new Date().toISOString();
const day = stamp => {
  const d=new Date(stamp.includes('T')?stamp:stamp.replace(' ','T')+'Z');
  return ['Jan.','Feb.','Mar.','Apr.','May','Jun.','Jul.','Aug.','Sep.','Oct.','Nov.','Dec.'][d.getUTCMonth()]+' '+d.getUTCDate()+', '+d.getUTCFullYear();
};
const displayScope = () => $('domain').value || '(All Domains)';
const exportHeaders=['address','@','domain','mailbox','status','updated_utc','created_utc','processed','rejected_while_disabled','routed_by_other_pattern','matched_pattern','matched_priority'];
const templateHeaders=exportHeaders.slice(0,4);
function csvData(rows){
  // An apostrophe forces spreadsheet formula-shaped cells to text. Import can reverse it for address fields.
  return '\ufeff'+rows.map(row=>row.map(x=>{
    let s=String(x??''); if (/^(?:[\t\r\n]|\s*[=+@\-])/.test(s)&&s!=='@') s="'"+s;
    return '"'+s.replaceAll('"','""')+'"';
  }).join(',')).join('\r\n')+'\r\n';
}
function csvRows(text){
  const rows=[]; let row=[],v='',quoted=false,ended=false;
  text=text.replace(/^\uFEFF/,'');
  function field(){row.push(v);v='';ended=false}
  function line(){field();if(row.some(Boolean))rows.push(row);row=[]}
  for(let i=0;i<text.length;i++){
    const c=text[i];
    if(quoted){ if(c!=='"')v+=c; else if(text[i+1]==='"'){v+='"';i++} else {quoted=false;ended=true} }
    else if(c===',')field();
    else if(c==='\r'||c==='\n'){if(c==='\r'&&text[i+1]==='\n')i++;line()}
    else if(c==='"'&&!v&&!ended)quoted=true;
    else if(ended||c==='"')throw Error('Malformed CSV quoting.');
    else v+=c;
  }
  if(quoted)throw Error('The CSV ends inside a quoted field.');
  line();return rows;
}
const blobUrls=new Map();
function downloadLink(link,name,rows){
  if(blobUrls.has(link))URL.revokeObjectURL(blobUrls.get(link));
  const url=URL.createObjectURL(new Blob([csvData(rows)],{type:'text/csv;charset=utf-8'}));
  blobUrls.set(link,url);link.href=url;link.download=name;
}
function download(name,rows){const a=document.createElement('a');downloadLink(a,name,rows);a.click();setTimeout(()=>{URL.revokeObjectURL(a.href);blobUrls.delete(a)},30000)}
/*__DEMO__*/
async function api(action,p={}){
  if(!live)return demo(action,p);
  const res=await fetch('quick.cgi?action='+encodeURIComponent(action),{
    method:'POST',credentials:'same-origin',cache:'no-store',
    headers:{'Content-Type':'application/json','X-SafeRoute-Quick':'1'},body:JSON.stringify(p)
  });
  let body;try{body=await res.json()}catch{throw Error('The admin session or server is unavailable. Open Quick Add again.')}
  if(!res.ok)throw Error(body.error||'Unable to complete the request.');
  return body;
}
let inventory, matches=[], addedId=null, detail=null, searchVersion=0, timer, saving=false, loading=false, importBusy=false, importScope=null, statusBusy=false;
function lockView(id){$(id).showModal()}
const closing=new WeakSet();
function dismiss(box){
  if(!box.open||closing.has(box)||(box.id==='detail'&&statusBusy))return;
  closing.add(box);box.classList.add('leaving');
  setTimeout(()=>{box.close();box.classList.remove('leaving');closing.delete(box)},140);
}
document.querySelectorAll('dialog').forEach(box=>{
  box.addEventListener('cancel',e=>e.preventDefault());
  box.querySelectorAll('[data-close]').forEach(b=>b.onclick=()=>dismiss(box));
});
function showError(e){$('feedback').textContent=e.message}
function linkButton(label,fn,cls='link'){
  const a=document.createElement('a');a.className=cls;a.href='#';a.textContent=label;
  a.onclick=e=>{e.preventDefault();fn()};return a;
}
function addrLink(r){const a=linkButton(r.local+'@',()=>openDetail(r.id));a.title=r.local+'@'+r.domain;return a}
function suffix(r){return !r.active?' (deactivated)':r.id===addedId?' (added and active)':' (active)'}
function drawHints(){
  const h=$('hints');h.replaceChildren();
  if(!matches.length){h.textContent=!$('domain').value?'Select a domain to look up addresses.':!$('local').value?'Type an address name to look for matches.':loading?'Looking up addresses…':'No matching addresses.';return}
  if(matches.length===1){h.append(addrLink(matches[0]),suffix(matches[0]));h.style.whiteSpace='normal';h.style.overflowWrap='anywhere';return}
  h.style.whiteSpace='nowrap';
  const more=linkButton('',()=>{const list=$('moreList');list.replaceChildren();unseen.forEach(r=>list.append(addrLink(r)));lockView('overflow')},'link extra');
  let unseen=[];
  // Measure actual rendered links in the available width, including the overflow control.
  for(let n=0;n<matches.length;n++){
    if(n)h.append(', ');
    const a=addrLink(matches[n]);h.append(a);
    const tail=document.createTextNode(' ');if(n<matches.length-1){more.textContent='...(and '+(matches.length-n-1)+' more).';h.append(tail,more)}
    if(h.scrollWidth>h.clientWidth){more.remove();tail.remove();a.remove();if(n)h.lastChild.remove();unseen=matches.slice(n).sort((a,b)=>compare(a.local,b.local));more.textContent='...(and '+unseen.length+' more).';more.title=unseen.map(r=>r.local+'@').join('\n');h.append(' ',more);break}
    more.remove();tail.remove();
  }
}
new ResizeObserver(drawHints).observe($('hintLabel').parentElement);
function pathView(){
  const domain=$('domain').value, local=$('local').value.trim(), ext=$('extension').value||'';
  const address=local&&domain?local+ext+'@'+domain:'—';
  $('from').textContent=address;$('to').textContent=$('mailbox').value||'—';
  const existing=matches.some(r=>(r.local+'@'+r.domain).toLowerCase()===address.toLowerCase());
  $('saveAddress').disabled=loading||saving||!domain||!$('mailbox').value||!validLocal(local+ext)||address.length>254||existing;
}
function setDomain(){
  const d=$('domain').value,boxes=inventory.domains[d]||[];
  $('mailbox').replaceChildren(...(boxes.length?boxes.map(b=>option(b)):[option(d?'(None)':'—','')]));
  $('mailbox').disabled=!d||!boxes.length;$('local').disabled=!d;
  $('addMailbox').hidden=!d||boxes.length>0;
  $('scope').textContent=d?'Import or export rules for '+d+'.':'Import or export fully qualified addresses across all domains.';
  $('local').value='';$('feedback').textContent='';inputChange();
}
function inputChange(){
  clearTimeout(timer);const seq=++searchVersion;
  matches=[];addedId=null;
  const local=$('local').value.trim(),domain=$('domain').value;
  $('extension').replaceChildren(option('(no extension)',''));$('extension').disabled=true;
  $('feedback').textContent='';loading=!!(local&&domain);drawHints();pathView();
  if(loading)timer=setTimeout(async()=>{
    try{
      const r=await api('search',{domain,local});if(seq!==searchVersion)return;
      matches=r.matches;for(const ext of r.extensions)$('extension').add(option(ext));
      $('extension').disabled=!r.extensions.length;
      if(validLocal(local)&&!r.extensions.length)$('feedback').textContent='No unused extension is available under the configured patterns. You can save an exact address without one.';
    }catch(e){if(seq===searchVersion)showError(e)}
    finally{if(seq===searchVersion){loading=false;drawHints();pathView()}}
  },130);
}
function reflect(record,justAdded=false){
  const r={...record,id:Number(record.id)};
  if(justAdded){matches=[r];addedId=r.id}
  else{matches=matches.map(x=>x.id===r.id?r:x);if(addedId===r.id)addedId=null}
  drawHints();pathView();
}
$('domain').onchange=setDomain;$('local').oninput=inputChange;$('extension').onchange=pathView;$('mailbox').onchange=pathView;
$('addForm').onsubmit=async e=>{
  e.preventDefault();if($('saveAddress').disabled)return;
  const seq=searchVersion;saving=true;pathView();
  try{
    const r=await api('create',{domain:$('domain').value,local:$('local').value.trim(),extension:$('extension').value,mailbox:$('mailbox').value});
    if(seq===searchVersion){reflect(r,true);$('feedback').textContent='Forwarding address saved.'}
  }catch(e){showError(e)}finally{saving=false;pathView()}
};
function stateText(){
  const changed=$('enabled').checked!==detail.active;
  $('stateLabel').textContent=changed?($('enabled').checked?'Save to activate.':'Save to deactivate.'):(detail.active?'Active since: ':'Deactivated since: ')+(detail.since?day(detail.since):'date unavailable');
  $('saveStatus').disabled=!changed;
  $('stateLabel').classList.toggle('state-changed',changed);
  $('enabled').title=detail.active&&detail.expires_at?'Scheduled expiration: '+detail.expires_at+' UTC':'';
}
async function openDetail(id){
  const seq=searchVersion;
  try{const r=await api('detail',{id});if(seq!==searchVersion)return;detail=r;
    if($('overflow').open)$('overflow').close();
    $('detailError').textContent='';$('addressTitle').textContent=r.local+'@'+r.domain;
    $('retained').textContent='Recorded routed messages · last '+inventory.days+' '+(inventory.days===1?'day':'days');
    $('count').textContent=Number(r.count).toLocaleString('en-US');
    $('dates').textContent=r.count?(day(r.first)===day(r.last)?day(r.first)+', only':day(r.first)+' - '+day(r.last)):'No matched routing for '+inventory.days+' '+(inventory.days===1?'day':'days');
    $('enabled').checked=r.active;stateText();if(!$('detail').open)lockView('detail');
  }catch(e){showError(e)}
}
$('enabled').onchange=stateText;
$('saveStatus').onclick=async()=>{
  const draft=$('enabled').checked,seq=searchVersion;statusBusy=true;$('saveStatus').disabled=true;$('enabled').disabled=true;
  $('detail').querySelectorAll('[data-close]').forEach(b=>b.disabled=true);
  try{const r=await api('toggle',{id:detail.id,active:draft,revision:detail.revision});
    if(seq===searchVersion){reflect(r);$('feedback').textContent='Forwarding status saved.'}statusBusy=false;dismiss($('detail'))
  }catch(e){$('detailError').textContent=e.message;stateText()}finally{statusBusy=false;$('enabled').disabled=false;$('detail').querySelectorAll('[data-close]').forEach(b=>b.disabled=false)}
};
$('export').onclick=async()=>{try{
  const d=$('domain').value;
  if(live){location.assign('quick.cgi?action=export&domain='+encodeURIComponent(d));return}
  download('forwarders-'+(d||'all-domains')+'.csv',[exportHeaders,...await api('export',{domain:d})]);
}catch(e){showError(e)}};
$('import').onclick=()=>{
  if(!importBusy&&importScope!==$('domain').value){importScope=$('domain').value;$('importTitle').textContent='Import for '+displayScope();$('importResult').textContent='';$('report').hidden=true;$('file').value=''}
  lockView('importBox');
};
downloadLink($('template'),'forwarder-template.csv',[templateHeaders]);
$('browse').onclick=()=>$('file').click();
async function readFile(f){
  if(importBusy||!f)return;
  const d=importScope;importBusy=true;$('browse').disabled=true;$('report').hidden=true;
  try{
    if(f.size>2*1024*1024)throw Error('Choose a CSV no larger than 2 MiB.');
    const [head,...rows]=csvRows(await f.text());
    const indices=templateHeaders.map(h=>head?.indexOf(h)??-1);if(indices.includes(-1)||new Set(head).size!==head.length)throw Error('The file needs the four unique template column names.');
    let added=0,activated=0,errors=0;const report=[['row',...templateHeaders,'outcome','error']];
    const data=rows.map(row=>indices.map(i=>(row[i]??'').trim()));
    let interrupted=false;
    for(let i=0;i<data.length;i+=50){
      $('importResult').textContent='Processing rows '+(i+1)+'–'+Math.min(i+50,data.length)+' of '+data.length+'…';
      const slice=data.slice(i,i+50);
      const outcomes=slice.map(row=>row.some((v,j)=>v.length>[65,1,253,254][j])?{outcome:'error',error:'Invalid field length.'}:null);
      const valid=slice.filter((_,j)=>!outcomes[j]);
      if(valid.length){
        let results;
        if(interrupted)results=valid.map(()=>({outcome:'not_attempted',error:'Previous batch interrupted.'}));
        else try{results=await api('import',{domain:d,rows:valid});if(results.length!==valid.length)throw Error('Incomplete batch response.')}
        catch(e){interrupted=true;results=valid.map(()=>({outcome:'unknown',error:'Batch response unavailable; check database before retrying.'}))}
        let j=0;outcomes.forEach((r,k)=>{if(!r)outcomes[k]=results[j++]});
      }
      outcomes.forEach((r,j)=>{added+=Number(r.outcome==='added');activated+=Number(r.outcome==='activated');errors+=Number(!!r.error);report.push([i+j+2,...slice[j],r.outcome,r.error])});
    }
    downloadLink($('report'),'forwarder-import-report.csv',report);$('report').textContent=added+' added, '+activated+' activated';$('report').hidden=false;
    $('importResult').textContent=rows.length+' rows reviewed · '+errors+' '+(errors===1?'error':'errors')+'.'+(interrupted?' Some outcomes require verification.':'');inputChange();
  }catch(e){$('importResult').textContent=e.message+' Completed batches remain saved.'}finally{importBusy=false;$('browse').disabled=false;$('file').value=''}
}
$('file').onchange=()=>readFile($('file').files[0]);
const drop=$('drop');drop.ondragover=e=>{e.preventDefault();drop.classList.add('over')};drop.ondragleave=()=>drop.classList.remove('over');
drop.ondrop=e=>{e.preventDefault();drop.classList.remove('over');readFile(e.dataTransfer.files[0])};
$('signinForm').onsubmit=e=>{e.preventDefault();dismiss($('signin'))};$('loginPreview').onclick=()=>lockView('signin');
async function init(){
  if(live){$('mode').textContent='Admin workspace';$('loginPreview').hidden=true}
  else document.querySelectorAll('[data-advanced]').forEach(a=>a.onclick=e=>{e.preventDefault();lockView('advancedBox')});
  $('saveAddress').disabled=true;
  try{inventory=await api('inventory');const domains=Object.keys(inventory.domains).sort(compare);
    $('domain').replaceChildren(option('(All Domains)',''),...domains.map(d=>option(d)));
    if(!domains.length){const none=option('(None)','');none.disabled=true;$('domain').add(none)}
    $('addDomain').hidden=!!domains.length;
    if(!live)$('domain').value='inspiredbyross.com';setDomain();
    if(!live){$('local').value='order';inputChange()}
  }catch(e){showError(e);document.querySelectorAll('#addForm input,#addForm select,#import,#export').forEach(x=>x.disabled=true)}
}
init();
