// These modules are fetched only from the protected local CGI.
import PostalMime from './tools.cgi?action=postal-mime.js';
import DOMPurify from './tools.cgi?action=purify';

const limit = 10 * 1024 * 1024;
export async function inspectMail(raw) {
    if (!raw.length || raw.length > limit) throw Error('MIME_SIZE_LIMIT');
    try {
        return await new PostalMime({maxNestingDepth: 16, maxHeadersSize: 262144}).parse(raw);
    } catch {
        throw Error('POSTAL_MIME_PARSE_FAILED');
    }
}

export function displayMail(email, target) {
    if (!DOMPurify.isSupported) throw Error('PREVIEW_UNAVAILABLE');
    // No external resources, links, form controls, CSS or message-provided attributes.
    const fragment = DOMPurify.sanitize(email.html || '', {
        RETURN_DOM_FRAGMENT: true,
        ALLOWED_TAGS: ['p','br','b','strong','em','i','u','ul','ol','li','pre','code',
                       'blockquote','div','span','table','tr','td','tbody','th','thead'],
        ALLOWED_ATTR: [], ALLOW_DATA_ATTR: false, ALLOW_ARIA_ATTR: false
    });
    const title = document.createElement('h3');
    title.textContent = email.subject || '(No subject)';
    const body = document.createElement('div');
    if (email.html) body.append(fragment);
    else body.textContent = email.text || '(No readable body)';
    const list = document.createElement('ul');
    for (const file of email.attachments) {
        const row = document.createElement('li');
        row.textContent = (file.filename || 'Attachment') + ' · ' + file.mimeType;
        list.append(row);
    }
    target.replaceChildren(title,body,list);
}

// Serialize new messages only. A reconstructed MIME tree can change signed bytes.
export function makeReport(lines, sample=false) {
    if (!globalThis.MimeText?.createMimeMessage) throw Error('MIMETEXT_UNAVAILABLE');
    const msg = globalThis.MimeText.createMimeMessage();
    msg.setSender('saferoute@example.invalid');
    msg.setRecipient('administrator@example.invalid');
    msg.setSubject(sample?'SafeRoute sample':'SafeRoute conversion summary');
    msg.addMessage({contentType:'text/plain', data:lines.join('\r\n')});
    if(sample) msg.addMessage({contentType:'text/html',data:'<p>Local <strong>sample</strong> message.</p>'});
    return msg.asRaw();
}

export function bindInspector() {
    const el = id => document.getElementById(id);
    const target = el('mailPreview');
    let generation=0;
    const reset=()=>{
        generation++;
        target.replaceChildren();
        el('mailFile').value='';
        el('mailResult').textContent='';
    };
    async function preview(file) {
        reset();
        const token=generation;
        try {
            if(file && file.size>limit) throw Error('MIME_SIZE_LIMIT');
            const raw=file?new Uint8Array(await file.arrayBuffer()):
                new TextEncoder().encode(makeReport(['Local sample message.'],true));
            const mail=await inspectMail(raw);
            if(token!==generation)return;
            displayMail(mail,target);
            el('mailResult').textContent=file?'Local preview · signatures have not been checked.':
                'Sample generated, parsed and sanitized locally.';
        } catch {
            if(token===generation)el('mailResult').textContent='Preview unavailable. Check the file size, MIME structure and installation.';
        }
    }
    el('mailFile').onchange=event=>{const f=event.target.files[0];if(f)preview(f);};
    el('mailTest').onclick=()=>preview();
    el('mailClear').onclick=reset;
    window.addEventListener('pagehide',reset);
    el('mailReport').onclick=()=>{
        const url=URL.createObjectURL(new Blob([makeReport([el('jobStatus').textContent])],{type:'message/rfc822'}));
        const a=document.createElement('a');
        a.href=url;a.download='SafeRoute-summary.eml';a.click();
        setTimeout(()=>URL.revokeObjectURL(url),30000);
    };
}
