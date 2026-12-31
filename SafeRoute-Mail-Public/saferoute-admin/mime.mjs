// Deliberately supports the forwarder's own two PGP/MIME formats, not arbitrary encrypted mail.
// Byte strings avoid TextDecoder's Windows-1252 mapping of bytes >= 0x80.
export function byteString(bytes){let s='';for(let i=0;i<bytes.length;i+=8192)s+=String.fromCharCode(...bytes.subarray(i,i+8192));return s;}
export function bytes(s){return Uint8Array.from(s,c=>c.charCodeAt(0));}
export function from64(s){return bytes(atob(s.replace(/[\r\n\t ]/g,'')));}
export function to64(b){return btoa(byteString(b));}
export function splitMime(s){const m=/\r?\n\r?\n/.exec(s);if(!m||m.index>262144)throw Error('MIME_HEADER_INVALID');let head=s.slice(0,m.index),body=s.slice(m.index+m[0].length);let fields=new Map();let last=null;for(const line of head.split(/\r?\n/)){if(line.length>998||/[\x00-\x08\x0a-\x1f\x7f]/.test(line))throw Error('MIME_HEADER_INVALID');if(/^[ \t]/.test(line)){if(!last)throw Error('MIME_HEADER_INVALID');let a=fields.get(last);a[a.length-1]+='\r\n'+line;}else{let k=/^([!-9;-~]+):/.exec(line);if(!k)throw Error('MIME_HEADER_INVALID');last=k[1].toLowerCase();if(!fields.has(last))fields.set(last,[]);fields.get(last).push(line);}}return {fields,body};}
function single(h,k){let a=h.get(k)||[];if(a.length>1)throw Error('DUPLICATE_MIME_HEADER');return a[0]||'';}
export function field(h,k){return single(h,k).replace(/^[^:]+:[ \t]*/,'').replace(/\r\n[ \t]+/g,' ');}
function armor(s){const a=s.trim();if(!/^-----BEGIN PGP MESSAGE-----\r?\n[\s\S]+\r?\n-----END PGP MESSAGE-----$/.test(a)||a.indexOf('-----BEGIN PGP MESSAGE-----',10)>=0)throw Error('PGP_ARMOR_INVALID');return a;}
export function extractEncrypted(raw){const {fields:h,body}=splitMime(byteString(raw));let ct=field(h,'content-type');if(/^application\/octet-stream\b/i.test(ct)&&/\bname="original\.eml\.asc"/i.test(ct)){if(!/^7bit$/i.test(field(h,'content-transfer-encoding')))throw Error('PGP_ENCODING_UNSUPPORTED');return {armor:armor(body),outer:h,format:'encrypted_eml'};}
 if(!/^multipart\/encrypted\b/i.test(ct)||!/\bprotocol\s*=\s*"?application\/pgp-encrypted"?/i.test(ct))throw Error('PGP_FORMAT_UNSUPPORTED');const b=/\bboundary\s*=\s*(?:"([^"\r\n]+)"|([^\s;]+))/i.exec(ct);if(!b)throw Error('PGP_BOUNDARY_MISSING');const boundary=b[1]||b[2];if(boundary.length>70||/[\x00-\x20\x7f-\xff]/.test(boundary))throw Error('PGP_BOUNDARY_INVALID');
 const lines=body.split(/\r?\n/);let parts=[],current=null,closed=false;for(const line of lines){if(line==='--'+boundary||line==='--'+boundary+'--'){if(closed)throw Error('PGP_BOUNDARY_INVALID');if(current!==null)parts.push(current.join('\r\n'));if(line.endsWith('--')&&line==='--'+boundary+'--'){closed=true;current=null;}else current=[];}else if(current!==null)current.push(line);}
 if(!closed||parts.length!==2)throw Error('PGP_PART_COUNT_INVALID');let v=splitMime(parts[0]),p=splitMime(parts[1]);if(!/^application\/pgp-encrypted\b/i.test(field(v.fields,'content-type'))||v.body.trim()!=='Version: 1'||!/^application\/octet-stream\b/i.test(field(p.fields,'content-type'))||!/^7bit$/i.test(field(p.fields,'content-transfer-encoding')))throw Error('PGP_PART_FORMAT_UNSUPPORTED');return {armor:armor(p.body),outer:h,format:'pgp_mime'};}
export function restoreMime(extracted,plaintext){if(extracted.format==='encrypted_eml'){splitMime(byteString(plaintext));return {raw:plaintext,restoration:'original EML'};}
 const entity=splitMime(byteString(plaintext)),ct=field(entity.fields,'content-type'),cd=field(entity.fields,'content-disposition');
 if(/^application\/octet-stream\b/i.test(ct)&&/\bname="original\.eml"/i.test(ct)&&/^attachment;\s*filename="original\.eml"$/i.test(cd)&&/^base64$/i.test(field(entity.fields,'content-transfer-encoding'))){let raw=from64(entity.body);splitMime(byteString(raw));return {raw,restoration:'original EML'};}
 // Native encrypted MIME preserved only Content-* headers. Hidden original headers cannot be recovered.
 for(const k of entity.fields.keys())if(!k.startsWith('content-'))throw Error('PGP_NATIVE_ENTITY_UNSUPPORTED');
 if(!ct)throw Error('PGP_NATIVE_CONTENT_TYPE_MISSING');
 const outer=[];for(const k of ['from','to','cc','reply-to','date','subject','message-id']){let x=single(extracted.outer,k);if(x)outer.push(x);}outer.push('MIME-Version: 1.0');
 // Outer headers are not authenticated by decryption; carry the received outer presentation, not invented originals.
 const raw=bytes(outer.join('\r\n')+'\r\n'+byteString(plaintext));splitMime(byteString(raw));return {raw,restoration:'native MIME + outer headers'};
}
