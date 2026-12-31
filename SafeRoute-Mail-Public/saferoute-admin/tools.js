import { from64, to64 } from './tools.cgi?action=mime';
import { convertMessage, recoverRoutedOriginal } from './tools.cgi?action=engine';
const $ = (id) => document.getElementById(id),
  on = (id, event, fn) => $(id).addEventListener(event, fn),
  text = (id, s) => ($(id).textContent = s);

let signerLoading = false,
  discoveryComplete = false,
  repositoryBusy = false;
let inventory = null,
  rules = [],
  pgp = null,
  privateInput = null,
  privateKeys = [],
  verificationKeys = [],
  retryPlan = null,
  blockedRows = [],
  snapshot = null,
  scanPlan = null,
  running = false,
  paused = false,
  stopRequested = false,
  scanning = false,
  previewSerial = 0,
  previewDelay = null;
const delay = (ms) => new Promise((r) => setTimeout(r, ms));
function errorCode(e) {
  return /^[A-Z0-9_]{3,100}$/.test(e?.message || '') ? e.message : 'LOCAL_OR_NETWORK_FAILURE';
}
function auth() {
  let a = $('auth').value;
  if (!/^[0-9a-fA-F]{64}$/.test(a)) throw Error('ADMIN_AUTH_REQUIRED');
  return a;
}
async function api(action, body = {}) {
  let token = auth(),
    r;
  try {
    r = await fetch('tools.cgi?action=' + encodeURIComponent(action), {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json', 'X-SF-Admin': '1' },
      body: JSON.stringify({ ...body, auth: token }),
    });
  } catch (e) {
    throw Error('NETWORK_OUTCOME_UNKNOWN');
  }
  let j;
  try {
    j = await r.json();
  } catch (e) {
    throw Error('RESPONSE_OUTCOME_UNKNOWN');
  }
  if (!r.ok || !j.ok) {
    let e = Error(j.error || 'REQUEST_FAILED');
    e.operation = j.operation;
    throw e;
  }
  return j.data;
}
async function get(action, params = {}) {
  let u = new URL('admin.cgi', location.href);
  u.searchParams.set('action', action);
  for (let [k, v] of Object.entries(params)) u.searchParams.set(k, v);
  let r = await fetch(u, { credentials: 'same-origin', cache: 'no-store' });
  let j = await r.json();
  if (!r.ok || !j.ok) throw Error(j.error || 'INVENTORY_FAILED');
  return j.data;
}
function option(value, label) {
  let o = document.createElement('option');
  o.value = value;
  o.textContent = label;
  return o;
}
function td(row, v) {
  let c = row.insertCell();
  if (v instanceof Node) c.append(v);
  else c.textContent = String(v ?? '');
  return c;
}
let historyCursor,
  historyVersion = 0;
function resetBulkHistory() {
  historyVersion++;
  historyCursor = undefined;
  $('bulkHistory').replaceChildren();
  $('bulkDownload').hidden = true;
  $('olderBulk').hidden = true;
  text('bulkExportStatus', '');
}
function rememberSession(id, kind) {
  resetBulkHistory();
  $('bulkHistory').append(option(id, kind + ' · ' + id));
  $('bulkDownload').hidden = false;
}
async function startBulk(kind, mailbox) {
  const ticket = await api('bulk_begin', { kind, mailbox });
  rememberSession(ticket.id, kind);
  return ticket;
}
async function loadBulkHistory(older) {
  if (!older) resetBulkHistory();
  const version = ++historyVersion;
  try {
    const page = await api('bulk_history', { mailbox: scope().mailbox, before: historyCursor });
    if (version !== historyVersion) return;
    for (const r of page.rows) {
      $('bulkHistory').append(
        option(r.session_id, r.started + ' UTC · ' + r.kind + ' · ' + r.session_id),
      );
      historyCursor = r.cursor_id;
    }
    $('olderBulk').hidden = !page.more;
    $('bulkDownload').hidden = !$('bulkHistory').value;
    text('bulkExportStatus', $('bulkHistory').value ? '' : 'No retained sessions for this mailbox.');
  } catch (e) {
    if (version === historyVersion) text('bulkExportStatus', errorCode(e));
  }
}
on('loadBulk', 'click', () => loadBulkHistory(false));
on('olderBulk', 'click', () => loadBulkHistory(true));
async function downloadBulkLog(event, id, status) {
  event.preventDefault();
  const mailbox = scope().mailbox;
  try {
    text(status, ' Preparing CSV…');
    const r = await fetch('tools.cgi?action=bulk_csv', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json', 'X-SF-Admin': '1' },
      body: JSON.stringify({ auth: auth(), mailbox, session_id: id }),
    });
    if (!r.ok || !r.headers.get('Content-Type')?.startsWith('text/csv'))
      throw Error(r.status === 404 ? 'NO_RETAINED_SESSION_EVENTS' : 'EXPORT_FAILED');
    const url = URL.createObjectURL(await r.blob()),
      a = document.createElement('a');
    a.href = url;
    a.download = 'SafeRoute-' + id + '.csv';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
    text(status, ' CSV ready.');
  } catch (e) {
    text(status, ' ' + errorCode(e));
  }
}
on('bulkDownload', 'click', (e) => downloadBulkLog(e, $('bulkHistory').value, 'bulkExportStatus'));
on('routeDownload', 'click', (e) =>
  downloadBulkLog(e, $('routeDownload').dataset.session, 'routeExportStatus'),
);

function current() {
  return inventory?.mailboxes.find((m) => m.id === Number($('mailbox').value));
}
function scope() {
  return {
    mailbox: Number($('mailbox').value),
    source: $('source').value,
    destination: $('destination').value,
    mode: $('mode').value,
  };
}
function setStats(id, items) {
  $(id).replaceChildren(
    ...items.map(([name, n]) => {
      let d = document.createElement('div');
      d.className = 'stat';
      let s = document.createElement('small');
      s.textContent = name;
      let b = document.createElement('b');
      b.textContent = n;
      d.append(s, b);
      return d;
    }),
  );
}
function outcome(uid, status, detail) {
  if (running) return sessionRow(uid, status, detail);
  let row = $('outcomes').insertRow();
  td(row, uid);
  td(row, status).className = status === 'Verified' ? 'ok' : status === 'Failed' ? 'danger' : '';
  td(row, detail);
}
function controls() {
  const busy = running || scanning || signerLoading || repositoryBusy;
  for (let id of [
    'auth',
    'mailbox',
    'source',
    'destination',
    'mode',
    'folders',
    'snapshot',
    'low',
    'high',
    'scan',
    'privFile',
    'privateKey',
    'unlock',
    'clearKey',
    'signerFile',
    'signerKeys',
    'loadSigners',
    'clearSigners',
    'scanAccount',
    'opportunistic',
    'autoLookup',
    'loadRepositories',
    'lookupKey',
    'loadHistory',
    'repository',
    'lookupKind',
    'lookupValue',
    'lookupSender',
  ])
    $(id).disabled = busy;
  $('start').disabled =
    busy || !scanPlan || !scanPlan.eligible.length || (scope().mode === 'decrypt' && !pgp);
  $('encryptChoice').disabled = busy;
  $('decryptChoice').disabled = busy;
  $('retryBlocked').disabled = busy || !retryPlan || !retryPlan.eligible.length || !pgp;
  $('reprocess').disabled = busy || !current() || !scope().source;
}
function invalidate(clearSnapshot = false) {
  scanPlan = null;
  retryPlan = null;
  blockedRows = [];
  $('keyGroups').replaceChildren();
  if (clearSnapshot) {
    snapshot = null;
    text('snapStatus', 'No snapshot');
  }
  text('scanStatus', 'Scan required for current selection.');
  controls();
}
function mailboxChanged() {
  resetBulkHistory();
  $('mailReport').disabled = true;
  discoveryComplete = false;
  $('opportunistic').checked = false;
  text('discoveryStatus', 'Account scan not completed.');
  clearKey();
  clearSigners();
  const m = current();
  $('source').replaceChildren(option(m?.folder || 'INBOX', m?.folder || 'INBOX'));
  $('folderList').replaceChildren(option(m?.folder || 'INBOX', m?.folder || 'INBOX'));
  invalidate(true);
}
async function initialize() {
  try {
    inventory = await get('inventory');
    $('mailbox').replaceChildren(
      ...inventory.mailboxes.map((m) => option(m.id, m.email + ' · ' + m.folder)),
    );
    if (!inventory.mailboxes.length) throw Error('NO_MAILBOXES');
    rules = inventory.routes.map((r) => ({ ...r }));
    const requested = new URLSearchParams(location.search).get('mailbox');
    if (inventory.mailboxes.some((m) => String(m.id) === requested)) $('mailbox').value = requested;
    mailboxChanged();
    renderRules();
    text('globalStatus', 'Live database inventory loaded. Select a mailbox and enter authorization.');
  } catch (e) {
    text('globalStatus', errorCode(e));
    $('mailbox').disabled = true;
  }
}
(async () => {
  try {
    if (!isSecureContext) throw Error('SECURE_CONTEXT_REQUIRED');
    pgp = await import('./tools.cgi?action=vendor');
    if (
      typeof pgp.readPrivateKeys !== 'function' ||
      typeof pgp.decryptKey !== 'function' ||
      typeof pgp.decrypt !== 'function'
    )
      throw Error('OPENPGP_LIBRARY_INVALID');
    text('libraryStatus', 'Local OpenPGP library loaded. No remote cryptographic service.');
  } catch (e) {
    pgp = null;
    text(
      'libraryStatus',
      'OpenPGP.js is not installed or failed to load. Decryption remains disabled; install the pinned local bundle.',
    );
  }
})();
function dropUnlocked() {
  for (const k of privateKeys)
    try {
      k.clearPrivateParams();
    } catch {}
  privateKeys = [];
}
function clearKey() {
  if (privateInput instanceof Uint8Array) privateInput.fill(0);
  privateInput = null;
  dropUnlocked();
  $('privateKey').value = '';
  $('privFile').value = '';
  $('derivedPublic').value = '';
  $('passphrase').value = '';
  $('privateKey').style.webkitTextSecurity = 'disc';
  text('keyStatus', 'No private key unlocked.');
  controls();
}
on('mailbox', 'change', mailboxChanged);
on('source', 'change', () => invalidate(true));
for (let id of ['destination', 'mode', 'low', 'high']) on(id, 'input', () => invalidate());
for (const mode of ['encrypt', 'decrypt']) {
  on(mode + 'Choice', 'click', () => {
    if (running || scanning) return;
    $('mode').value = mode;
    $('keyArea').hidden = mode === 'encrypt';
    for (const name of ['encrypt', 'decrypt'])
      $(name + 'Choice').setAttribute('aria-pressed', String(name === mode));
    invalidate();
  });
}
on('auth', 'input', () => schedulePreview());
on('folders', 'click', async () => {
  try {
    const r = await api('folders', { mailbox: scope().mailbox });
    const old = $('source').value;
    $('source').replaceChildren(...r.folders.map((f) => option(f.name, f.name)));
    $('folderList').replaceChildren(...r.folders.map((f) => option(f.name, f.name)));
    if (r.folders.some((f) => f.name === old)) $('source').value = old;
    invalidate(true);
    text(
      'folderStatus',
      r.folders.length + ' selectable folders · delimiter ' + (r.folders[0]?.delimiter ?? 'none'),
    );
  } catch (e) {
    text('folderStatus', errorCode(e));
  }
});
on('snapshot', 'click', async () => {
  try {
    snapshot = await api('snapshot', scope());
    const hi = Number(snapshot.uidnext) - 1;
    $('high').value = Math.max(1, hi);
    $('low').value = Math.max(1, hi - 499);
    text(
      'snapStatus',
      `UIDVALIDITY ${snapshot.uidvalidity} · UIDNEXT ${snapshot.uidnext} · ${snapshot.exists} messages`,
    );
    invalidate();
  } catch (e) {
    snapshot = null;
    text('snapStatus', errorCode(e));
    invalidate();
  }
});
on('privateKey', 'input', () => {
  if (privateInput instanceof Uint8Array) privateInput.fill(0);
  privateInput = $('privateKey').value;
  dropUnlocked();
  $('derivedPublic').value = '';
  text('keyStatus', 'Modified — validate and unlock again.');
  controls();
});
on('privFile', 'change', async () => {
  let f = $('privFile').files[0];
  if (!f) return;
  clearKey();
  if (f.size > 1048576) {
    text('keyStatus', 'Key file exceeds 1 MiB.');
    return;
  }
  let b = new Uint8Array(await f.arrayBuffer());
  let t = new TextDecoder().decode(b);
  if (t.includes('-----BEGIN PGP PRIVATE KEY BLOCK-----')) {
    $('privateKey').value = t;
    privateInput = t;
  } else {
    privateInput = b;
    $('privateKey').value = '[Binary private-key file — armored display after unlock]';
  }
  text('keyStatus', 'Key loaded locally — unlock required.');
  controls();
});
on('reveal', 'click', () => {
  $('privateKey').style.webkitTextSecurity =
    $('privateKey').style.webkitTextSecurity === 'none' ? 'disc' : 'none';
});
on('clearKey', 'click', clearKey);
on('unlock', 'click', () => {
  if (!pgp) {
    text('keyStatus', 'Install the local OpenPGP.js library first.');
    return;
  }
  if (!privateInput) {
    text('keyStatus', 'Load or paste a private key.');
    return;
  }
  $('passphrase').value = '';
  $('unprotected').checked = false;
  text('passStatus', '');
  $('passDialog').showModal();
});
on('cancelUnlock', 'click', () => {
  $('passphrase').value = '';
  $('passDialog').close();
});
on('passDialog', 'cancel', (e) => {
  if ($('confirmUnlock').disabled) {
    e.preventDefault();
    return;
  }
  $('passphrase').value = '';
});
on('confirmUnlock', 'click', async () => {
  const button = $('confirmUnlock');
  button.disabled = true;
  dropUnlocked();
  $('cancelUnlock').disabled = true;
  try {
    let keyList;
    if (typeof privateInput === 'string') {
      const blocks = privateInput.match(
        /-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*?-----END PGP PRIVATE KEY BLOCK-----/g,
      );
      if (!blocks?.length || blocks.length > 8) throw Error('PRIVATE_KEY_BLOCK_INVALID');
      keyList = [];
      for (let b of blocks) keyList.push(...(await pgp.readPrivateKeys({ armoredKeys: b })));
    } else keyList = await pgp.readPrivateKeys({ binaryKeys: privateInput });
    if (!keyList.length || keyList.length > 8) throw Error('PRIVATE_KEY_COUNT_INVALID');
    let unlocked = [];
    for (let k of keyList) {
      if (k.isDecrypted()) {
        if (!$('unprotected').checked) throw Error('UNPROTECTED_KEY_CONFIRMATION_REQUIRED');
      } else {
        k = await pgp.decryptKey({ privateKey: k, passphrase: $('passphrase').value });
      }
      if (!k.isDecrypted() || !(await k.getDecryptionKeys(undefined, null)).some((x) => x.isDecrypted()))
        throw Error('PRIVATE_KEY_UNLOCK_FAILED');
      unlocked.push(k);
    }
    privateKeys = unlocked;
    $('derivedPublic').value = unlocked.map((k) => k.toPublic().armor()).join('\n');
    if (typeof privateInput !== 'string')
      $('privateKey').value = keyList.map((k) => k.armor()).join('\n');
    text(
      'keyStatus',
      'Unlocked locally · ' +
        unlocked
          .map(
            (k) =>
              k.getFingerprint() +
              ' [key IDs: ' +
              k
                .getKeyIDs()
                .map((x) => x.toHex().toUpperCase())
                .join(', ') +
              ']',
          )
          .join('; ') +
        ' · each message still requires a matching decryption key.',
    );
    $('passDialog').close();
  } catch (e) {
    dropUnlocked();
    text(
      'passStatus',
      'Key not accepted. ' +
        (errorCode(e) === 'LOCAL_OR_NETWORK_FAILURE'
          ? 'Invalid key or incorrect passphrase.'
          : errorCode(e)),
    );
  } finally {
    $('passphrase').value = '';
    button.disabled = false;
    $('cancelUnlock').disabled = false;
    controls();
  }
});
function clearSigners() {
  verificationKeys = [];
  $('signerFile').value = '';
  $('signerKeys').value = '';
  text(
    'signerStatus',
    'No sender public keys loaded. Unknown signer keys require discovery or an explicitly enabled opportunistic policy.',
  );
}
on('clearSigners', 'click', clearSigners);
on('signerKeys', 'input', () => {
  verificationKeys = [];
  text('signerStatus', 'Changed — validate public keys before use.');
});
on('signerFile', 'change', () => {
  verificationKeys = [];
  text('signerStatus', 'Files selected — validate before use.');
});
on('loadSigners', 'click', async () => {
  if (!pgp) {
    text('signerStatus', 'Local OpenPGP library required.');
    return;
  }
  const button = $('loadSigners');
  signerLoading = true;
  controls();
  verificationKeys = [];
  try {
    let keys = [],
      files = [...$('signerFile').files],
      paste = $('signerKeys').value;
    if (files.length > 20 || paste.length > 1048576) throw Error('SIGNER_KEY_LIMIT');
    if (paste) {
      if (paste.includes('PRIVATE KEY BLOCK')) throw Error('PUBLIC_KEYS_ONLY');
      keys.push(...(await pgp.readKeys({ armoredKeys: paste })));
    }
    for (let f of files) {
      if (f.size > 1048576) throw Error('SIGNER_KEY_LIMIT');
      let b = new Uint8Array(await f.arrayBuffer()),
        s = new TextDecoder().decode(b);
      try {
        if (s.includes('PRIVATE KEY BLOCK')) throw Error('PUBLIC_KEYS_ONLY');
        keys.push(
          ...(await pgp.readKeys(
            s.includes('BEGIN PGP PUBLIC KEY BLOCK') ? { armoredKeys: s } : { binaryKeys: b },
          )),
        );
      } finally {
        b.fill(0);
      }
    }
    if (!keys.length || keys.length > 100 || keys.some((k) => k.isPrivate()))
      throw Error('PUBLIC_KEYS_ONLY');
    verificationKeys = [...new Map(keys.map((k) => [k.getFingerprint(), k])).values()];
    text(
      'signerStatus',
      verificationKeys.map((k) => k.getFingerprint()).join('\n') +
        '\nLoaded for cryptographic verification; identity trust is not implied.',
    );
  } catch (e) {
    verificationKeys = [];
    text('signerStatus', 'Not accepted: ' + errorCode(e));
  } finally {
    signerLoading = false;
    controls();
  }
});
const categoryInfo = {
  opportunistic: [
    'Missing signer — copied unverified',
    '#e3a333',
    'Plaintext copy stored only after an account scan and explicit permission. Retrieve the sender public key and reprocess the original.',
  ],
  invalid: [
    'Invalid signature',
    '#c13862',
    'Signature failed with a supplied sender public key. Reprocess only after checking the correct signer key and original integrity; another recipient private key will not repair a bad signature.',
  ],
  signer: [
    'Signer key needed',
    '#bd841a',
    'Load the sender public verification key for the displayed signing key ID and reprocess. A private key does not verify sender identity.',
  ],
  key: [
    'Private key needed',
    '#9465bb',
    'Load and unlock the historical recipient private key containing the listed encryption subkey ID, then reprocess.',
  ],
  unknown: [
    'Key or data uncertain',
    '#877154',
    'Hidden recipient, password-encrypted packet, or ambiguous key/data failure. Try an appropriate historical private key; failure is not proof of a missing key.',
  ],
  failed: [
    'Other failures',
    '#a62b37',
    'Inspect the outcome code. Original message retained; storage-uncertain outcomes must be reconciled before retry.',
  ],
};
function kindOfFailure(code) {
  if (['INVALID_SIGNATURE', 'SIGNATURE_FORMAT_INVALID'].includes(code)) return 'invalid';
  if (
    [
      'SIGNER_KEY_REQUIRED',
      'SIGNER_APPROVAL_REQUIRED',
      'SIGNER_KEY_AMBIGUOUS',
      'ADMIN_KNOWN_SIGNER_REQUIRES_VERIFICATION',
      'ADMIN_REPOSITORY_CONNECTION_FAILED',
      'ADMIN_REPOSITORY_HTTP_FAILED',
      'ADMIN_REPOSITORY_TIMEOUT',
      'ADMIN_REPOSITORIES_DISABLED',
    ].includes(code)
  )
    return 'signer';
  if (code === 'PRIVATE_KEY_REQUIRED') return 'key';
  if (code === 'DECRYPTION_KEY_OR_DATA_UNKNOWN' || code === 'DECRYPTION_FAILED') return 'unknown';
  return 'failed';
}
function keyGroups() {
  let groups = new Map();
  for (let r of blockedRows) {
    if (!['invalid', 'signer', 'key', 'unknown', 'opportunistic'].includes(r.category)) continue;
    let ids =
      (['invalid', 'signer', 'opportunistic'].includes(r.category)
        ? r.meta.signerIDs
        : r.category === 'key'
          ? r.meta.missingRecipientIDs || r.meta.recipientIDs
          : r.meta.recipientIDs) || [];
    let label =
      ids
        .filter((x) => x && !/^0+$/.test(x))
        .sort()
        .join(', ') || (r.category === 'unknown' ? 'Hidden / unavailable' : 'Unavailable');
    let sender = r.meta.sender || '(unknown sender)';
    let fps = (r.meta.candidateFingerprints || []).join(', ');
    if (fps) label += ' · fingerprint ' + fps;
    let k = r.category + '|' + sender + '|' + label;
    let g = groups.get(k) || { category: r.category, label, sender, dates: [], uids: [], missing: 0 };
    g.uids.push(r.uid);
    if (r.meta.messageDate) g.dates.push(r.meta.messageDate);
    else g.missing++;
    groups.set(k, g);
  }
  let t = $('keyGroups');
  t.replaceChildren();
  for (let g of groups.values()) {
    let tr = t.insertRow();
    td(tr, categoryInfo[g.category][0]);
    let cell = td(tr, g.sender + ' · ' + g.label);
    if (['signer', 'opportunistic', 'invalid'].includes(g.category)) {
      let b = document.createElement('button');
      b.textContent = 'Look up key';
      b.onclick = () => {
        $('lookupKind').value = 'keyid';
        $('lookupValue').value = g.label.match(/[A-F0-9]{16}/)?.[0] || '';
        $('lookupSender').value = g.sender.startsWith('(') ? '' : g.sender;
        $('lookupValue').focus();
      };
      cell.append(document.createElement('br'), b);
    }
    td(tr, g.uids.length);
    let d = g.dates.sort();
    td(
      tr,
      (d.length ? d[0] + ' — ' + d.at(-1) : 'Unknown') +
        (g.missing ? ' · ' + g.missing + ' undated' : ''),
    );
    td(tr, g.uids.join(', '));
  }
}
on('scan', 'click', async () => {
  if (scanning || running) return;
  scanning = true;
  scanPlan = null;
  retryPlan = null;
  blockedRows = [];
  keyGroups();
  controls();
  $('outcomes').replaceChildren();
  let counts = { encrypted: 0, signed: 0, plain: 0, unknown: 0, failed: 0 };
  setStats('inventoryStats', Object.entries(counts));
  try {
    if (!snapshot) throw Error('SNAPSHOT_REQUIRED');
    let s = scope(),
      low = Number($('low').value),
      high = Number($('high').value);
    if (
      !Number.isInteger(low) ||
      !Number.isInteger(high) ||
      low < 1 ||
      high < low ||
      high - low >= 500 ||
      high >= Number(snapshot.uidnext)
    )
      throw Error('UID_RANGE_INVALID');
    if (!s.destination || s.source.toLowerCase() === s.destination.toLowerCase())
      throw Error('DIFFERENT_DESTINATION_REQUIRED');
    let base = {
      ...s,
      uidvalidity: String(snapshot.uidvalidity),
      bulk: await startBulk('inventory', s.mailbox),
    };
    let { uids } = await api('uids', { ...base, low: String(low), high: String(high) });
    let eligible = [];
    for (let i = 0; i < uids.length; i++) {
      let uid = String(uids[i]);
      try {
        let r = await api('classify', { ...base, uid });
        counts[r.kind]++;
        if (
          (s.mode === 'decrypt' && ['encrypted', 'signed'].includes(r.kind)) ||
          (s.mode === 'encrypt' && r.kind === 'plain')
        )
          eligible.push(uid);
      } catch (e) {
        counts.failed++;
        outcome(uid, 'Failed', 'Inventory: ' + errorCode(e));
        if (errorCode(e) === 'ADMIN_SOURCE_UIDVALIDITY_CHANGED') throw e;
      }
      setStats('inventoryStats', Object.entries(counts));
      text(
        'scanStatus',
        `${i + 1}/${uids.length} source messages scanned · ${eligible.length} eligible`,
      );
    }
    scanPlan = { base, eligible };
    text(
      'scanStatus',
      `${uids.length} messages in selected UID range · ${eligible.length} eligible · ${counts.failed} inventory failures (excluded from eligible count).`,
    );
    text('jobStatus', 'Ready. Originals will be retained.');
  } catch (e) {
    text('scanStatus', errorCode(e));
  } finally {
    scanning = false;
    controls();
  }
});
function stats(j) {
  let f = j.failed || 0;
  let by = j.by || {};
  let remaining = j.total - j.success - f;
  setStats('reprocessStats', [
    ['Eligible', j.total],
    ['Verified copies', j.success - (j.opportunistic || 0) - (j.verifyOnly || 0)],
    ['Unverified plaintext copies', j.opportunistic || 0],
    ['Signature checks only', j.verifyOnly || 0],
    ...Object.entries(categoryInfo)
      .filter(([k]) => k !== 'opportunistic')
      .map(([k, v]) => [v[0], by[k] || 0]),
    ['Unattempted', remaining],
  ]);
  let cards = $('reprocessStats').children;
  let oi = document.createElement('span');
  oi.className = 'info';
  oi.tabIndex = 0;
  oi.textContent = 'i';
  oi.title = categoryInfo.opportunistic[2];
  oi.setAttribute('aria-label', oi.title);
  cards[2].querySelector('small').append(oi);
  Object.keys(categoryInfo)
    .filter((k) => k !== 'opportunistic')
    .forEach((k, i) => {
      let card = cards[i + 4];
      card.dataset.kind = k;
      let info = document.createElement('span');
      info.className = 'info';
      info.tabIndex = 0;
      info.textContent = 'i';
      info.title = categoryInfo[k][2];
      info.setAttribute('aria-label', categoryInfo[k][2]);
      card.querySelector('small').append(info);
    });
  let values = [
    ['Verified', j.success - (j.opportunistic || 0) - (j.verifyOnly || 0), '#32845e'],
    ['Unverified copies', j.opportunistic || 0, '#e3a333'],
    ['Signature checks only', j.verifyOnly || 0, '#3977b8'],
    ...Object.entries(categoryInfo)
      .filter(([k]) => k !== 'opportunistic')
      .map(([k, v]) => [v[0], by[k] || 0, v[1]]),
    ['Unattempted', remaining, '#e5eaf0'],
  ];
  renderProgress(j.total, remaining, values);
}
const definiteCopyFailure = new Set([
  'ADMIN_COPY_APPEND_REJECTED',
  'IMAP_FOLDER_CREATION_FAILED',
  'ADMIN_SOURCE_FORMAT_UNSUPPORTED',
  'ADMIN_SOURCE_CHANGED_OR_TICKET_INVALID',
  'ADMIN_CONVERTED_MESSAGE_LIMIT',
  'ADMIN_ENCRYPTION_POLICY_INVALID',
  'PGP_NO_APPROVED_RECIPIENT',
  'PGP_ENCRYPT_FAILED',
  'PGP_IMPORT_FAILED',
]);
let mailTools;
import('./tools.cgi?action=library')
  .then((module) => {
    module.bindInspector();
    mailTools = module;
    text('mailResult', 'Ready for local preview.');
  })
  .catch(() => text('mailResult', 'Preview unavailable. Verify the libraries in installer step 4.'));
async function runConversion(plan) {
  if (!plan || running) return;
  if (plan.base.mode === 'decrypt' && (!pgp || !mailTools)) {
    text('jobStatus', 'Verify the browser libraries in installer step 4.');
    return;
  }
  if (
    !confirm(
      plan.base.mode === 'decrypt'
        ? 'Create plaintext copies on the server? Invalid known signatures are blocked. Missing signer keys are only allowed with explicit opportunistic policy after discovery. Completed actions are not undone.'
        : 'Create encrypted copies in the selected folder? Original messages will be retained.',
    )
  )
    return;
  $('mailReport').disabled = true;
  const mode = plan.base.mode;
  let sessionId;
  startSession(
    mode === 'encrypt' ? 'Encrypt messages' : 'Decrypt and verify messages',
    current().email + ' · ' + plan.base.source + ' → ' + plan.base.destination,
  );
  sessionStatus('Starting conversion…');
  autoLooked.clear();
  paused = false;
  stopRequested = false;
  retryPlan = null;
  blockedRows = [];
  keyGroups();
  $('outcomes').replaceChildren();
  controls();
  let j = { total: plan.eligible.length, success: 0, failed: 0, by: {} };
  stats(j);
  try {
    const bulk = await startBulk(plan.base.mode, plan.base.mailbox);
    sessionId = bulk.id;
    plan = { ...plan, base: { ...plan.base, bulk } };
    for (const uid of plan.eligible) {
      if (!(await sessionBoundary())) break;
      let copying = false,
        meta = {},
        r = null,
        body = null;
      try {
        r = await api('read', { ...plan.base, uid });
        body = { ...plan.base, uid, ticket: r.ticket };
        if (plan.base.mode === 'decrypt') {
          if (!['encrypted', 'signed'].includes(r.kind) || !r.raw) throw Error('SOURCE_KIND_CHANGED');
          let restored = await convertWithCatalog(r, body);
          meta = restored.meta;
          body.verification = verification(
            meta,
            meta.missingSignerIDs?.length ? 'missing_signer' : meta.signatures ? 'verified' : 'unsigned',
          );
          if (!restored.raw) {
            await api('key_check', {
              ...body,
              verification: verification(
                meta,
                meta.missingSignerIDs?.length ? 'missing_signer' : 'verify_only',
              ),
            });
            if (meta.missingSignerIDs?.length) {
              j.failed++;
              j.by.signer = (j.by.signer || 0) + 1;
              blockedRows.push({ uid, category: 'signer', meta });
              keyGroups();
              outcome(uid, 'Unverified signature check', 'No encrypted content; original unchanged.');
            } else {
              j.success++;
              j.verifyOnly = (j.verifyOnly || 0) + 1;
              outcome(uid, 'Signature checked', 'No encrypted content; original unchanged.');
            }
            stats(j);
            continue;
          }
          if (!mailTools) throw Error('MAIL_LIBRARIES_UNAVAILABLE');
          const parsed = await mailTools.inspectMail(restored.raw);
          meta.attachmentCount = parsed.attachments.length;
          body.converted = to64(restored.raw);
        } else if (r.kind !== 'plain') throw Error('SOURCE_KIND_CHANGED');
        copying = true;
        let saved = await api('copy', body);
        if (saved.state !== 'verified') throw Error('COPY_NOT_VERIFIED');
        j.success++;
        if (meta.missingSignerIDs?.length) {
          j.opportunistic = (j.opportunistic || 0) + 1;
          blockedRows.push({ uid, category: 'opportunistic', meta });
          keyGroups();
        }
        outcome(
          uid,
          meta.missingSignerIDs?.length ? 'Copied — unverified signer' : 'Verified',
          `Destination UID ${saved.uid}${meta.attachmentCount === undefined ? '' : ' · ' + meta.attachmentCount + ' attachments'}${saved.already ? ' · previously copied' : ''}${meta.missingSignerIDs?.length ? ' · missing signing key ' + meta.missingSignerIDs.join(', ') : meta.signatures ? ' · ' + meta.signatures + ' signatures verified locally' : ''}`,
        );
      } catch (e) {
        j.failed++;
        let code = errorCode(e),
          category = kindOfFailure(code);
        j.by[category] = (j.by[category] || 0) + 1;
        let m = e.meta || meta;
        m.failureCode = code;
        m.sender = r?.metadata?.sender || m.sender || '';
        m.messageDate = m.messageDate || r?.metadata?.date_utc?.slice(0, 10) || null;
        if (body && r?.raw && !copying) {
          try {
            await api('key_check', {
              ...body,
              verification: verification(
                m,
                category === 'invalid'
                  ? 'invalid'
                  : category === 'signer'
                    ? 'missing_signer'
                    : 'blocked',
              ),
            });
          } catch (auditError) {
            outcome(uid, 'Audit failed', errorCode(auditError));
          }
        }
        let keyIDs = [...(m.recipientIDs || []), ...(m.signerIDs || [])];
        outcome(
          uid,
          categoryInfo[category][0],
          code +
            (keyIDs.length ? ' · ' + keyIDs.join(', ') : '') +
            (m.messageDate ? ' · ' + m.messageDate : '') +
            (e.operation ? ' · ' + e.operation : ''),
        );
        if (!copying && ['invalid', 'signer', 'key', 'unknown'].includes(category)) {
          blockedRows.push({ uid, category, meta: m });
          keyGroups();
        }
        if ((copying && !definiteCopyFailure.has(code)) || code === 'ADMIN_SOURCE_UIDVALIDITY_CHANGED') {
          stopRequested = true;
          sessionStatus(
            'Stopped: storage outcome may be uncertain or source namespace changed. Inspect conversion state before retry.',
          );
        }
      }
      stats(j);
      if (!stopRequested)
        sessionStatus(`${j.success + j.failed}/${j.total} attempted · original messages retained.`);
    }
    if (!stopRequested)
      sessionStatus(
        `Completed: ${j.success - (j.opportunistic || 0) - (j.verifyOnly || 0)} verified copies, ${j.opportunistic || 0} unverified copies, ${j.verifyOnly || 0} signature-only checks, ${j.failed} failures. Completed actions are not undone.`,
      );
    else if (!/Stopped:/.test($('reprocessStatus').textContent))
      sessionStatus('Stopped at a message boundary. Completed actions are not undone.');
  } catch (e) {
    sessionStatus('Conversion stopped · ' + errorCode(e));
  } finally {
    retryPlan = { base: plan.base, eligible: blockedRows.map((x) => x.uid) };
    text('jobStatus', $('reprocessStatus').textContent);
    finishSession(
      mode,
      sessionId,
      j.success +
        j.failed +
        ' of ' +
        j.total +
        ' processed · ' +
        j.failed +
        ' failed · ' +
        (j.total - j.success - j.failed) +
        ' remaining',
    );
    $('mailReport').disabled = !mailTools || !globalThis.MimeText;
    controls();
  }
}
on('start', 'click', () => runConversion(scanPlan));
on('retryBlocked', 'click', () => runConversion(retryPlan));
function renderRules() {
  const b = $('routeRows');
  b.replaceChildren();
  rules.forEach((r, i) => {
    let tr = b.insertRow();
    for (let f of ['priority', 'regex', 'comparison', 'destination_label']) {
      let el;
      if (f === 'comparison') {
        el = document.createElement('select');
        el.append(option('matches', 'matches'), option('does not match', 'does not match'));
      } else {
        el = document.createElement('input');
        el.type = f === 'priority' ? 'number' : 'text';
        el.dataset.field = f;
        el.setAttribute('spellcheck', 'false');
        if (f === 'destination_label') {
          el.setAttribute('list', 'addresses');
        }
      }
      el.value = r[f] ?? '';
      el.oninput = () => {
        r[f] = f === 'priority' ? (el.value === '' ? null : Number(el.value)) : el.value;
        schedulePreview();
      };
      td(tr, el);
    }
    let a = document.createElement('div');
    a.className = 'row';
    for (let [label, fn] of [
      ['↑', () => moveRule(i, -1)],
      ['↓', () => moveRule(i, 1)],
      [
        'Remove',
        () => {
          rules.splice(i, 1);
          renderRules();
          schedulePreview();
        },
      ],
    ]) {
      let b = document.createElement('button');
      b.textContent = label;
      b.onclick = fn;
      a.append(b);
    }
    td(tr, a);
  });
  let list = document.getElementById('addresses');
  if (!list) {
    list = document.createElement('datalist');
    list.id = 'addresses';
    document.body.append(list);
  }
  list.replaceChildren(...(inventory?.mailboxes || []).map((m) => option(m.email, m.email)));
}
function moveRule(i, d) {
  let ordered = [...new Set(rules.map((r) => r.priority))].sort((a, b) => a - b),
    p = rules[i].priority,
    j = ordered.indexOf(p) + d;
  if (j < 0 || j >= ordered.length) return;
  let q = ordered[j];
  rules.forEach((r) => {
    if (r.priority === p) r.priority = q;
    else if (r.priority === q) r.priority = p;
  });
  rules.sort((a, b) => a.priority - b.priority);
  renderRules();
  schedulePreview();
}
async function preview() {
  let seq = ++previewSerial;
  text('previewStatus', 'Evaluating draft in MariaDB…');
  try {
    let result = await api('draft_preview', {
      recipient: $('recipient').value.trim(),
      rules: rules.map(({ priority, regex, comparison, destination_label }) => ({
        priority,
        regex,
        comparison,
        destination_label,
      })),
    });
    if (seq !== previewSerial) return;
    $('matches').replaceChildren();
    let last = null,
      batch = 0;
    for (let r of result) {
      if (r.priority !== last) {
        batch++;
        last = r.priority;
      }
      let tr = $('matches').insertRow();
      td(tr, batch === 1 ? '1 · first group' : batch);
      td(tr, r.priority);
      td(tr, r.destination);
      td(tr, r.destination_folder ?? 'Alias / no direct mailbox');
    }
    text(
      'previewStatus',
      `${result.length} matching draft rules · ${batch} priority groups · MariaDB REGEXP · no changes saved.`,
    );
  } catch (e) {
    if (seq === previewSerial) {
      $('matches').replaceChildren();
      text('previewStatus', errorCode(e));
    }
  }
}
function schedulePreview() {
  previewSerial++;
  clearTimeout(previewDelay);
  if ($('auto').checked && /^[0-9a-fA-F]{64}$/.test($('auth').value))
    previewDelay = setTimeout(preview, 350);
}
on('addRule', 'click', () => {
  rules.push({
    priority: 0,
    regex: '',
    comparison: 'matches',
    destination_label: current()?.email || '',
  });
  renderRules();
  schedulePreview();
});
on('resetRules', 'click', async () => {
  if (!confirm('Discard the current draft and reload saved rules?')) return;
  try {
    inventory = await get('inventory');
    rules = inventory.routes.map((r) => ({ ...r }));
    renderRules();
    schedulePreview();
  } catch (e) {
    text('previewStatus', errorCode(e));
  }
});
on('recipient', 'input', schedulePreview);
on('preview', 'click', preview);
on('examples', 'click', async () => {
  try {
    let domain = $('recipient').value.split('@').pop(),
      r = await get('examples', { domain });
    $('exampleList').replaceChildren(
      ...r.map((a) => {
        let b = document.createElement('button');
        b.textContent = a;
        b.onclick = () => {
          $('recipient').value = a;
          preview();
        };
        return b;
      }),
    );
  } catch (e) {
    text('previewStatus', errorCode(e));
  }
});
window.addEventListener('beforeunload', (e) => {
  if (running || scanning) {
    e.preventDefault();
    e.returnValue = '';
  }
});
window.addEventListener('pagehide', () => {
  dropUnlocked();
  verificationKeys = [];
  if (privateInput instanceof Uint8Array) privateInput.fill(0);
  privateInput = null;
  $('privateKey').value = $('passphrase').value = $('auth').value = '';
});
// Account scan and repository resolution. All repository requests are explicit and server-mediated.
function verification(m, outcome) {
  return {
    outcome,
    failureCode: m.failureCode || null,
    signerIDs: m.signerIDs || [],
    missingSignerIDs: m.missingSignerIDs || [],
    recipientIDs: m.recipientIDs || [],
    signerFingerprints: m.signerFingerprints || [],
    candidateFingerprints: m.candidateFingerprints || [],
    missingRecipientIDs: m.missingRecipientIDs || [],
    account_scan_complete: discoveryComplete,
  };
}
function keyHex(k) {
  return k.getFingerprint().toUpperCase();
}
function keyIds(k) {
  return k.getKeyIDs().map((x) => x.toHex().toUpperCase());
}
async function catalogKeys(ids, sender) {
  const rows = await api('key_candidates', {
    ids: ids.filter((x) => /^[A-F0-9]{16}$/.test(x) && !/^0+$/.test(x)),
    sender: sender || '',
  });
  let keys = [],
    blocked = false,
    seen = new Set();
  for (const row of rows) {
    if (
      row.decision === 'rejected' ||
      row.metadata.revoked ||
      row.metadata.records?.some((r) => ids.includes(r.key_id) && r.validity === 'r')
    ) {
      blocked = true;
      continue;
    }
    let mailboxSource = row.sources.some((s) => s.source_type !== 'repository');
    if (!mailboxSource && !['trusted', 'use_untrusted'].includes(row.decision)) {
      blocked = true;
      continue;
    }
    const version = row.fingerprint + '|' + row.material_sha256;
    if (seen.has(version)) continue;
    seen.add(version);
    const list = await pgp.readKeys({ armoredKeys: row.public_armor });
    for (const k of list)
      if (keyHex(k) === row.fingerprint && !k.isPrivate() && keyIds(k).some((id) => ids.includes(id)))
        keys.push(k);
  }
  if (blocked) {
    let e = Error('SIGNER_APPROVAL_REQUIRED');
    e.candidateFingerprints = [...new Set(rows.map((r) => r.fingerprint))];
    throw e;
  }
  return { keys, known: rows.length > 0, rows };
}
let autoLooked = new Set();
async function discoverRepositoryIDs(ids, sender) {
  if (!$('autoLookup').checked) return false;
  let found = false;
  const repos = await api('key_repositories');
  for (const id of ids) {
    if (!/^[A-F0-9]{16}$/.test(id) || /^0+$/.test(id)) continue;
    for (const repo of repos) {
      let k = repo.repository_code + '|' + id;
      if (autoLooked.has(k) || !repo.lookup_methods.split(',').includes('keyid')) continue;
      const r = await api('key_lookup', {
        repository: repo.repository_code,
        kind: 'keyid',
        value: id,
        sender,
      });
      autoLooked.add(k);
      if (r.status === 'found') {
        found = true;
        showCandidates(r.candidates || [], sender);
        text(
          'repositoryStatus',
          'A missing signing key was retrieved. Review and choose trust/use/reject, then reprocess unresolved UIDs.',
        );
        break;
      }
    }
  }
  return found;
}
async function convertWithCatalog(r, body) {
  let keys = [...verificationKeys],
    learned = new Set(),
    knownVersions = new Set(),
    sender = r.metadata?.sender || '';
  const onPublic = async (armor) => {
    if (learned.has(armor)) return;
    if (learned.size >= 32) throw Error('PUBLIC_KEY_COUNT_LIMIT');
    learned.add(armor);
    await api('key_learn', { ...body, public_armor: armor });
  };
  let last;
  const add = (result) => {
    let newKeys = result.keys.filter((k) => {
      let v = keyHex(k) + '|' + k.armor();
      if (knownVersions.has(v)) return false;
      knownVersions.add(v);
      return true;
    });
    keys.push(...newKeys);
    return newKeys.length;
  };
  const catalog = async (m, lookup = false) => {
    let ids = m.signerIDs || [];
    try {
      let result = await catalogKeys(ids, sender);
      if (lookup && !result.known && (await discoverRepositoryIDs(ids, sender)))
        result = await catalogKeys(ids, sender);
      m.candidateFingerprints = [...new Set(result.rows.map((r) => r.fingerprint))];
      return result;
    } catch (q) {
      m.candidateFingerprints = q.candidateFingerprints || m.candidateFingerprints || [];
      q.meta = m;
      throw q;
    }
  };
  for (let i = 0; i < 8; i++) {
    try {
      let v = await convertMessage(from64(r.raw), pgp, privateKeys, keys, {
        verifyOnly: r.kind === 'signed',
        onPublic,
      });
      v.meta.sender = sender;
      if (v.meta.signerIDs.length) {
        let result = await catalog(v.meta);
        if (add(result)) continue;
      }
      return v;
    } catch (e) {
      last = e;
      let m = e.meta || {};
      m.sender = sender;
      if (e.message !== 'SIGNER_KEY_REQUIRED' && e.message !== 'INVALID_SIGNATURE') throw e;
      let result = await catalog(m, e.message === 'SIGNER_KEY_REQUIRED');
      if (add(result)) continue;
      if (
        e.message === 'SIGNER_KEY_REQUIRED' &&
        !result.known &&
        discoveryComplete &&
        $('opportunistic').checked
      ) {
        let v = await convertMessage(from64(r.raw), pgp, privateKeys, keys, {
          verifyOnly: r.kind === 'signed',
          onPublic,
          allowMissing: true,
        });
        v.meta.sender = sender;
        let missing = { ...v.meta, signerIDs: v.meta.missingSignerIDs };
        let all = await catalog(missing, true);
        if (add(all)) continue;
        if (all.known) throw Object.assign(Error('SIGNER_KEY_REQUIRED'), { meta: v.meta });
        return v;
      }
      throw e;
    }
  }
  throw last || Error('SIGNER_RESOLUTION_LIMIT');
}
on('scanAccount', 'click', async () => {
  if (running || scanning || !current()) return;
  discoveryComplete = false;
  startSession('Discover public keys', current().email);
  let checked = 0,
    found = 0,
    failures = 0,
    windows = 0,
    done = 0,
    total = 0,
    bulk,
    problem = '';
  const report = () => {
    setStats('reprocessStats', [
      ['Folders checked', done],
      ['Folders in account', total],
      ['Messages', checked],
      ['Key observations', found],
      ['Errors', failures],
    ]);
    renderProgress(total, total - done, [
      ['Checked', done, '#3977b8'],
      ['Remaining', total - done, '#e5eaf0'],
    ]);
  };
  report();
  sessionStatus('Listing accessible folders…');
  try {
    const mailbox = scope().mailbox;
    bulk = await startBulk('discovery', mailbox);
    const { folders } = await api('folders', { mailbox });
    total = folders.length;
    if (!total) throw Error('NO_SELECTABLE_FOLDERS');
    for (const folder of folders) {
      if (!(await sessionBoundary())) break;
      const base = { mailbox, source: folder.name, bulk };
      try {
        const snap = await api('snapshot', base);
        base.uidvalidity = String(snap.uidvalidity);
        windows += Math.ceil(snap.exists / 500);
        if (windows > 25000) throw Error('ACCOUNT_SCAN_WINDOW_LIMIT');
        for await (const page of snapshotPages('uids', base, snap)) {
          for (const uid of page) {
            if (!(await sessionBoundary())) break;
            try {
              const k = await api('key_scan', { ...base, uid });
              found += k.observed;
              sessionRow(uid, 'Checked', folder.name + ' · ' + k.observed + ' key observations');
            } catch (e) {
              if (errorCode(e) === 'ADMIN_SOURCE_UIDVALIDITY_CHANGED') throw e;
              failures++;
              sessionRow(uid, 'Failed', folder.name + ' · ' + errorCode(e));
            }
            checked++;
            report();
            if (!paused && !stopRequested)
              sessionStatus(folder.name + ' · ' + checked + ' messages checked');
          }
        }
        if (!(await sessionBoundary())) break;
        const end = await api('snapshot', base);
        if (['uidvalidity', 'uidnext', 'exists'].some((k) => String(end[k]) !== String(snap[k])))
          throw Error('SNAPSHOT_CHANGED');
      } catch (e) {
        failures++;
        sessionRow('—', 'Incomplete', folder.name + ' · ' + errorCode(e));
        if (errorCode(e) === 'ACCOUNT_SCAN_WINDOW_LIMIT') throw e;
      }
      done++;
      report();
    }
    if (await sessionBoundary()) {
      const after = await api('folders', { mailbox });
      const names = (rows) => JSON.stringify(rows.map((f) => f.name).sort());
      if (names(after.folders) !== names(folders)) failures++;
      discoveryComplete = !stopRequested && !failures && done === total;
    }
  } catch (e) {
    problem = errorCode(e);
  } finally {
    report();
    const result = discoveryComplete
      ? 'Accessible-folder snapshot scan complete'
      : stopRequested
        ? 'Scan stopped'
        : 'Incomplete scan';
    const summary = [
      result,
      problem,
      checked + ' messages',
      found + ' public-key observations',
      failures + ' errors',
    ]
      .filter(Boolean)
      .join(' · ');
    sessionStatus(result);
    text('discoveryStatus', summary + '. Encrypted or unsupported content may hide other keys.');
    finishSession('discovery', bulk?.id, summary);
  }
});

on('loadRepositories', 'click', async () => {
  try {
    let r = await api('key_repositories');
    $('repository').replaceChildren(...r.map((x) => option(x.repository_code, x.display_name)));
    text('repositoryStatus', 'Repository registry loaded. Select lookup type and value.');
  } catch (e) {
    text('repositoryStatus', errorCode(e));
  }
});
const reviewQueue = new Map();
function showCandidates(rows, sender) {
  for (const row of rows)
    reviewQueue.set(sender + '|' + row.fingerprint + '|' + row.material_sha256, { row, sender });
  const t = $('candidateRows');
  t.replaceChildren();
  for (let { row, sender } of reviewQueue.values()) {
    let tr = t.insertRow(),
      m = row.metadata;
    td(
      tr,
      (sender || '(unknown sender)') +
        ' · ' +
        row.fingerprint +
        ' · ' +
        (m.uids || []).map((u) => u.value).join('; '),
    );
    td(
      tr,
      `Created ${new Date(m.created * 1000).toISOString().slice(0, 10)} · Expires ${m.expires ? new Date(m.expires * 1000).toISOString().slice(0, 10) : 'not specified'} · ${m.revoked ? 'revoked' : 'no revocation observed'} · key status ${m.records?.[0]?.validity || 'unknown'}`,
    );
    td(
      tr,
      (row.sources || [])
        .map(
          (s) =>
            (s.repository || s.source_type) +
            ': ' +
            (s.repository_evidence || 'observed, identity unverified'),
        )
        .join('; ') +
        ' · decision: ' +
        (row.decision || 'unreviewed'),
    );
    let actions = td(tr, '');
    for (let [label, decision] of [
      ['Trust sender', 'trusted'],
      ['Use untrusted', 'use_untrusted'],
      ['Reject', 'rejected'],
    ]) {
      let b = document.createElement('button');
      b.textContent = label;
      b.disabled = m.revoked && decision !== 'rejected';
      b.onclick = async () => {
        if (running || scanning) {
          text(
            'repositoryStatus',
            'Finish or stop the current operation before changing trust decisions.',
          );
          return;
        }
        if (
          !confirm(
            `${label} ${row.fingerprint} for claimed sender ${sender || '(unknown)'}? Repository availability is not independent identity authentication.`,
          )
        )
          return;
        try {
          await api('key_decision', { fingerprint: row.fingerprint, sender, decision });
          for (const e of reviewQueue.values())
            if (e.sender === sender && e.row.fingerprint === row.fingerprint) e.row.decision = decision;
          showCandidates([], sender);
          text('repositoryStatus', 'Decision saved. Reprocess unresolved UIDs to apply.');
        } catch (e) {
          text('repositoryStatus', errorCode(e));
        }
      };
      actions.append(b);
    }
  }
}
on('lookupKey', 'click', async () => {
  const sender = $('lookupSender').value.trim().toLowerCase(),
    kind = $('lookupKind').value,
    value = $('lookupValue').value.trim(),
    repository = $('repository').value;
  if (!repository || !value) return;
  if (
    !confirm(
      `Send ${kind} ${value} to ${repository}? Public lookups disclose the search identifier to that repository.`,
    )
  )
    return;
  repositoryBusy = true;
  controls();
  try {
    let r = await api('key_lookup', { repository, kind, value, sender });
    showCandidates(r.candidates || [], sender);
    text(
      'repositoryStatus',
      r.status === 'found'
        ? `${r.count} certificate observations saved. Review dates, fingerprints and trust decisions before use.`
        : 'No key returned.',
    );
  } catch (e) {
    text('repositoryStatus', errorCode(e));
  } finally {
    repositoryBusy = false;
    controls();
  }
});
on('loadHistory', 'click', async () => {
  if (!snapshot || scope().mode !== 'decrypt') {
    text('repositoryStatus', 'Capture source snapshot in decryption mode first.');
    return;
  }
  try {
    let base = { ...scope(), uidvalidity: String(snapshot.uidvalidity) };
    let r = await api('key_history', base);
    blockedRows = r.map((x) => ({
      uid: String(x.source_uid),
      category:
        x.outcome === 'invalid'
          ? 'invalid'
          : x.outcome === 'missing_signer'
            ? x.copy_state === 'verified'
              ? 'opportunistic'
              : 'signer'
            : kindOfFailure(x.metadata.failureCode || 'PRIVATE_KEY_REQUIRED'),
      meta: { ...x.metadata, sender: x.sender_claim, messageDate: x.header_date_utc?.slice(0, 10) },
    }));
    retryPlan = { base, eligible: [...new Set(blockedRows.map((x) => x.uid))] };
    keyGroups();
    controls();
    text(
      'repositoryStatus',
      `${retryPlan.eligible.length} unresolved UIDs loaded for this folder and destination.`,
    );
  } catch (e) {
    text('repositoryStatus', errorCode(e));
  }
});
setStats('inventoryStats', [
  ['Encrypted', 0],
  ['Signed only', 0],
  ['Plain', 0],
  ['Unknown', 0],
  ['Scan failures', 0],
]);
initialize();

// Folder-wide reprocessing is distinct from retrying conversion failures.
// Snapshot high-water mark avoids processing messages appended by this very job.
// Enumerate by sequence position, then act only on UIDs. Reject gaps caused
// by concurrent expunges, repeated pages and additions past the initial UIDNEXT.
async function* snapshotPages(action, base, snap) {
  let previous = 0;
  for (let low = 1; low <= snap.exists; low += 500) {
    if (!(await sessionBoundary())) return;
    const high = Math.min(snap.exists, low + 499);
    const { uids } = await api(action, {
      ...base,
      sequence: true,
      low: String(low),
      high: String(high),
    });
    if (!Array.isArray(uids) || uids.length !== high - low + 1) throw Error('SNAPSHOT_CHANGED');
    for (const uid of uids) {
      const n = Number(uid);
      if (!Number.isSafeInteger(n) || n <= previous || n >= Number(snap.uidnext))
        throw Error('SNAPSHOT_CHANGED');
      previous = n;
    }
    yield uids.map(String);
  }
}
let routeScopeKey = null;
const routeHints = {
  preview:
    'Preview shows ordered proposed destinations. No mail is delivered or removed; actual delivery may choose a later group.',
  copy: 'Deliver only missing destinations. Keep all source messages.',
  move: 'Permanently remove a tracked source message only after every target in the successful group is independently verified and none is the source. Unchanged and failed messages remain.',
};
on('reprocessDisposition', 'change', () =>
  text('reprocessModeHint', routeHints[$('reprocessDisposition').value]),
);
const sessionStatus = (s) => text('reprocessStatus', s);
function sessionControls() {
  $('reprocessStart').disabled = running;
  $('reprocessClose').disabled = running;
  $('reprocessPause').disabled = !running || paused || stopRequested;
  $('reprocessResume').disabled = !running || !paused || stopRequested;
  $('reprocessStop').disabled = !running || stopRequested;
  $('legacyRecipient').disabled = running;
  $('legacyConfirm').disabled = running;
  $('reprocessDisposition').disabled = running;
  controls();
}
function startSession(title, scopeLabel, isRoute = false) {
  running = true;
  paused = false;
  stopRequested = false;
  if (!isRoute) routeScopeKey = null;
  $('routeOptions').hidden = !isRoute;
  $('reprocessStart').hidden = !isRoute;
  text('reprocessTitle', title);
  text('reprocessScope', scopeLabel);
  $('routeSummary').hidden = true;
  $('recentRoutes').hidden = false;
  text('routeExportStatus', '');
  $('routeDownload').hidden = true;
  $('reprocessResults').replaceChildren();
  if (!$('reprocessDialog').open) $('reprocessDialog').showModal();
  sessionControls();
}
function finishSession(label, id, summary) {
  $('recentRoutes').hidden = true;
  $('reprocessResults').replaceChildren();
  $('routeSummary').hidden = false;
  text('routeTotals', summary);
  if (id) {
    $('routeDownload').dataset.session = id;
    $('routeDownload').hidden = false;
    rememberSession(id, label);
  }
  running = false;
  paused = false;
  stopRequested = false;
  sessionControls();
}
function renderProgress(total, remaining, values) {
  $('reprocessProgress').value = total ? (100 * (total - remaining)) / total : 0;
  const seg = $('reprocessSegments');
  seg.replaceChildren(
    ...values.map(([label, n, c]) => {
      const span = document.createElement('span');
      span.style.width = (total ? (100 * n) / total : 0) + '%';
      span.style.backgroundColor = c;
      span.title = label + ': ' + n;
      return span;
    }),
  );
  seg.setAttribute('aria-label', values.map(([l, n]) => l + ': ' + n).join('; '));
}
function routeStats(j) {
  let remaining = Math.max(
    0,
    j.total - j.routed - j.satisfied - j.blocked - j.failed - j.uncertain - (j.previewed || 0),
  );
  const values = [
    ['Previewed', j.previewed || 0, '#46939b'],
    ['Routed', j.routed, '#32845e'],
    ['Already satisfied', j.satisfied, '#3977b8'],
    ['Blocked', j.blocked, '#bd841a'],
    ['Failed', j.failed, '#a62b37'],
    ['Uncertain', j.uncertain, '#9465bb'],
    ['Remaining', remaining, '#e5eaf0'],
  ];
  setStats('reprocessStats', [
    ['Folder snapshot', j.total],
    ...values.map(([l, n]) => [l, n]),
    ['New copies acknowledged', j.copies],
    ['Moved (subset of routed)', j.moved || 0],
  ]);
  renderProgress(j.total, remaining, values);
}
function sessionRow(uid, status, details) {
  let body = $('reprocessResults'),
    tr = body.insertRow(0);
  td(tr, uid);
  td(tr, status);
  td(tr, details);
  // Keep the live view bounded; complete per-message audit remains in the server logs.
  while (body.rows.length > 5) body.deleteRow(-1);
}
const routeBlockedCodes = new Set([
  'REPROCESS_RECIPIENT_UNKNOWN',
  'REPROCESS_PROVENANCE_AMBIGUOUS',
  'REPROCESS_ORIGINAL_EML_NOT_RETAINED',
  'REPROCESS_ORIGINAL_CONTENT_MISMATCH',
  'REPROCESS_SOURCE_CONTENT_MISMATCH',
  'REPROCESS_RECOVERY_SIZE_LIMIT',
  'PRIVATE_KEY_REQUIRED',
  'DECRYPTION_FAILED',
  'REPROCESS_WRAPPER_SIGNATURE_UNSUPPORTED',
  'PGP_FORMAT_UNSUPPORTED',
  'REPROCESS_LIBRARY_UNAVAILABLE',
  'REPROCESS_MOVE_PROVENANCE_REQUIRED',
]);
const haltCodes = new Set([
  'NETWORK_OUTCOME_UNKNOWN',
  'RESPONSE_OUTCOME_UNKNOWN',
  'ADMIN_SOURCE_UIDVALIDITY_CHANGED',
  'REPROCESS_JOB_SCOPE_CHANGED',
  'REPROCESS_RECONCILIATION_REQUIRED',
  'REPROCESS_DESTINATION_RECONCILIATION_REQUIRED',
  'ADMIN_DATABASE_QUERY_FAILED',
  'ADMIN_TOOLS_FAILURE',
  'REPROCESS_DISABLED',
  'DELIVERY_DISABLED',
  'ADMIN_SEALED_PASSWORD_REQUIRED',
  'IMAP_AUTHENTICATION_REJECTED',
  'TLS_HANDSHAKE_OR_VALIDATION_FAILED',
  'IMAP_TCP_CONNECT_FAILED',
  'IMAP_EXAMINE_FAILED',
  'MESSAGE_LOCK_UNAVAILABLE',
  'REPROCESS_MOVE_DISABLED',
  'REPROCESS_REMOVAL_RECONCILIATION_REQUIRED',
]);
async function sessionBoundary() {
  while (paused && !stopRequested) {
    await delay(150);
  }
  return !stopRequested;
}
on('reprocess', 'click', () => {
  if (running || scanning) return;
  const key = JSON.stringify([scope().mailbox, scope().source]);
  if (key === routeScopeKey) {
    $('reprocessDialog').showModal();
    sessionControls();
    return;
  }
  $('routeOptions').hidden = false;
  $('reprocessStart').hidden = false;
  text('reprocessTitle', 'Reprocess folder through saved rules');
  routeScopeKey = key;
  $('routeSummary').hidden = true;
  $('recentRoutes').hidden = true;
  $('reprocessDisposition').value = 'preview';
  text('reprocessModeHint', routeHints.preview);
  text('reprocessScope', current()?.email + ' · ' + scope().source);
  $('legacyRecipient').value = '';
  $('legacyConfirm').checked = false;
  $('reprocessResults').replaceChildren();
  routeStats({
    total: 0,
    routed: 0,
    satisfied: 0,
    blocked: 0,
    failed: 0,
    uncertain: 0,
    copies: 0,
    previewed: 0,
    moved: 0,
  });
  sessionStatus('Ready to capture the full folder.');
  $('reprocessDialog').showModal();
  sessionControls();
});
on('reprocessPause', 'click', () => {
  paused = true;
  sessionStatus('Pause requested — finishing current request.');
  sessionControls();
});
on('reprocessResume', 'click', () => {
  paused = false;
  sessionStatus('Resuming…');
  sessionControls();
});
on('reprocessStop', 'click', () => {
  stopRequested = true;
  paused = false;
  sessionStatus('Stopping at the next safe request boundary…');
  sessionControls();
});
function closeSession() {
  if (!running) $('reprocessDialog').close();
}
on('reprocessClose', 'click', closeSession);
on('reprocessDialog', 'cancel', (e) => {
  e.preventDefault();
  closeSession();
});
on('reprocessStart', 'click', async () => {
  if (running || scanning) return;
  let legacy = $('legacyRecipient').value.trim(),
    disposition = $('reprocessDisposition').value;
  if (legacy && (!$('legacyRecipient').checkValidity() || !$('legacyConfirm').checked)) {
    sessionStatus('Enter a valid legacy recipient and explicitly confirm it, or leave blank.');
    return;
  }
  if (disposition === 'move' && legacy) {
    sessionStatus('Move requires tracked original recipients; clear the legacy override.');
    return;
  }
  if (
    disposition === 'move' &&
    !confirm(
      'Permanently remove successfully rerouted source messages after all destination copies are verified? Completed removals cannot be undone.',
    )
  )
    return;
  if (
    disposition === 'copy' &&
    !confirm(
      'Deliver missing copies through current saved rules? Originals remain; accepted copies cannot be undone.',
    )
  )
    return;
  startSession('Reprocess folder through saved rules', current().email + ' · ' + scope().source, true);
  let base = { mailbox: scope().mailbox, source: scope().source },
    job = null,
    j = {
      total: 0,
      routed: 0,
      satisfied: 0,
      blocked: 0,
      failed: 0,
      uncertain: 0,
      copies: 0,
      previewed: 0,
      moved: 0,
    },
    end = 'stopped',
    problem = '',
    queue = [];
  try {
    routeStats(j);
    sessionStatus('Capturing folder UIDVALIDITY and UIDNEXT…');
    job = await api('reprocess_begin', {
      ...base,
      legacy,
      disposition,
      confirm_move: disposition === 'move',
    });
    base.job = job;
    j.total = job.exists;
    routeStats(j);
    if (job.exists > 100000) throw Error('REPROCESS_FOLDER_MESSAGE_LIMIT');
    for await (const page of snapshotPages('reprocess_uids', base, job)) {
      queue.push(...page);
      if (!paused && !stopRequested)
        sessionStatus('Discovering snapshot · ' + queue.length + ' of ' + job.exists);
    }
    for (const uid of queue) {
      if (!(await sessionBoundary())) break;
      sessionStatus('Reading UID ' + uid + ' and evaluating current saved rules…');
      let result,
        awaitingRecovery = false;
      try {
        result = await api('reprocess_run', { ...base, uid });
        if (result.flag === 'recovery_required') {
          awaitingRecovery = true;
          if (!pgp) throw Error('REPROCESS_LIBRARY_UNAVAILABLE');
          sessionStatus('Recovering original EML locally for UID ' + uid + '…');
          const recovered = await recoverRoutedOriginal(
            from64(result.raw),
            pgp,
            privateKeys,
            result.original_sha256,
          );
          if (!(await sessionBoundary())) {
            recovered.fill(0);
            break;
          }
          const original = to64(recovered);
          recovered.fill(0);
          awaitingRecovery = false;
          result = await api('reprocess_run', { ...base, uid, original });
        }
        j.copies += Number(result.copies || 0);
        if (result.flag === 'previewed') j.previewed++;
        else if (['accepted', 'already_accepted'].includes(result.flag)) {
          if (result.moved) j.moved++;
          if (result.copies || result.moved) j.routed++;
          else j.satisfied++;
        } else if (result.flag === 'uncertain') {
          j.uncertain++;
          stopRequested = true;
          problem =
            'Delivery or source removal outcome uncertain. Review logs and durable state before retry.';
        } else {
          j.failed++;
          if (result.flag === 'fatal_failure') {
            stopRequested = true;
            problem = 'Fatal routing failure. Inspect current rules and delivery logs before retry.';
          }
        }
        sessionRow(
          uid,
          (result.moved ? 'Moved' : result.flag) +
            (result.priority === null || result.priority === undefined
              ? ''
              : ' · priority ' + result.priority),
          result.flag === 'previewed'
            ? result.groups
                .map(
                  (g) =>
                    'Priority ' +
                    g.priority +
                    ': ' +
                    g.destinations
                      .map(
                        (d) =>
                          d.destination +
                          ' / ' +
                          (d.folder || d.configuration) +
                          (d.same_source ? ' (source retained)' : ''),
                      )
                      .join(', '),
                )
                .join(' | ')
            : `${result.copies || 0} new APPEND(s), ${result.existing || 0} existing destinations${result.moved ? ' · source removed' : ''}${result.operation ? ' · operation ' + result.operation : ''}`,
        );
      } catch (e) {
        const code = errorCode(e);
        if (awaitingRecovery) {
          try {
            await api('reprocess_blocked', { ...base, uid, code });
          } catch (audit) {
            stopRequested = true;
            problem = 'Could not record recovery failure; inspect server logs.';
          }
        }
        if (routeBlockedCodes.has(code) || awaitingRecovery) j.blocked++;
        else if (
          [
            'NETWORK_OUTCOME_UNKNOWN',
            'RESPONSE_OUTCOME_UNKNOWN',
            'REPROCESS_RECONCILIATION_REQUIRED',
            'REPROCESS_DESTINATION_RECONCILIATION_REQUIRED',
            'REPROCESS_REMOVAL_RECONCILIATION_REQUIRED',
          ].includes(code)
        )
          j.uncertain++;
        else j.failed++;
        if (haltCodes.has(code)) {
          stopRequested = true;
          problem = code;
        }
        sessionRow(
          uid,
          routeBlockedCodes.has(code) || awaitingRecovery ? 'Blocked' : 'Not completed',
          code + (e.operation ? ' · operation ' + e.operation : ''),
        );
      }
      routeStats(j);
      if (!stopRequested)
        sessionStatus(
          paused
            ? 'Paused — resume when ready.'
            : `${j.routed + j.satisfied + j.blocked + j.failed + j.uncertain + j.previewed}/${j.total} processed · ${j.moved} moved`,
        );
    }
    if (!stopRequested) {
      end = 'completed';
      if (j.total === 0) $('reprocessProgress').value = 100;
      sessionStatus(
        `Completed · ${j.previewed} previewed, ${j.moved} moved, ${j.routed} routed, ${j.satisfied} already satisfied, ${j.blocked} blocked, ${j.failed} failed. ${j.copies} new copies acknowledged.`,
      );
    } else {
      if (end !== 'snapshot_changed') end = problem ? 'blocked' : 'stopped';
      sessionStatus(
        (problem || 'Stopped at a safe boundary.') +
          ' Completed deliveries and removals are not undone.',
      );
    }
  } catch (e) {
    if (e.message === 'SNAPSHOT_CHANGED') {
      end = 'snapshot_changed';
      sessionStatus('Folder changed during enumeration. No messages routed. Capture another snapshot.');
    } else {
      end = 'blocked';
      sessionStatus('Stopped: ' + errorCode(e) + '. Completed actions are not undone.');
    }
  } finally {
    if (job)
      try {
        await api('reprocess_finish', { ...base, status: end, summary: j });
      } catch (e) {
        sessionStatus($('reprocessStatus').textContent + ' · Job summary log unavailable.');
      }
    const processed = j.previewed + j.routed + j.satisfied + j.blocked + j.failed + j.uncertain;
    finishSession(
      disposition,
      job?.id,
      disposition +
        ' · ' +
        end.replaceAll('_', ' ') +
        ' · ' +
        (job
          ? processed +
            ' of ' +
            j.total +
            ' processed · ' +
            Math.max(0, j.total - processed) +
            ' remaining · ' +
            j.uncertain +
            ' uncertain · ' +
            job.id
          : 'No folder snapshot obtained.'),
    );
  }
});
