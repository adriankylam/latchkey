// Latchkey Paste: the page. Encryption is in crypto.*.js; the store is the
// Worker at /api/paste (src/worker.js). Decrypted text is only ever put on
// the page with textContent, never as HTML.
import { encryptPaste, decryptPaste, parseFragment, linkFor, textBytes, MAX_TEXT_BYTES } from './crypto.1.0.0.js';

const $ = (id) => document.getElementById(id);
const API = '../api/paste';
const views = ['view-new', 'view-done', 'view-open'];

let toastTimer;
function toast(message) {
  const t = $('toast');
  t.textContent = message;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 1600);
}
function show(id) {
  for (const v of views) $(v).hidden = v !== id;
}
function status(el, text, kind = '') {
  el.textContent = text;
  el.className = 'status' + (kind ? ' ' + kind : '');
}

const MESSAGES = {
  'not-configured': "Paste storage isn't set up yet, so links can't be made or opened.",
  'slow-down': 'Too many requests. Wait a minute and try again.',
  'too-large': 'That text is too long. The limit is 512 KB.',
  gone: "This paste doesn't exist. It may have expired, been deleted or already been opened.",
  offline: "You're offline. Paste needs a connection.",
};
const explain = (code) => MESSAGES[code] || 'Something went wrong. Try again.';

async function api(path, { method = 'GET', body } = {}) {
  let res;
  try {
    res = await fetch(API + path, {
      method,
      headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: 'no-store',
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
    });
  } catch { throw new Error('offline'); }
  let data = {};
  try { data = await res.json(); } catch { /* not JSON: e.g. a static server with no API */ }
  if (!res.ok) throw new Error(data.error || (res.status === 404 ? 'not-configured' : 'server-error'));
  return data;
}

async function copy(text, done) {
  try { await navigator.clipboard.writeText(text); toast(done); } catch { toast('Copy failed: select and copy by hand'); }
}

function when(seconds) {
  return new Date(seconds * 1000).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}
function pageBase() {
  return location.origin + location.pathname;
}
function clearLink() {
  history.replaceState(null, '', location.pathname + location.search);
}

// ---------- New paste ----------
const text = $('text');
const newStatus = $('new-status');
let lastCreated = null;

function updateSize() {
  const n = textBytes(text.value);
  const kb = (n / 1024).toFixed(n < 10240 ? 1 : 0);
  $('size').textContent = n ? `${kb} KB of 512 KB` : 'Up to 512 KB.';
  $('size').classList.toggle('over', n > MAX_TEXT_BYTES);
}
text.addEventListener('input', updateSize);

async function createPaste() {
  if (!text.value) { status(newStatus, 'Type or paste some text first.', 'warn'); text.focus(); return; }
  if (textBytes(text.value) > MAX_TEXT_BYTES) { status(newStatus, explain('too-large'), 'err'); return; }
  const button = $('create');
  button.disabled = true;
  status(newStatus, $('password').value ? 'Encrypting (a password takes a moment)…' : 'Encrypting…');
  try {
    const burn = $('burn').checked;
    const { paste, key } = await encryptPaste(text.value, { password: $('password').value, burn });
    const made = await api('', { method: 'POST', body: { ...paste, expires: Number($('expires').value) } });
    lastCreated = { id: made.id, token: made.deleteToken };
    $('link').value = linkFor(pageBase(), made.id, key);
    $('done-note').textContent = (burn ? 'It will be deleted the first time it is opened, or ' : 'Anyone with the link can read it until ')
      + (burn ? 'on ' : '') + when(made.expiresAt) + (burn ? ', whichever comes first.' : '.')
      + (paste.pw ? ' They will also need the password.' : '');
    status($('done-status'), '');
    text.value = '';
    $('password').value = '';
    updateSize();
    status(newStatus, '');
    show('view-done');
    $('link').focus();
    $('link').select();
  } catch (e) {
    status(newStatus, explain(e.message), 'err');
  } finally {
    button.disabled = false;
  }
}
$('create').addEventListener('click', createPaste);
text.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); createPaste(); }
});

$('copy-link').addEventListener('click', () => copy($('link').value, 'Link copied'));
$('link').addEventListener('focus', () => $('link').select());
$('delete').addEventListener('click', async () => {
  if (!lastCreated) return;
  const button = $('delete');
  button.disabled = true;
  try {
    await api(`/${lastCreated.id}/delete`, { method: 'POST', body: { token: lastCreated.token } });
    lastCreated = null;
    $('link').value = '';
    status($('done-status'), 'Deleted. The link no longer works.', 'ok');
  } catch (e) {
    status($('done-status'), explain(e.message), 'err');
    button.disabled = false;
  }
});
function startNew() {
  lastCreated = null;
  $('delete').disabled = false;
  $('out').textContent = '';
  clearLink();
  show('view-new');
  text.focus();
}
$('another').addEventListener('click', startNew);
$('new-from-open').addEventListener('click', startNew);

// ---------- Open a paste ----------
const openStatus = $('open-status');
let opening = null; // { id, key, meta, stored }

async function openPaste() {
  const button = $('open');
  button.disabled = true;
  try {
    if (!opening.stored) {
      status(openStatus, 'Opening…');
      opening.stored = await api(`/${opening.id}/read`, { method: 'POST' });
      // A burned paste is gone from the server now; don't leave its key in
      // the address bar. The copy in this page stays until it's closed, so a
      // mistyped password can be tried again.
      if (opening.stored.burn) clearLink();
    }
    status(openStatus, opening.stored.pw ? 'Decrypting…' : '');
    const plain = await decryptPaste(opening.stored, opening.key, $('open-password').value);
    $('out').textContent = plain;
    $('open-form').hidden = true;
    $('open-note').textContent = '';
    $('result-note').textContent = opening.stored.burn
      ? 'This paste has been deleted from the server. Copy it now if you need it: it will be gone when you leave this page.'
      : `This paste expires ${when(opening.stored.expiresAt)}.`;
    $('result').hidden = false;
    status(openStatus, '');
    $('out').focus();
  } catch (e) {
    if (e.message === 'wrong-key') {
      status(openStatus, opening.stored && opening.stored.pw ? 'Wrong password, or the link is incomplete.' : "Can't decrypt: the link is incomplete or wrong.", 'err');
      if (opening.stored && opening.stored.pw) { $('open-password').select(); }
    } else {
      status(openStatus, explain(e.message), 'err');
      if (e.message === 'gone') $('open-form').hidden = true;
    }
  } finally {
    button.disabled = false;
  }
}
$('open').addEventListener('click', openPaste);
$('open-password').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); openPaste(); } });

async function route() {
  const target = parseFragment(location.hash);
  if (!target) {
    if (!$('view-done').hidden) return;
    show('view-new');
    return;
  }
  opening = { ...target, stored: null };
  show('view-open');
  $('result').hidden = true;
  $('open-form').hidden = true;
  $('open-password').value = '';
  $('open-note').textContent = '';
  status(openStatus, 'Checking the link…');
  try {
    const meta = await api(`/${target.id}`);
    opening.meta = meta;
    status(openStatus, '');
    if (!meta.burn && !meta.pw) { await openPaste(); return; }
    // Burn pastes wait for a click, so a link preview or a stray page load
    // can't use up the one read.
    $('open-note').textContent = meta.burn
      ? 'This paste will be deleted from the server as soon as you open it.'
      : 'This paste is protected with a password.';
    $('open-password-label').hidden = $('open-password').hidden = !meta.pw;
    $('open').textContent = meta.burn ? 'Open and delete' : 'Open';
    $('open-form').hidden = false;
    (meta.pw ? $('open-password') : $('open')).focus();
  } catch (e) {
    status(openStatus, explain(e.message), 'err');
  }
}
window.addEventListener('hashchange', route);
route();

