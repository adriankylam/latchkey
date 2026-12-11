// Latchkey Paste: encryption, all in the browser with Web Crypto.
//
// Each paste gets a fresh random 256-bit key, which goes in the link after
// the # (browsers never send that part to a server). The text is encrypted
// with AES-256-GCM under a key derived from it with HKDF-SHA-256 and a random
// salt. With a password, the password is first stretched with PBKDF2-SHA-256
// (600,000 rounds) and mixed into the HKDF input, so opening the paste needs
// both the link and the password. The flags (version, password, burn) are
// bound in as additional data, so they can't be changed without the
// decryption failing.
//
// The server gets {v, iv, salt, ct, pw, burn}: none of it reveals the text.

export const VERSION = 1;
export const PBKDF2_ROUNDS = 600000;
export const MAX_TEXT_BYTES = 512 * 1024;

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });
const subtle = globalThis.crypto.subtle;

export function toB64url(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromB64url(text) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text)) throw new Error('bad-encoding');
  const s = atob(text.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((text.length + 3) % 4));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

const random = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
const aad = (pw, burn) => enc.encode(`latchkey-paste|v${VERSION}|pw=${pw ? 1 : 0}|burn=${burn ? 1 : 0}`);

async function deriveKey(linkKey, salt, password) {
  let ikm = linkKey;
  if (password) {
    const base = await subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
    const stretched = new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: PBKDF2_ROUNDS }, base, 256));
    ikm = new Uint8Array(linkKey.length + stretched.length);
    ikm.set(linkKey);
    ikm.set(stretched, linkKey.length);
  }
  const hkdf = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode('latchkey-paste v1') },
    hkdf, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
}

export const textBytes = (text) => enc.encode(text).length;

// -> { paste: what to send (add `expires`), key: the base64url key for the link }
export async function encryptPaste(text, { password = '', burn = false } = {}) {
  const data = enc.encode(text);
  if (data.length === 0) throw new Error('empty');
  if (data.length > MAX_TEXT_BYTES) throw new Error('too-large');
  const linkKey = random(32);
  const salt = random(16);
  const iv = random(12);
  const pw = password.length > 0;
  const key = await deriveKey(linkKey, salt, pw ? password : '');
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(pw, burn) }, key, data));
  return {
    paste: { v: VERSION, iv: toB64url(iv), salt: toB64url(salt), ct: toB64url(ct), pw, burn },
    key: toB64url(linkKey),
  };
}

// Throws Error('wrong-key') when the key or password is wrong (or the data
// was tampered with); AES-GCM can't tell those apart.
export async function decryptPaste(paste, linkKeyText, password = '') {
  if (!paste || paste.v !== VERSION) throw new Error('bad-version');
  const linkKey = fromB64url(linkKeyText);
  if (linkKey.length !== 32) throw new Error('bad-link');
  const key = await deriveKey(linkKey, fromB64url(paste.salt), paste.pw ? password : '');
  let plain;
  try {
    plain = await subtle.decrypt({ name: 'AES-GCM', iv: fromB64url(paste.iv), additionalData: aad(paste.pw, paste.burn) }, key, fromB64url(paste.ct));
  } catch { throw new Error('wrong-key'); }
  return dec.decode(plain);
}

// Links look like https://keys.adrianlam.com/paste/#<id>.<key>; both halves
// are base64url, which never contains a dot.
export function parseFragment(hash) {
  const m = /^#?([A-Za-z0-9_-]{22})\.([A-Za-z0-9_-]{43})$/.exec(hash || '');
  return m ? { id: m[1], key: m[2] } : null;
}
export const linkFor = (base, id, key) => `${base}#${id}.${key}`;
