// Latchkey Worker. Everything under public/ is still served as static files
// without running this script; the Worker only answers /api/* (see
// "run_worker_first" in wrangler.jsonc). It has no cron: expired pastes are
// cleared when the next paste is made (the account's five free cron slots are
// all spoken for).
//
// /api/paste is the store behind the Paste tool (public/paste/), an encrypted
// pastebin in the style of PrivateBin. The browser encrypts the text before it
// is sent, and the key only ever lives in the link after the #, which browsers
// never send to a server. So this Worker only ever sees ciphertext and a few
// flags, and can't read any paste.
//
//   POST /api/paste             create: JSON {v, iv, salt, ct, pw, burn, expires}
//                               -> {id, deleteToken, expiresAt}
//   GET  /api/paste/:id         flags only: {burn, pw, expiresAt} (reads nothing,
//                               so a burn-after-reading paste survives it)
//   POST /api/paste/:id/read    the ciphertext; a burn paste is deleted by this
//                               same statement, so only one reader ever gets it
//   POST /api/paste/:id/delete  JSON {token}: the sender deletes it early
//
//   GET  /api/breaches          Have I Been Pwned's public list of breached
//                               sites, trimmed and cached, for Breach watch on
//                               the Passwords page (see breaches() below)
//
// Storage is a D1 database bound as DB (D1 rather than KV because KV is
// eventually consistent, so two readers could both open a burn paste). The
// table is created on first use. Without the binding every call answers 503
// {error: "not-configured"} and the page says storage isn't set up yet.
// Optional rate limits: CREATE_LIMIT and READ_LIMIT (Workers rate limiting
// bindings, keyed by the visitor's IP; nothing about the IP is stored).

export const LIMITS = {
  // base64url characters of ciphertext. The page caps text at 512 KiB, which
  // encrypts to about 700,000 characters.
  maxCiphertext: 720_000,
  maxBody: 730_000,
  // Allowed lifetimes in seconds: 5 minutes, 1 hour, 1 day, 1 week, 30 days.
  // Nothing is kept forever.
  expiries: [300, 3600, 86400, 604800, 2592000],
  // Most ciphertext (characters) the table holds across live pastes, about 300 MB. D1's free
  // plan stops a database at 500 MB, and CREATE_LIMIT alone (10 a minute per IP, up to 700 KB
  // each) would let one visitor fill that in about an hour. When full, new pastes get 507
  // "full" until old ones expire; opening existing pastes keeps working.
  maxStored: 300_000_000,
};

import { guardPaused, retryAfter } from './lib/guard.js';
import { json as kitJson } from './lib/http.js';

const ID = /^[A-Za-z0-9_-]{22}$/; // 16 random bytes
const B64URL = /^[A-Za-z0-9_-]+$/;

const SECURITY_HEADERS = {
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  'Cross-Origin-Resource-Policy': 'same-origin',
  'X-Robots-Tag': 'noindex, nofollow',
  'Strict-Transport-Security': 'max-age=31536000',
};

// The kit's json() (src/lib/http.js, from mini-apps-shared) with this API's headers.
// Errors are { error, code } like every app; here both are the same short slug,
// which the page maps to a sentence.
const json = (status, body, extra = {}) => kitJson(body, { status, headers: { ...SECURITY_HEADERS, ...extra } });
const fail = (status, error, extra) => json(status, { error, code: error }, extra);

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS pastes (
     id TEXT PRIMARY KEY,
     v INTEGER NOT NULL,
     iv TEXT NOT NULL,
     salt TEXT NOT NULL,
     ct TEXT NOT NULL,
     pw INTEGER NOT NULL,
     burn INTEGER NOT NULL,
     created_at INTEGER NOT NULL,
     expires_at INTEGER NOT NULL,
     delete_hash TEXT NOT NULL
   )`,
  'CREATE INDEX IF NOT EXISTS pastes_expires_at ON pastes (expires_at)',
  // Running total of stored ciphertext, kept by the triggers below, so the storage cap
  // costs one row read instead of a scan of every paste. (A scan on every create let one
  // visitor at the rate limit burn through the account's shared D1 read allowance.)
  'CREATE TABLE IF NOT EXISTS totals (k TEXT PRIMARY KEY, n INTEGER NOT NULL)',
];
// Run once per database, in one transaction: count what is already there, then let the
// triggers keep the total. A second isolate doing the same at once changes nothing.
const TOTALS = [
  "INSERT OR IGNORE INTO totals (k, n) SELECT 'bytes', COALESCE(SUM(LENGTH(ct)), 0) FROM pastes",
  `CREATE TRIGGER IF NOT EXISTS pastes_bytes_add AFTER INSERT ON pastes BEGIN
     UPDATE totals SET n = n + LENGTH(NEW.ct) WHERE k = 'bytes';
   END`,
  `CREATE TRIGGER IF NOT EXISTS pastes_bytes_drop AFTER DELETE ON pastes BEGIN
     UPDATE totals SET n = n - LENGTH(OLD.ct) WHERE k = 'bytes';
   END`,
];

let schemaReady = null;
function ensureSchema(db) {
  if (!schemaReady) {
    schemaReady = (async () => {
      await db.batch(SCHEMA.map((s) => db.prepare(s)));
      const have = await db.prepare("SELECT n FROM totals WHERE k = 'bytes'").first();
      if (!have) await db.batch(TOTALS.map((s) => db.prepare(s)));
    })().catch((e) => { schemaReady = null; throw e; });
  }
  return schemaReady;
}
export function resetSchemaCache() { schemaReady = null; }

function b64url(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
const randomId = (n = 16) => b64url(crypto.getRandomValues(new Uint8Array(n)));
async function sha256(text) {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
  return [...d].map((b) => b.toString(16).padStart(2, '0')).join('');
}
function sameText(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

const nowSeconds = (env) => (env.NOW ? env.NOW() : Math.floor(Date.now() / 1000));
const clientKey = (request) => request.headers.get('CF-Connecting-IP') || 'unknown';

async function allowed(limiter, request) {
  if (!limiter) return true;
  try { return (await limiter.limit({ key: clientKey(request) })).success; } catch { return true; }
}

// Writes must come from the Paste page itself: a same-origin fetch always
// carries an Origin header, and a JSON body can't be sent cross-site without
// a CORS preflight, which this Worker never approves.
function badWrite(request, url) {
  if (request.headers.get('Origin') !== url.origin) return fail(403, 'bad-origin');
  if (!/^application\/json\b/i.test(request.headers.get('Content-Type') || '')) return fail(415, 'json-only');
  return null;
}

async function readJson(request) {
  const declared = Number(request.headers.get('Content-Length') || 0);
  if (declared > LIMITS.maxBody) return { error: fail(413, 'too-large') };
  const text = await request.text();
  if (text.length > LIMITS.maxBody) return { error: fail(413, 'too-large') };
  try { return { body: JSON.parse(text) }; } catch { return { error: fail(400, 'bad-json') }; }
}

export function validPaste(p) {
  if (!p || typeof p !== 'object' || Array.isArray(p)) return 'bad-body';
  if (p.v !== 1) return 'bad-version';
  if (typeof p.iv !== 'string' || p.iv.length !== 16 || !B64URL.test(p.iv)) return 'bad-iv';
  if (typeof p.salt !== 'string' || p.salt.length !== 22 || !B64URL.test(p.salt)) return 'bad-salt';
  if (typeof p.ct !== 'string' || p.ct.length < 22 || !B64URL.test(p.ct)) return 'bad-ciphertext';
  if (p.ct.length > LIMITS.maxCiphertext) return 'too-large';
  if (typeof p.pw !== 'boolean' || typeof p.burn !== 'boolean') return 'bad-flags';
  if (!LIMITS.expiries.includes(p.expires)) return 'bad-expiry';
  return null;
}

export function purgeExpired(db, now) {
  return db.prepare('DELETE FROM pastes WHERE expires_at <= ?1').bind(now).run();
}

async function create(request, env, url) {
  const bad = badWrite(request, url);
  if (bad) return bad;
  if (!(await allowed(env.CREATE_LIMIT, request))) return fail(429, 'slow-down', { 'Retry-After': '60' });
  // Kennel's cost guard (src/lib/guard.js): D1 is nearly used up for the day and Paste is a big
  // part of it, so new pastes wait until the reset. Opening existing pastes still works.
  const paused = await guardPaused(env, 'latchkey:paste-new');
  if (paused) return fail(429, 'slow-down', { 'Retry-After': String(retryAfter(paused)) });
  const { body, error } = await readJson(request);
  if (error) return error;
  const problem = validPaste(body);
  if (problem) return fail(problem === 'too-large' ? 413 : 400, problem);

  const now = nowSeconds(env);
  // Clear expired pastes first (an index range, so it reads only those), then the total
  // counts live pastes only.
  await purgeExpired(env.DB, now);
  const stored = await env.DB.prepare("SELECT n FROM totals WHERE k = 'bytes'").first();
  if (stored && stored.n + body.ct.length > LIMITS.maxStored) return fail(507, 'full');
  const id = randomId();
  const deleteToken = randomId();
  const expiresAt = now + body.expires;
  await env.DB.prepare(
    'INSERT INTO pastes (id, v, iv, salt, ct, pw, burn, created_at, expires_at, delete_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)',
  ).bind(id, 1, body.iv, body.salt, body.ct, body.pw ? 1 : 0, body.burn ? 1 : 0, now, expiresAt, await sha256(deleteToken)).run();
  return json(201, { id, deleteToken, expiresAt });
}

async function meta(request, env, id) {
  if (!(await allowed(env.READ_LIMIT, request))) return fail(429, 'slow-down', { 'Retry-After': '60' });
  const row = await env.DB.prepare('SELECT pw, burn, expires_at FROM pastes WHERE id = ?1 AND expires_at > ?2')
    .bind(id, nowSeconds(env)).first();
  if (!row) return fail(404, 'gone');
  return json(200, { pw: !!row.pw, burn: !!row.burn, expiresAt: row.expires_at });
}

async function read(request, env, url, id) {
  if (request.headers.get('Origin') !== url.origin) return fail(403, 'bad-origin');
  if (!(await allowed(env.READ_LIMIT, request))) return fail(429, 'slow-down', { 'Retry-After': '60' });
  const now = nowSeconds(env);
  const cols = 'v, iv, salt, ct, pw, burn, expires_at';
  // Burn pastes: the DELETE hands back the row, so of two readers racing, one
  // gets it and the other gets nothing. Then normal pastes are just read.
  let row = await env.DB.prepare(`DELETE FROM pastes WHERE id = ?1 AND burn = 1 AND expires_at > ?2 RETURNING ${cols}`)
    .bind(id, now).first();
  if (!row) row = await env.DB.prepare(`SELECT ${cols} FROM pastes WHERE id = ?1 AND burn = 0 AND expires_at > ?2`).bind(id, now).first();
  if (!row) return fail(404, 'gone');
  return json(200, { v: row.v, iv: row.iv, salt: row.salt, ct: row.ct, pw: !!row.pw, burn: !!row.burn, expiresAt: row.expires_at });
}

async function remove(request, env, url, id) {
  const bad = badWrite(request, url);
  if (bad) return bad;
  if (!(await allowed(env.READ_LIMIT, request))) return fail(429, 'slow-down', { 'Retry-After': '60' });
  const { body, error } = await readJson(request);
  if (error) return error;
  if (!body || typeof body.token !== 'string' || body.token.length !== 22) return fail(400, 'bad-token');
  const row = await env.DB.prepare('SELECT delete_hash FROM pastes WHERE id = ?1').bind(id).first();
  if (!row || !sameText(row.delete_hash, await sha256(body.token))) return fail(404, 'gone');
  await env.DB.prepare('DELETE FROM pastes WHERE id = ?1').bind(id).run();
  return json(200, { deleted: true });
}

// ---------------------------------------------------------------- breaches
// Breach watch (Passwords page, Watch tab) matches the visitor's sites against
// Have I Been Pwned's list of breached sites in the browser. This route only
// hands out that public list: it takes no input, so no site, username or
// password ever reaches it, and the page needs no new host in its CSP.
// The list (~900 breaches) is fetched from HIBP at most every few hours per
// Cloudflare location (Cache API) and trimmed to what the page shows.
// HIBP's breach data is CC BY 4.0; the page credits and links it.
export const BREACHES = {
  source: 'https://haveibeenpwned.com/api/v3/breaches',
  ttl: 6 * 3600, // seconds a copy is reused
};

export function trimBreaches(list) {
  if (!Array.isArray(list)) throw new Error('bad breach list');
  return list
    .filter((b) => b && typeof b.Domain === 'string' && b.Domain && !b.IsFabricated && !b.IsSpamList && !b.IsRetired)
    .map((b) => ({
      name: String(b.Name || ''),
      title: String(b.Title || b.Name || ''),
      domain: b.Domain.toLowerCase(),
      breachDate: String(b.BreachDate || ''),
      addedDate: String(b.AddedDate || ''),
      pwnCount: Number(b.PwnCount) || 0,
      dataClasses: Array.isArray(b.DataClasses) ? b.DataClasses.map(String).slice(0, 20) : [],
      verified: !!b.IsVerified,
    }));
}

async function breaches(request, env, ctx, url) {
  if (request.method !== 'GET') return fail(405, 'method-not-allowed', { Allow: 'GET' });
  if (!(await allowed(env.READ_LIMIT, request))) return fail(429, 'slow-down', { 'Retry-After': '60' });
  const cache = typeof caches !== 'undefined' ? caches.default : null;
  const key = new Request(url.origin + '/api/breaches?cache=1');
  const hit = cache && await cache.match(key);
  if (hit) return hit;
  let list;
  try {
    const res = await (env.BREACH_FETCH || fetch)(BREACHES.source, {
      headers: { 'User-Agent': 'Latchkey-breach-watch', Accept: 'application/json' },
    });
    if (!res.ok) return fail(502, 'upstream');
    list = trimBreaches(await res.json());
  } catch {
    return fail(502, 'upstream');
  }
  const out = json(200, { updated: new Date(nowSeconds(env) * 1000).toISOString(), source: 'https://haveibeenpwned.com', licence: 'CC BY 4.0', breaches: list }, {
    'Cache-Control': `public, max-age=${BREACHES.ttl}`,
  });
  if (cache) {
    const put = cache.put(key, out.clone());
    if (ctx?.waitUntil) ctx.waitUntil(put); else await put;
  }
  return out;
}

async function api(request, env, url, ctx) {
  if (url.pathname === '/api/breaches') return breaches(request, env, ctx, url);
  if (!env.DB) return fail(503, 'not-configured');
  const parts = url.pathname.split('/').filter(Boolean); // ['api', 'paste', id?, action?]
  if (parts[1] !== 'paste' || parts.length > 4) return fail(404, 'not-found');
  const [, , id, action] = parts;
  const method = request.method;
  if (id !== undefined && !ID.test(id)) return fail(404, 'gone');
  await ensureSchema(env.DB);

  if (!id && method === 'POST') return create(request, env, url);
  if (id && !action && method === 'GET') return meta(request, env, id);
  if (id && action === 'read' && method === 'POST') return read(request, env, url, id);
  if (id && action === 'delete' && method === 'POST') return remove(request, env, url, id);
  return fail(405, 'method-not-allowed', { Allow: id && !action ? 'GET' : 'POST' });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === '/api' || url.pathname.startsWith('/api/')) {
      try { return await api(request, env, url, ctx); } catch (e) {
        console.error('api error', e && e.message);
        return fail(500, 'server-error');
      }
    }
    // Anything else that reaches the Worker (a path with no file) goes back to
    // the static assets, so 404s and redirects behave as before.
    return env.ASSETS ? env.ASSETS.fetch(request) : new Response('Not found', { status: 404 });
  },
};
