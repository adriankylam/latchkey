// The Paste tool: the Worker API (src/worker.js) against a real SQLite
// stand-in for D1, and the browser encryption (public/paste/js/crypto.*.js)
// with Node's Web Crypto.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import worker, { LIMITS, resetSchemaCache } from '../src/worker.js';
import * as pc from '../public/paste/js/crypto.1.0.0.js';
import { fakeD1 } from './fake-d1.mjs';

const ORIGIN = 'https://keys.adrianlam.com';
let clock = 1_800_000_000;

function setup(extra = {}) {
  resetSchemaCache();
  return { DB: fakeD1(), NOW: () => clock, ...extra };
}
function call(env, method, path, { body, origin = ORIGIN, type = 'application/json', headers = {} } = {}) {
  const h = { ...headers };
  if (origin) h.Origin = origin;
  if (body !== undefined) h['Content-Type'] = type;
  return worker.fetch(new Request(ORIGIN + path, { method, headers: h, body: body === undefined ? undefined : (typeof body === 'string' ? body : JSON.stringify(body)) }), env);
}
async function create(env, text = 'hello', opts = {}, expires = 3600) {
  const { paste, key } = await pc.encryptPaste(text, opts);
  const res = await call(env, 'POST', '/api/paste', { body: { ...paste, expires } });
  assert.equal(res.status, 201, await res.clone().text());
  return { ...(await res.json()), key };
}

test('a paste round-trips: create, check flags, read, decrypt', async () => {
  const env = setup();
  const text = 'Wi-Fi: correct horse battery staple 🐴\nline two';
  const made = await create(env, text);
  assert.match(made.id, /^[A-Za-z0-9_-]{22}$/);
  assert.equal(made.expiresAt, clock + 3600);

  const m = await call(env, 'GET', `/api/paste/${made.id}`, { origin: null });
  assert.equal(m.status, 200);
  assert.deepEqual(await m.json(), { pw: false, burn: false, expiresAt: clock + 3600 });

  const r = await call(env, 'POST', `/api/paste/${made.id}/read`);
  assert.equal(r.status, 200);
  const stored = await r.json();
  assert.equal(await pc.decryptPaste(stored, made.key), text);
  // A normal paste can be read again.
  assert.equal((await call(env, 'POST', `/api/paste/${made.id}/read`)).status, 200);
});

test('the server never holds the plaintext or the key', async () => {
  const env = setup();
  const made = await create(env, 'top secret marker text');
  const row = env.DB.sqlite.prepare('SELECT * FROM pastes').get();
  const dump = JSON.stringify(row);
  assert.ok(!dump.includes('secret marker'));
  assert.ok(!dump.includes(made.key));
  assert.ok(!dump.includes(made.deleteToken), 'only a hash of the delete token is stored');
});

test('burn after reading: only the first reader gets it, and checking flags does not burn it', async () => {
  const env = setup();
  const made = await create(env, 'once', { burn: true });
  for (let i = 0; i < 3; i++) assert.equal((await call(env, 'GET', `/api/paste/${made.id}`)).status, 200);
  const reads = await Promise.all([1, 2, 3].map(() => call(env, 'POST', `/api/paste/${made.id}/read`)));
  assert.deepEqual(reads.map((r) => r.status).sort(), [200, 404, 404]);
  const ok = reads.find((r) => r.status === 200);
  assert.equal(await pc.decryptPaste(await ok.json(), made.key), 'once');
  assert.equal((await call(env, 'GET', `/api/paste/${made.id}`)).status, 404);
  assert.equal(env.DB.sqlite.prepare('SELECT count(*) AS n FROM pastes').get().n, 0);
});

test('passwords: needed to decrypt, wrong one fails, flags are tamper-evident', async () => {
  const env = setup();
  const made = await create(env, 'with pw', { password: 'hunter2' });
  const meta = await (await call(env, 'GET', `/api/paste/${made.id}`)).json();
  assert.equal(meta.pw, true);
  const stored = await (await call(env, 'POST', `/api/paste/${made.id}/read`)).json();
  assert.equal(await pc.decryptPaste(stored, made.key, 'hunter2'), 'with pw');
  await assert.rejects(pc.decryptPaste(stored, made.key, 'hunter3'), /wrong-key/);
  await assert.rejects(pc.decryptPaste(stored, made.key, ''), /wrong-key/);
  await assert.rejects(pc.decryptPaste({ ...stored, burn: true }, made.key, 'hunter2'), /wrong-key/);
  const other = (await pc.encryptPaste('x')).key;
  await assert.rejects(pc.decryptPaste(stored, other, 'hunter2'), /wrong-key/);
});

test('expired pastes are gone, and the next new paste deletes them', async () => {
  const env = setup();
  const made = await create(env, 'short', {}, 300);
  clock += 299;
  assert.equal((await call(env, 'GET', `/api/paste/${made.id}`)).status, 200);
  clock += 1;
  assert.equal((await call(env, 'GET', `/api/paste/${made.id}`)).status, 404);
  assert.equal((await call(env, 'POST', `/api/paste/${made.id}/read`)).status, 404);
  await create(env, 'next');
  assert.equal(env.DB.sqlite.prepare('SELECT count(*) AS n FROM pastes').get().n, 1);
});

test('the stored-bytes total follows creates, burns, deletes and expiry', async () => {
  const env = setup();
  const sum = () => env.DB.sqlite.prepare('SELECT COALESCE(SUM(LENGTH(ct)), 0) AS n FROM pastes').get().n;
  const total = () => env.DB.sqlite.prepare("SELECT n FROM totals WHERE k = 'bytes'").get().n;
  const a = await create(env, 'one');
  const b = await create(env, 'two', { burn: true });
  await create(env, 'three', {}, 300);
  assert.equal(total(), sum());
  await call(env, 'POST', `/api/paste/${b.id}/read`);
  assert.equal(total(), sum());
  await call(env, 'POST', `/api/paste/${a.id}/delete`, { body: { token: a.deleteToken } });
  assert.equal(total(), sum());
  clock += 600;
  await create(env, 'four');
  assert.equal(total(), sum());
  assert.equal(env.DB.sqlite.prepare('SELECT count(*) AS n FROM pastes').get().n, 1);
});

test('a database made before the total existed is counted once', async () => {
  const env = setup();
  await create(env, 'old one');
  await create(env, 'old two');
  const sum = env.DB.sqlite.prepare('SELECT SUM(LENGTH(ct)) AS n FROM pastes').get().n;
  env.DB.sqlite.exec("DROP TRIGGER pastes_bytes_add; DROP TRIGGER pastes_bytes_drop; DELETE FROM totals;");
  resetSchemaCache();
  await create(env, 'new');
  const now = env.DB.sqlite.prepare('SELECT SUM(LENGTH(ct)) AS n FROM pastes').get().n;
  assert.ok(now > sum);
  assert.equal(env.DB.sqlite.prepare("SELECT n FROM totals WHERE k = 'bytes'").get().n, now);
});

test('there is no cron trigger (the account has no free slot)', () => {
  const cfg = fs.readFileSync(new URL('../wrangler.jsonc', import.meta.url), 'utf8').replace(/^\s*\/\/.*$/gm, '');
  assert.match(cfg, /"crons":\s*\[\s*\]/);
  assert.equal(typeof worker.scheduled, 'undefined');
});

test('the sender can delete with the token, nobody else can', async () => {
  const env = setup();
  const made = await create(env);
  const wrong = await call(env, 'POST', `/api/paste/${made.id}/delete`, { body: { token: 'A'.repeat(22) } });
  assert.equal(wrong.status, 404);
  const ok = await call(env, 'POST', `/api/paste/${made.id}/delete`, { body: { token: made.deleteToken } });
  assert.equal(ok.status, 200);
  assert.equal((await call(env, 'GET', `/api/paste/${made.id}`)).status, 404);
});

test('rejects bad input', async () => {
  const env = setup();
  const { paste } = await pc.encryptPaste('x');
  const good = { ...paste, expires: 3600 };
  const cases = [
    [{ ...good, expires: 0 }, 400], [{ ...good, expires: 31536000 }, 400], [{ ...good, v: 2 }, 400],
    [{ ...good, iv: 'short' }, 400], [{ ...good, salt: '!'.repeat(22) }, 400], [{ ...good, pw: 'yes' }, 400],
    [{ ...good, ct: 'A'.repeat(LIMITS.maxCiphertext + 1) }, 413], [[1, 2], 400], ['{not json', 400],
  ];
  for (const [body, status] of cases) {
    const res = await call(env, 'POST', '/api/paste', { body });
    assert.equal(res.status, status, JSON.stringify(body).slice(0, 80));
  }
  assert.equal((await call(env, 'POST', '/api/paste', { body: good, origin: 'https://evil.example' })).status, 403);
  assert.equal((await call(env, 'POST', '/api/paste', { body: good, origin: null })).status, 403);
  assert.equal((await call(env, 'POST', '/api/paste', { body: JSON.stringify(good), type: 'text/plain' })).status, 415);
  assert.equal((await call(env, 'POST', '/api/paste/AAAAAAAAAAAAAAAAAAAAAA/read', { origin: 'https://evil.example' })).status, 403);
  assert.equal((await call(env, 'GET', '/api/paste/not-an-id')).status, 404);
  assert.equal((await call(env, 'DELETE', '/api/paste/AAAAAAAAAAAAAAAAAAAAAA')).status, 405);
  assert.equal((await call(env, 'GET', '/api/other')).status, 404);
  assert.equal(env.DB.sqlite.prepare('SELECT count(*) AS n FROM pastes').get().n, 0);
});

test('without the database binding the API says it is not set up', async () => {
  const res = await call({}, 'GET', '/api/paste/AAAAAAAAAAAAAAAAAAAAAA');
  assert.equal(res.status, 503);
  assert.deepEqual(await res.json(), { error: 'not-configured', code: 'not-configured' });
});

test('rate limits answer 429 when the limiter says no', async () => {
  const no = { limit: async () => ({ success: false }) };
  const env = setup({ CREATE_LIMIT: no, READ_LIMIT: no });
  const { paste } = await pc.encryptPaste('x');
  assert.equal((await call(env, 'POST', '/api/paste', { body: { ...paste, expires: 300 } })).status, 429);
  assert.equal((await call(env, 'GET', '/api/paste/AAAAAAAAAAAAAAAAAAAAAA')).status, 429);
});

test('API responses are locked down and never cached', async () => {
  const res = await call(setup(), 'GET', '/api/paste/AAAAAAAAAAAAAAAAAAAAAA');
  assert.equal(res.headers.get('Cache-Control'), 'no-store');
  assert.match(res.headers.get('Content-Security-Policy'), /default-src 'none'/);
  assert.equal(res.headers.get('X-Content-Type-Options'), 'nosniff');
  assert.equal(res.headers.get('Access-Control-Allow-Origin'), null);
});

test('non-API paths go to the static files', async () => {
  let asked = null;
  const env = { ASSETS: { fetch: async (req) => { asked = new URL(req.url).pathname; return new Response('static'); } } };
  const res = await worker.fetch(new Request(ORIGIN + '/nope'), env);
  assert.equal(await res.text(), 'static');
  assert.equal(asked, '/nope');
});

test('links: fragment parsing and size limit', async () => {
  const { key } = await pc.encryptPaste('x');
  const id = 'abcdefghijklmnopqrstuv';
  assert.deepEqual(pc.parseFragment(pc.linkFor('', id, key)), { id, key });
  assert.equal(pc.parseFragment('#generate'), null);
  assert.equal(pc.parseFragment(''), null);
  await assert.rejects(pc.encryptPaste('a'.repeat(pc.MAX_TEXT_BYTES + 1)), /too-large/);
  await assert.rejects(pc.encryptPaste(''), /empty/);
  // The biggest allowed paste still fits the server's limit.
  const big = await pc.encryptPaste('€'.repeat(Math.floor(pc.MAX_TEXT_BYTES / 3)));
  assert.ok(big.paste.ct.length <= LIMITS.maxCiphertext, `${big.paste.ct.length}`);
});

test('wrangler.jsonc runs the Worker only for /api/*', () => {
  const cfg = fs.readFileSync(new URL('../wrangler.jsonc', import.meta.url), 'utf8');
  assert.match(cfg, /"run_worker_first":\s*\["\/api\/\*"\]/);
  assert.match(cfg, /"main":\s*"src\/worker\.js"/);
  assert.match(cfg, /"workers_dev":\s*false/);
});

test('new pastes are refused with 507 full once live pastes reach the storage cap', async () => {
  const env = setup();
  const saved = LIMITS.maxStored;
  try {
    await create(env, 'first');
    const used = (await env.DB.prepare('SELECT SUM(LENGTH(ct)) AS n FROM pastes').first()).n;
    LIMITS.maxStored = used + 10;
    const { paste } = await pc.encryptPaste('second paste is longer than ten characters');
    const res = await call(env, 'POST', '/api/paste', { body: { ...paste, expires: 300 } });
    assert.equal(res.status, 507);
    assert.equal((await res.json()).code, 'full');
    // Expired pastes don't count.
    clock += 7200;
    await create(env, 'after expiry');
  } finally {
    LIMITS.maxStored = saved;
  }
});

test("Kennel's cost guard pauses new pastes (opening still works), and fails open", async () => {
  const { resetGuardCache } = await import('../src/lib/guard.js');
  resetGuardCache();
  const env = setup({ GUARD: { flags: async () => ({}) } });
  const made = await create(env);
  resetGuardCache();
  const until = new Date(Date.now() + 2 * 3600e3).toISOString();
  const paused = { ...env, GUARD: { flags: async () => ({ 'latchkey:paste-new': { until, reason: 'D1 rows read at 85%', by: 'auto' } }) } };
  const { paste } = await pc.encryptPaste('later', {});
  const res = await call(paused, 'POST', '/api/paste', { body: { ...paste, expires: 3600 } });
  assert.equal(res.status, 429);
  assert.equal((await res.json()).code, 'slow-down');
  assert.ok(Number(res.headers.get('Retry-After')) > 60);
  assert.equal((await call(paused, 'GET', `/api/paste/${made.id}`, { origin: null })).status, 200);
  resetGuardCache();
  const broken = { ...env, GUARD: { flags: async () => { throw new Error('no entrypoint'); } } };
  assert.equal((await call(broken, 'POST', '/api/paste', { body: { ...paste, expires: 3600 } })).status, 201);
  resetGuardCache();
});
