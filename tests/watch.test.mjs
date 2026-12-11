// Breach watch (Passwords page, Watch tab): the export reader and checks in
// public/passwords/assets/<version>/watch.js, and the Worker's /api/breaches.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import * as w from '../public/passwords/assets/2.4.0/watch.js';
import * as hibp from '../public/passwords/assets/2.4.0/hibp.js';
import worker, { trimBreaches } from '../src/worker.js';

const sha1 = (s) => createHash('sha1').update(s).digest('hex').toUpperCase();

test('CSV parser handles quotes, commas, newlines, CRLF and a BOM', () => {
  const rows = w.parseCsv('﻿a,b,c\r\n"x, y","he said ""hi""","line1\nline2"\r\n\r\nlast,,\n');
  assert.deepEqual(rows, [['a', 'b', 'c'], ['x, y', 'he said "hi"', 'line1\nline2'], ['last', '', '']]);
});

test('reads Bitwarden, Chrome, Firefox and 1Password exports and keeps only hashes', async () => {
  const exports = {
    bitwarden: 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Adobe,,,0,https://account.adobe.com/login,me@x.com,hunter2-secret,\n',
    chrome: 'name,url,username,password,note\naccount.adobe.com,https://account.adobe.com/,me@x.com,hunter2-secret,\n',
    firefox: '"url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"\n"https://account.adobe.com","me@x.com","hunter2-secret",,"",{x},1500000000000,1500000000000,1300000000000\n',
    onepassword: 'Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nAdobe,www.adobe.com,me@x.com,hunter2-secret,,false,false,,\n',
  };
  for (const [name, csv] of Object.entries(exports)) {
    const { entries } = await w.readExport(csv);
    assert.equal(entries.length, 1, name);
    const e = entries[0];
    assert.equal(e.site, 'adobe.com', name);
    assert.equal(e.user, 'me@x.com', name);
    assert.equal(e.hash, sha1('hunter2-secret'), name);
    assert.ok(!JSON.stringify(e).includes('hunter2'), `${name}: the password itself must not be kept`);
  }
  const ff = (await w.readExport(exports.firefox)).entries[0];
  assert.equal(ff.changed.toISOString(), new Date(1300000000000).toISOString());
});

test('a file without a password column, or too many rows, is refused with a sentence', async () => {
  await assert.rejects(w.readExport('name,url\na,b\n'), /No password column/);
  await assert.rejects(w.readExport('password\n' + 'x\n'.repeat(11), { maxRows: 10 }), /checks up to 10/);
  const { entries, skipped } = await w.readExport('name,password\na,\nb,pw\n');
  assert.equal(entries.length, 1);
  assert.equal(skipped, 1);
});

test('host and site names', () => {
  assert.equal(w.hostOf('https://WWW.Example.com/login?x'), 'example.com');
  assert.equal(w.hostOf('login.example.com.au'), 'login.example.com.au');
  assert.equal(w.hostOf('androidapp://com.example'), '');
  assert.equal(w.hostOf('192.168.1.1'), '');
  assert.equal(w.hostOf('localhost'), '');
  assert.equal(w.siteOf('login.example.com.au'), 'example.com.au');
  assert.equal(w.siteOf('a.b.example.co.uk'), 'example.co.uk');
  assert.equal(w.siteOf('mail.yahoo.com'), 'yahoo.com');
  assert.equal(w.cleanSite('  https://www.Linkedin.com/feed '), 'linkedin.com');
  assert.equal(w.cleanSite('not a site'), '');
});

test('reuse, pwned counts, site breaches and before/after the last change', async () => {
  const csv = 'name,url,username,password,modifyTime\n'
    + 'Adobe,https://adobe.com,a,same-password,1700000000\n'   // changed 2023, breach 2013 -> before
    + 'Yahoo,https://login.yahoo.com,b,same-password,\n'        // reused, no change date
    + 'Safe,https://safe.example,c,unique-and-long-pass,\n'
    + 'Short,https://short.example,d,abc,\n';
  const { entries } = await w.readExport(csv);
  w.markReuse(entries);
  assert.deepEqual(entries.map((e) => e.reuse), [1, 1, 0, 0]);
  const pwned = new Set([sha1('abc')]);
  const seen = [];
  const { requests } = await w.checkPwned(entries, { checkHash: async (h) => { seen.push(h); return pwned.has(h) ? 42 : 0; } });
  assert.equal(requests, 3, 'each distinct password is looked up once');
  assert.deepEqual(entries.map((e) => e.pwned), [0, 0, 0, 42]);
  const byDomain = w.indexBreaches([
    { title: 'Adobe', domain: 'adobe.com', breachDate: '2013-10-04', addedDate: '2013-12-04T00:00:00Z', pwnCount: 152445165, dataClasses: ['Passwords'] },
    { title: 'Yahoo', domain: 'yahoo.com', breachDate: '2012-07-11', addedDate: '2013-12-04T00:00:00Z', pwnCount: 453427, dataClasses: ['Passwords'] },
    { title: 'Nameless', domain: '', breachDate: '2020-01-01' },
  ]);
  w.markSiteBreaches(entries, byDomain);
  assert.equal(entries[0].breaches[0].since, 'before');
  assert.equal(entries[1].breaches[0].since, 'unknown', 'subdomains match their parent site');
  assert.equal(entries[2].breaches.length, 0);
  const sum = w.summarise(entries);
  assert.deepEqual(sum, { total: 4, pwned: 1, reused: 2, siteBreached: 1, short: 1, fine: 1 });
  assert.ok(w.riskOf(entries[3]) > w.riskOf(entries[1]));
});

test('hibpCheckHash sends only a 5-character prefix and matches the suffix locally', async () => {
  hibp.clearCache();
  const hash = sha1('password1');
  let url;
  const fake = async (u) => { url = u; return { ok: true, status: 200, text: async () => `${hash.slice(5)}:2427158\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\n` }; };
  assert.equal(await w.hibpCheckHash(fake)(hash), 2427158);
  assert.equal(url, `https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`);
});

test('watched sites: new breaches are the ones added since the last look', () => {
  const byDomain = w.indexBreaches([
    { title: 'Old', domain: 'example.com', breachDate: '2019-01-01', addedDate: '2019-02-01T00:00:00Z', dataClasses: [] },
    { title: 'Fresh', domain: 'example.com', breachDate: '2026-11-01', addedDate: '2026-12-01T00:00:00Z', dataClasses: ['Passwords'] },
    { title: 'Other', domain: 'other.com', breachDate: '2026-11-01', addedDate: '2026-12-01T00:00:00Z', dataClasses: [] },
  ]);
  const rows = w.watchReport(['example.com'], byDomain, '2026-06-01T00:00:00Z');
  assert.deepEqual(rows.map((r) => [r.breach.title, r.isNew]), [['Fresh', true], ['Old', false]]);
  assert.ok(w.watchReport(['example.com'], byDomain, null).every((r) => !r.isNew), 'nothing is "new" before a first look');
});

const HIBP_SAMPLE = [
  { Name: 'Adobe', Title: 'Adobe', Domain: 'adobe.com', BreachDate: '2013-10-04', AddedDate: '2013-12-04T00:00:00Z', PwnCount: 152445165, Description: '<a href="x">long html</a>', DataClasses: ['Email addresses', 'Passwords'], IsVerified: true, IsFabricated: false, IsSpamList: false, IsRetired: false, LogoPath: 'x.png' },
  { Name: 'Spam', Title: 'Spam', Domain: 'spam.example', IsSpamList: true, DataClasses: [] },
  { Name: 'Fake', Title: 'Fake', Domain: 'fake.example', IsFabricated: true, DataClasses: [] },
  { Name: 'NoDomain', Title: 'No domain', Domain: '', DataClasses: [] },
];

test('trimBreaches keeps real, domain-linked breaches and drops descriptions', () => {
  const out = trimBreaches(HIBP_SAMPLE);
  assert.equal(out.length, 1);
  assert.deepEqual(out[0], { name: 'Adobe', title: 'Adobe', domain: 'adobe.com', breachDate: '2013-10-04', addedDate: '2013-12-04T00:00:00Z', pwnCount: 152445165, dataClasses: ['Email addresses', 'Passwords'], verified: true });
  assert.throws(() => trimBreaches({}));
});

test('/api/breaches serves the trimmed public list and takes no input', async () => {
  let asked;
  const env = { BREACH_FETCH: async (u, init) => { asked = { u, init }; return new Response(JSON.stringify(HIBP_SAMPLE), { status: 200 }); }, NOW: () => 1_800_000_000 };
  const res = await worker.fetch(new Request('https://keys.adrianlam.com/api/breaches'), env);
  assert.equal(res.status, 200);
  assert.equal(asked.u, 'https://haveibeenpwned.com/api/v3/breaches');
  assert.ok(asked.init.headers['User-Agent']);
  assert.match(res.headers.get('Cache-Control'), /public, max-age=\d+/);
  const body = await res.json();
  assert.equal(body.breaches.length, 1);
  assert.equal(body.licence, 'CC BY 4.0');
  assert.equal(body.updated, new Date(1_800_000_000_000).toISOString());
  // Works without the Paste database.
  assert.equal((await worker.fetch(new Request('https://keys.adrianlam.com/api/breaches', { method: 'POST' }), env)).status, 405);
  const down = { BREACH_FETCH: async () => new Response('nope', { status: 503 }) };
  const r2 = await worker.fetch(new Request('https://keys.adrianlam.com/api/breaches'), down);
  assert.equal(r2.status, 502);
  assert.equal((await r2.json()).code, 'upstream');
  const limited = { ...env, READ_LIMIT: { limit: async () => ({ success: false }) } };
  assert.equal((await worker.fetch(new Request('https://keys.adrianlam.com/api/breaches'), limited)).status, 429);
});
