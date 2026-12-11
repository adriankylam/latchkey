// The service worker runs under the CSP that _headers gives /sw.js. Every
// other origin it fetches must be in that policy's connect-src, or the fetch
// fails for returning visitors (this broke the shared stylesheet, and with it
// the app switcher, in December 2026).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const headers = fs.readFileSync(new URL('../public/_headers', import.meta.url), 'utf8');
const own = fs.readFileSync(new URL('../public/sw.js', import.meta.url), 'utf8');
// sw.js loads the shared engine (importScripts), which runs under the same policy.
const imported = [...own.matchAll(/importScripts\('([^']+)'\)/g)].map((m) => m[1]);
const sw = own + imported.map((p) => fs.readFileSync(new URL('../public' + p, import.meta.url), 'utf8')).join('\n');

function swPolicy() {
  const lines = headers.split('\n');
  const at = lines.findIndex((l) => l.trim() === '/sw.js');
  assert.ok(at >= 0, '_headers has a /sw.js rule');
  for (let i = at + 1; i < lines.length && /^\s/.test(lines[i]); i++) {
    const m = lines[i].match(/^\s+Content-Security-Policy:\s*(.+)$/i);
    if (m) return m[1];
  }
  assert.fail('/sw.js has a Content-Security-Policy');
}

test('the service worker CSP lets sw.js load the shared engine', () => {
  const policy = swPolicy();
  assert.ok(imported.length, 'sw.js loads the shared engine');
  const scripts = (policy.match(/script-src ([^;]+)/) || [, ''])[1].split(/\s+/);
  assert.ok(scripts.includes("'self'"), "/sw.js needs script-src 'self' for importScripts");
});

test('the service worker CSP allows every origin sw.js fetches', () => {
  const policy = swPolicy();
  const connect = (policy.match(/connect-src ([^;]+)/) || [, ''])[1].split(/\s+/);
  const origins = [...new Set([...sw.matchAll(/https:\/\/[a-z0-9.-]+/gi)].map((m) => m[0]))];
  assert.ok(origins.includes('https://adrianlam.com'), 'sw.js still handles the live shared stylesheet');
  for (const origin of origins) assert.ok(connect.includes(origin), `connect-src for /sw.js lacks ${origin}`);
});
