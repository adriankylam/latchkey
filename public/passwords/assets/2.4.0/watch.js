// Breach watch: the logic behind the Watch tab, with no DOM so it can be
// tested in Node.
//
// It reads a password manager's CSV export in this browser and checks it in
// three ways, none of which sends a password, a username or a site anywhere:
//   1. Each password against Pwned Passwords (hibp.js: only the first 5
//      characters of its SHA-1 hash leave the browser).
//   2. Passwords used on more than one site (compared by hash, here).
//   3. Each site against Have I Been Pwned's public list of breached sites.
//      The whole list is downloaded (through this site's /api/breaches, which
//      caches it) and matched here, so no site name is ever looked up.
// Passwords are hashed as soon as the file is read and only the hashes are
// kept, in memory, until the tab is cleared.

import { sha1Hex, checkPassword } from './hibp.js';

// ---------------------------------------------------------------- CSV

/** RFC 4180 CSV: quoted fields, "" escapes, CRLF or LF, newlines inside quotes. */
export function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = '';
  let quoted = false;
  let i = 0;
  if (text.charCodeAt(0) === 0xfeff) i = 1; // byte-order mark
  for (; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"') {
        if (text[i + 1] === '"') { field += '"'; i++; } else quoted = false;
      } else field += c;
    } else if (c === '"') quoted = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(field); field = '';
      if (row.length > 1 || row[0] !== '') rows.push(row);
      row = [];
    } else field += c;
  }
  row.push(field);
  if (row.length > 1 || row[0] !== '') rows.push(row);
  return rows;
}

// Header names used by common password managers' exports (lower-cased).
// Bitwarden: name, login_uri, login_username, login_password
// Chrome/Edge/Brave: name, url, username, password
// Firefox: url, username, password, timePasswordChanged (ms)
// 1Password, Apple Passwords: Title, URL/Url, Username, Password
// LastPass: url, username, password, name
// KeePass/KeePassXC: Title/Account, Username/Login Name, Password, URL/Web Site
// Proton Pass: name, url, username/email, password, modifyTime (s)
// Dashlane: title, url, username, password
const COLS = {
  name: ['name', 'title', 'account', 'item name'],
  url: ['login_uri', 'url', 'website', 'web site', 'login url', 'uri', 'urls'],
  username: ['login_username', 'username', 'login name', 'user name', 'login', 'email', 'user'],
  password: ['login_password', 'password', 'pass'],
  changed: ['timepasswordchanged', 'passwordmodifiedtime', 'modifytime', 'last modified', 'modified', 'revisiondate'],
};

export function detectColumns(header) {
  const h = header.map((x) => x.trim().toLowerCase());
  const out = {};
  for (const [key, names] of Object.entries(COLS)) {
    const idx = names.map((n) => h.indexOf(n)).find((j) => j >= 0);
    if (idx !== undefined) out[key] = idx;
  }
  // Proton Pass has both "email" and "username": prefer username when it's filled.
  out.email = h.indexOf('email');
  return out;
}

/** A date from an export: ms or s since 1970, or an ISO-ish string. */
export function parseDate(v) {
  if (v == null) return null;
  const s = String(v).trim();
  if (!s) return null;
  if (/^\d{9,13}$/.test(s)) {
    const n = Number(s);
    const ms = s.length >= 12 ? n : n * 1000;
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  const d = new Date(s);
  return Number.isNaN(d.getTime()) || d.getFullYear() < 1995 ? null : d;
}

/** Host name from a URL-ish string ("https://login.example.com/x", "example.com"). */
export function hostOf(v) {
  if (!v) return '';
  let s = String(v).trim().split(/[\s,]+/)[0];
  if (!s) return '';
  if (/^(androidapp|ios-app|chrome|about|file|data|javascript):/i.test(s)) return '';
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'https://' + s;
  try {
    const host = new URL(s).hostname.toLowerCase().replace(/^www\d?\./, '').replace(/\.$/, '');
    return /^[a-z0-9.-]+\.[a-z0-9-]{2,}$/.test(host) && !/^\d+(\.\d+){3}$/.test(host) ? host : '';
  } catch { return ''; }
}

// Second-level labels under which registrations sit one level deeper
// (example.com.au, example.co.uk). Short list on purpose: it only decides
// which name a site is grouped and shown under.
const SLD = new Set(['com', 'net', 'org', 'co', 'gov', 'edu', 'ac', 'id', 'asn', 'or', 'ne', 'go', 'gob', 'nic']);

/** The site a host belongs to: login.example.com.au -> example.com.au. */
export function siteOf(host) {
  const parts = host.split('.');
  if (parts.length <= 2) return host;
  const n = parts.length;
  const take = parts[n - 1].length === 2 && SLD.has(parts[n - 2]) ? 3 : 2;
  return parts.slice(-take).join('.');
}

/**
 * Read an export into entries. Passwords are hashed straight away and only
 * the SHA-1 is kept. Returns { entries, skipped, format } or throws with a
 * sentence when the file isn't a password export.
 */
export async function readExport(text, { maxRows = 5000 } = {}) {
  const rows = parseCsv(text);
  if (rows.length < 2) throw new Error('That file has no rows. Export your passwords as CSV and try again.');
  const cols = detectColumns(rows[0]);
  if (cols.password === undefined) throw new Error('No password column found. Use your password manager’s CSV export (it has a “password” column).');
  if (rows.length - 1 > maxRows) throw new Error(`That export has ${(rows.length - 1).toLocaleString('en-US')} rows. Breach watch checks up to ${maxRows.toLocaleString('en-US')} at a time.`);
  const entries = [];
  let skipped = 0;
  for (let r = 1; r < rows.length; r++) {
    const row = rows[r];
    const password = row[cols.password] ?? '';
    if (!password) { skipped++; continue; }
    const host = hostOf(row[cols.url]);
    const user = (row[cols.username] || (cols.email >= 0 ? row[cols.email] : '') || '').trim();
    const name = (row[cols.name] || '').trim();
    entries.push({
      id: entries.length,
      name: name || host || 'Untitled',
      host,
      site: host ? siteOf(host) : '',
      user,
      changed: cols.changed !== undefined ? parseDate(row[cols.changed]) : null,
      hash: await sha1Hex(password),
      length: [...password].length,
    });
  }
  return { entries, skipped, columns: cols };
}

// ---------------------------------------------------------------- checks

/** Mark reused passwords: entry.reuse = how many other entries share its hash. */
export function markReuse(entries) {
  const byHash = new Map();
  for (const e of entries) byHash.set(e.hash, (byHash.get(e.hash) || 0) + 1);
  for (const e of entries) e.reuse = byHash.get(e.hash) - 1;
  return entries;
}

/**
 * Check every distinct hash against Pwned Passwords, a few at a time.
 * checkHash(hash) -> count. onProgress(done, total) after each.
 */
export async function checkPwned(entries, { checkHash, concurrency = 6, onProgress, signal } = {}) {
  const hashes = [...new Set(entries.map((e) => e.hash))];
  const counts = new Map();
  let next = 0;
  let done = 0;
  const worker = async () => {
    while (next < hashes.length) {
      if (signal?.aborted) throw new DOMException('Stopped', 'AbortError');
      const h = hashes[next++];
      counts.set(h, await checkHash(h, signal));
      done++;
      onProgress?.(done, hashes.length);
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, hashes.length) }, worker));
  for (const e of entries) e.pwned = counts.get(e.hash) ?? 0;
  return { requests: hashes.length };
}

/** checkHash for checkPwned using hibp.js's range lookup (same cache and padding). */
export function hibpCheckHash(fetchImpl) {
  return async (hash, signal) => (await checkPassword(null, { signal, fetchImpl, hash })).count;
}

/** Index a breach list by domain. Breaches without a domain are left out. */
export function indexBreaches(list) {
  const byDomain = new Map();
  for (const b of list || []) {
    const d = String(b.domain || '').toLowerCase().replace(/^www\./, '');
    if (!d) continue;
    if (!byDomain.has(d)) byDomain.set(d, []);
    byDomain.get(d).push(b);
  }
  return byDomain;
}

/** Breaches for a host: its own domain or any parent domain (mail.yahoo.com -> yahoo.com). */
export function breachesFor(host, byDomain) {
  if (!host) return [];
  const out = [];
  const parts = host.split('.');
  for (let i = 0; i < parts.length - 1; i++) {
    const hit = byDomain.get(parts.slice(i).join('.'));
    if (hit) out.push(...hit);
  }
  return out;
}

/**
 * Attach site breaches to entries. Each match says whether the breach came
 * after the password was last changed (when the export has that date):
 * "after" means this password may well be in it, "before" means it was
 * changed since.
 */
export function markSiteBreaches(entries, byDomain) {
  for (const e of entries) {
    e.breaches = breachesFor(e.host, byDomain).map((b) => {
      const when = parseDate(b.breachDate);
      let since = 'unknown';
      if (e.changed && when) since = when > e.changed ? 'after' : 'before';
      return { ...b, since };
    });
  }
  return entries;
}

/** Risk order: breached password, then site breach after the last change, reuse, then the rest. */
export function riskOf(e) {
  let r = 0;
  if (e.pwned > 0) r += 100;
  if (e.breaches?.some((b) => b.since !== 'before')) r += 40;
  if (e.reuse > 0) r += 20;
  if (e.length < 10) r += 5;
  return r;
}

export function summarise(entries) {
  return {
    total: entries.length,
    pwned: entries.filter((e) => e.pwned > 0).length,
    reused: entries.filter((e) => e.reuse > 0).length,
    siteBreached: entries.filter((e) => e.breaches?.some((b) => b.since !== 'before')).length,
    short: entries.filter((e) => e.length < 10).length,
    fine: entries.filter((e) => riskOf(e) === 0).length,
  };
}

// ---------------------------------------------------------------- watched sites

/** Clean up a typed site name; '' if it isn't one. */
export function cleanSite(v) {
  const host = hostOf(v);
  return host ? siteOf(host) : '';
}

/**
 * Breaches on watched sites. `seen` is the ISO time of the last look; a
 * breach counts as new when Have I Been Pwned added it after that.
 */
export function watchReport(sites, byDomain, seen) {
  const since = seen ? new Date(seen) : null;
  const rows = [];
  for (const site of sites) {
    for (const b of breachesFor(site, byDomain)) {
      const added = parseDate(b.addedDate);
      rows.push({ site, breach: b, isNew: !!(since && added && added > since) });
    }
  }
  rows.sort((a, b) => (b.isNew - a.isNew) || String(b.breach.breachDate).localeCompare(String(a.breach.breachDate)));
  return rows;
}
