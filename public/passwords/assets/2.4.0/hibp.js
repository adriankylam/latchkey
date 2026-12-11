// Breach lookup against Have I Been Pwned's Pwned Passwords range API.
//
// k-anonymity: the password is hashed with SHA-1 here in the browser and only
// the first 5 hex characters of the hash are sent. The API returns every
// known hash suffix sharing that prefix (several hundred) and the match is
// done locally. "Add-Padding: true" makes the API add fake zero-count
// entries so the response size doesn't hint at which prefix was asked for.

export const API = 'https://api.pwnedpasswords.com/range/';

export async function sha1Hex(text) {
  if (!globalThis.crypto?.subtle) {
    throw new Error('This browser can’t hash securely here. Open the page over https:// or localhost.');
  }
  const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

const cache = new Map(); // prefix -> response text, memory only, for this tab

export function clearCache() { cache.clear(); }

/** Parse a range response into a Map of suffix -> count, plus stats. */
export function parseRange(text) {
  const counts = new Map();
  let padded = 0;
  for (const line of text.split(/\r?\n/)) {
    const [suffix, n] = line.trim().split(':');
    if (!suffix || n === undefined) continue;
    const count = Number(n);
    if (count === 0) { padded++; continue; }
    counts.set(suffix.toUpperCase(), count);
  }
  return { counts, padded };
}

/**
 * Look a password (or its SHA-1, as hash) up. Returns details for the privacy panel as well as the
 * count. Throws on network/API errors with a readable message.
 */
export async function checkPassword(password, { signal, fetchImpl = fetch, hash: given } = {}) {
  // Breach watch passes a hash it already made, so it never keeps passwords.
  const hash = given ?? await sha1Hex(password);
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);
  const url = API + prefix;
  const started = performance.now();
  let entry = cache.get(prefix);
  const cached = entry !== undefined;
  if (!cached) {
    const request = (withPadding) => fetchImpl(url, {
      signal,
      headers: withPadding ? { 'Add-Padding': 'true' } : {},
      referrerPolicy: 'no-referrer',
      credentials: 'omit',
      cache: 'no-store',
    });
    let res;
    let paddingRequested = true;
    try {
      res = await request(true);
    } catch (e) {
      if (e.name === 'AbortError') throw e;
      // The padding header triggers a CORS preflight. If that is what failed,
      // a plain request still works and is still k-anonymous.
      try {
        res = await request(false);
        paddingRequested = false;
      } catch (e2) {
        if (e2.name === 'AbortError') throw e2;
        throw new Error(globalThis.navigator?.onLine === false ? 'You’re offline, so the breach check can’t run.' : 'Couldn’t reach Have I Been Pwned. Check your connection and try again.');
      }
    }
    if (res.status === 429) throw new Error('Have I Been Pwned is rate-limiting requests. Wait a moment and try again.');
    if (!res.ok) throw new Error(`Have I Been Pwned returned an error (${res.status}). Try again later.`);
    entry = { text: await res.text(), paddingRequested };
    cache.set(prefix, entry);
  }
  const text = entry.text;
  const { counts, padded } = parseRange(text);
  const count = counts.get(suffix) ?? 0;
  return {
    count,
    hash,
    prefix,
    suffix,
    url,
    cached,
    paddingRequested: entry.paddingRequested,
    ms: Math.round(performance.now() - started),
    bytes: new TextEncoder().encode(text).length,
    realEntries: counts.size,
    paddedEntries: padded,
  };
}
