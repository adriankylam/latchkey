// Password strength estimation, zxcvbn-style.
//
// The approach follows Dan Wheeler's zxcvbn (MIT, Dropbox): find every
// pattern an attacker would try (dictionary words, l33t, keyboard walks,
// repeats, sequences, years, dates), estimate how many guesses each needs,
// then pick the combination of patterns that covers the whole password with
// the fewest total guesses. This is an independent ES-module implementation;
// the keyboard graphs and the English/name frequency lists come from zxcvbn,
// and the leaked-password list is the top 100,000 from SecLists.

import ADJACENCY from './adjacency.js';

export const MAX_ANALYZED = 128;
const MIN_GUESSES_BEFORE_GROWING_SEQUENCE = 10000;
const MIN_SUBMATCH_GUESSES_SINGLE_CHAR = 10;
const MIN_SUBMATCH_GUESSES_MULTI_CHAR = 50;
const BRUTEFORCE_CARDINALITY = 10;
const MIN_YEAR_SPACE = 20;
const REFERENCE_YEAR = new Date().getFullYear();
const MAX_DELTA = 5;

// ----- Dictionaries ---------------------------------------------------------

export const DICTIONARY_FILES = {
  passwords: 'data/passwords.txt',
  english: 'data/english.txt',
  names: 'data/names.txt',
};

/** Build a ranked dictionary (word -> rank, 1 = most common). */
export function rankedDictionary(words) {
  const map = new Map();
  let maxLen = 0;
  words.forEach((w, i) => {
    const word = w.trim().toLowerCase();
    if (!word || map.has(word)) return;
    map.set(word, i + 1);
    if (word.length > maxLen) maxLen = word.length;
  });
  map.maxLen = maxLen;
  return map;
}

let dictPromise;
export function loadDictionaries(fetchImpl = fetch) {
  dictPromise ??= Promise.all(
    Object.entries(DICTIONARY_FILES).map(async ([name, url]) => {
      const r = await fetchImpl(url);
      if (!r.ok) throw new Error(`Couldn’t load ${url} (${r.status})`);
      return [name, rankedDictionary((await r.text()).split(/\r?\n/))];
    }),
  ).then(Object.fromEntries).catch((e) => { dictPromise = undefined; throw e; });
  return dictPromise;
}

// ----- Helpers -------------------------------------------------------------

/** Lowercase without changing string length (some characters expand). */
function lowerSameLength(s) {
  let out = '';
  for (const c of s.split('')) {
    const l = c.toLowerCase();
    out += l.length === 1 ? l : c;
  }
  return out;
}

function nCk(n, k) {
  if (k > n) return 0;
  if (k === 0) return 1;
  let r = 1;
  for (let d = 1; d <= k; d++) { r *= n; r /= d; n -= 1; }
  return r;
}

const factorial = (n) => { let f = 1; for (let i = 2; i <= n; i++) f *= i; return f; };
const cap = (x) => (Number.isFinite(x) ? x : Number.MAX_VALUE);
const sortMatches = (ms) => ms.sort((a, b) => a.i - b.i || a.j - b.j);

// ----- Matching --------------------------------------------------------------

function dictionaryMatch(pw, dicts) {
  const out = [];
  const lower = lowerSameLength(pw);
  const n = pw.length;
  for (const [name, dict] of Object.entries(dicts)) {
    const maxLen = dict.maxLen ?? n;
    for (let i = 0; i < n; i++) {
      for (let j = i; j < n && j - i < maxLen; j++) {
        const word = lower.slice(i, j + 1);
        const rank = dict.get(word);
        if (rank !== undefined) {
          out.push({ pattern: 'dictionary', i, j, token: pw.slice(i, j + 1), matchedWord: word, rank, dictionaryName: name, reversed: false, l33t: false });
        }
      }
    }
  }
  return out;
}

function reverseDictionaryMatch(pw, dicts) {
  const rev = pw.split('').reverse().join('');
  const n = pw.length;
  return dictionaryMatch(rev, dicts)
    .filter((m) => m.token.length > 2)
    .map((m) => ({ ...m, token: pw.slice(n - 1 - m.j, n - m.i), reversed: true, i: n - 1 - m.j, j: n - 1 - m.i }));
}

const L33T_TABLE = {
  a: ['4', '@'], b: ['8'], c: ['(', '{', '[', '<'], e: ['3'], g: ['6', '9'],
  i: ['1', '!', '|'], l: ['1', '|', '7'], o: ['0'], s: ['$', '5'], t: ['+', '7'], x: ['%'], z: ['2'],
};

/** All ways to read the password's l33t characters back as letters (capped). */
function l33tSubs(pw) {
  const options = {}; // l33t char -> possible letters
  for (const [letter, subs] of Object.entries(L33T_TABLE)) {
    for (const s of subs) if (pw.includes(s)) (options[s] ??= []).push(letter);
  }
  let subsList = [{}];
  for (const [l33t, letters] of Object.entries(options)) {
    const next = [];
    for (const sub of subsList) {
      for (const letter of letters) next.push({ ...sub, [l33t]: letter });
      // Also allow leaving the character as is (e.g. a real "1").
      next.push({ ...sub });
    }
    subsList = next.slice(0, 512);
  }
  return subsList.filter((s) => Object.keys(s).length);
}

function l33tMatch(pw, dicts) {
  const out = [];
  const seen = new Set();
  for (const sub of l33tSubs(pw)) {
    const translated = pw.split('').map((c) => sub[c] ?? c).join('');
    for (const m of dictionaryMatch(translated, dicts)) {
      const token = pw.slice(m.i, m.j + 1);
      if (token.length <= 1) continue;
      if (lowerSameLength(token) === m.matchedWord) continue; // no substitution used
      const used = {};
      for (const [k, v] of Object.entries(sub)) if (token.includes(k)) used[k] = v;
      const key = `${m.i}:${m.j}:${m.dictionaryName}:${m.matchedWord}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ ...m, token, l33t: true, sub: used });
    }
  }
  return out;
}

const SHIFTED_RX = /[~!@#$%^&*()_+QWERTYUIOP{}|ASDFGHJKL:"ZXCVBNM<>?]/;
const GRAPH_STATS = Object.fromEntries(Object.entries(ADJACENCY).map(([name, g]) => {
  const keys = Object.keys(g);
  const degree = keys.reduce((s, k) => s + g[k].filter(Boolean).length, 0) / keys.length;
  return [name, { startingPositions: keys.length, averageDegree: degree }];
}));

function spatialMatch(pw) {
  const out = [];
  for (const [graphName, graph] of Object.entries(ADJACENCY)) {
    const shiftAware = graphName === 'qwerty' || graphName === 'dvorak';
    let i = 0;
    const n = pw.length;
    while (i < n - 1) {
      let j = i + 1;
      let lastDirection = null;
      let turns = 0;
      let shifted = shiftAware && SHIFTED_RX.test(pw[i]) ? 1 : 0;
      for (;;) {
        const prev = pw[j - 1];
        let found = false;
        if (j < n) {
          const cur = pw[j];
          const adjacents = graph[prev] ?? [];
          for (let dir = 0; dir < adjacents.length; dir++) {
            const adj = adjacents[dir];
            if (adj && adj.includes(cur)) {
              found = true;
              if (adj.indexOf(cur) === 1) shifted++;
              if (lastDirection !== dir) { turns++; lastDirection = dir; }
              break;
            }
          }
        }
        if (found) { j++; continue; }
        if (j - i > 2) {
          out.push({ pattern: 'spatial', i, j: j - 1, token: pw.slice(i, j), graph: graphName, turns, shiftedCount: shifted });
        }
        i = j;
        break;
      }
    }
  }
  return out;
}

function repeatMatch(pw, dicts) {
  const out = [];
  const greedy = /(.+)\1+/g;
  const lazy = /(.+?)\1+/g;
  const lazyAnchored = /^(.+?)\1+$/;
  let last = 0;
  while (last < pw.length) {
    greedy.lastIndex = lazy.lastIndex = last;
    const g = greedy.exec(pw);
    const l = lazy.exec(pw);
    if (!g) break;
    let match;
    let base;
    if (g[0].length > l[0].length) { match = g; base = lazyAnchored.exec(match[0])[1]; }
    else { match = l; base = match[1]; }
    const i = match.index;
    const j = i + match[0].length - 1;
    const baseAnalysis = mostGuessable(base, omnimatch(base, dicts));
    out.push({ pattern: 'repeat', i, j, token: match[0], baseToken: base, baseGuesses: baseAnalysis.guesses, baseSequence: baseAnalysis.sequence, repeatCount: match[0].length / base.length });
    last = j + 1;
  }
  return out;
}

function sequenceMatch(pw) {
  const out = [];
  if (pw.length <= 1) return out;
  const update = (i, j, delta) => {
    if ((j - i > 1 || Math.abs(delta) === 1) && Math.abs(delta) > 0 && Math.abs(delta) <= MAX_DELTA) {
      const token = pw.slice(i, j + 1);
      let name = 'unicode';
      let space = 26;
      if (/^[a-z]+$/.test(token)) { name = 'lower'; space = 26; }
      else if (/^[A-Z]+$/.test(token)) { name = 'upper'; space = 26; }
      else if (/^\d+$/.test(token)) { name = 'digits'; space = 10; }
      out.push({ pattern: 'sequence', i, j, token, sequenceName: name, sequenceSpace: space, ascending: delta > 0 });
    }
  };
  let i = 0;
  let lastDelta = null;
  for (let k = 1; k < pw.length; k++) {
    const delta = pw.charCodeAt(k) - pw.charCodeAt(k - 1);
    if (lastDelta === null) lastDelta = delta;
    if (delta === lastDelta) continue;
    const j = k - 1;
    update(i, j, lastDelta);
    i = j;
    lastDelta = delta;
  }
  update(i, pw.length - 1, lastDelta);
  return out;
}

function yearMatch(pw) {
  const out = [];
  const rx = /19\d\d|20\d\d/g;
  let m;
  while ((m = rx.exec(pw))) {
    out.push({ pattern: 'regex', regexName: 'recent_year', i: m.index, j: m.index + 3, token: m[0], year: Number(m[0]) });
  }
  return out;
}

const DATE_SPLITS = {
  4: [[1, 2], [2, 3]],
  5: [[1, 3], [2, 3]],
  6: [[1, 2], [2, 4], [4, 5]],
  7: [[1, 3], [2, 3], [4, 5], [4, 6]],
  8: [[2, 4], [4, 6]],
};

function mapIntsToDm([a, b]) {
  for (const [d, m] of [[a, b], [b, a]]) if (d >= 1 && d <= 31 && m >= 1 && m <= 12) return { day: d, month: m };
  return null;
}

const twoToFour = (y) => (y > 99 ? y : y > 50 ? y + 1900 : y + 2000);

function mapIntsToDmy(ints) {
  if (ints[1] > 31 || ints[1] <= 0) return null;
  let over12 = 0; let over31 = 0; let under1 = 0;
  for (const v of ints) {
    if ((v > 99 && v < 1000) || v > 2050) return null;
    if (v > 31) over31++;
    if (v > 12) over12++;
    if (v <= 0) under1++;
  }
  if (over31 >= 2 || over12 === 3 || under1 >= 2) return null;
  const splits = [[ints[2], ints.slice(0, 2)], [ints[0], ints.slice(1, 3)]];
  for (const [y, rest] of splits) {
    if (y >= 1000 && y <= 2050) {
      const dm = mapIntsToDm(rest);
      return dm ? { year: y, ...dm } : null;
    }
  }
  for (const [y, rest] of splits) {
    const dm = mapIntsToDm(rest);
    if (dm) return { year: twoToFour(y), ...dm };
  }
  return null;
}

function dateMatch(pw) {
  const out = [];
  const n = pw.length;
  for (let i = 0; i <= n - 4; i++) {
    for (let j = i + 3; j <= i + 7 && j < n; j++) {
      const token = pw.slice(i, j + 1);
      if (!/^\d{4,8}$/.test(token)) continue;
      const candidates = [];
      for (const [k, l] of DATE_SPLITS[token.length]) {
        const dmy = mapIntsToDmy([Number(token.slice(0, k)), Number(token.slice(k, l)), Number(token.slice(l))]);
        if (dmy) candidates.push(dmy);
      }
      if (!candidates.length) continue;
      const best = candidates.reduce((a, b) => (Math.abs(b.year - REFERENCE_YEAR) < Math.abs(a.year - REFERENCE_YEAR) ? b : a));
      out.push({ pattern: 'date', i, j, token, separator: '', ...best });
    }
  }
  const sepRx = /^(\d{1,4})([\s/\\_.-])(\d{1,2})\2(\d{1,4})$/;
  for (let i = 0; i <= n - 6; i++) {
    for (let j = i + 5; j <= i + 9 && j < n; j++) {
      const token = pw.slice(i, j + 1);
      const m = sepRx.exec(token);
      if (!m) continue;
      const dmy = mapIntsToDmy([Number(m[1]), Number(m[3]), Number(m[4])]);
      if (dmy) out.push({ pattern: 'date', i, j, token, separator: m[2], ...dmy });
    }
  }
  // Drop dates contained inside a longer date match.
  return out.filter((m) => !out.some((o) => o !== m && o.i <= m.i && o.j >= m.j && (o.i !== m.i || o.j !== m.j)));
}

export function omnimatch(pw, dicts) {
  const all = [
    ...dictionaryMatch(pw, dicts),
    ...reverseDictionaryMatch(pw, dicts),
    ...l33tMatch(pw, dicts),
    ...spatialMatch(pw),
    ...repeatMatch(pw, dicts),
    ...sequenceMatch(pw),
    ...yearMatch(pw),
    ...dateMatch(pw),
  ];
  return sortMatches(all);
}

// ----- Guess estimation -----------------------------------------------------

function uppercaseVariations(token) {
  if (/^[^A-Z]+$/.test(token) || token.toLowerCase() === token) return 1;
  for (const rx of [/^[A-Z][^A-Z]+$/, /^[^A-Z]+[A-Z]$/, /^[^a-z]+$/]) if (rx.test(token)) return 2;
  const U = [...token].filter((c) => /[A-Z]/.test(c)).length;
  const L = [...token].filter((c) => /[a-z]/.test(c)).length;
  let v = 0;
  for (let i = 1; i <= Math.min(U, L); i++) v += nCk(U + L, i);
  return v;
}

function l33tVariations(m) {
  if (!m.l33t) return 1;
  let v = 1;
  for (const [subbed, unsubbed] of Object.entries(m.sub)) {
    const chars = m.token.toLowerCase().split('');
    const S = chars.filter((c) => c === subbed).length;
    const U = chars.filter((c) => c === unsubbed).length;
    if (S === 0 || U === 0) v *= 2;
    else {
      let p = 0;
      for (let i = 1; i <= Math.min(U, S); i++) p += nCk(U + S, i);
      v *= p;
    }
  }
  return v;
}

function patternGuesses(m) {
  switch (m.pattern) {
    case 'bruteforce': {
      const g = cap(BRUTEFORCE_CARDINALITY ** m.token.length);
      return Math.max(g, m.token.length === 1 ? MIN_SUBMATCH_GUESSES_SINGLE_CHAR + 1 : MIN_SUBMATCH_GUESSES_MULTI_CHAR + 1);
    }
    case 'dictionary':
      m.uppercaseVariations = uppercaseVariations(m.token);
      m.l33tVariations = l33tVariations(m);
      return m.rank * m.uppercaseVariations * m.l33tVariations * (m.reversed ? 2 : 1);
    case 'spatial': {
      const { startingPositions: s, averageDegree: d } = GRAPH_STATS[m.graph];
      const L = m.token.length;
      const t = m.turns;
      let g = 0;
      for (let i = 2; i <= L; i++) {
        for (let j = 1; j <= Math.min(t, i - 1); j++) g += nCk(i - 1, j - 1) * s * d ** j;
      }
      if (m.shiftedCount) {
        const S = m.shiftedCount;
        const U = L - S;
        if (S === 0 || U === 0) g *= 2;
        else { let v = 0; for (let i = 1; i <= Math.min(S, U); i++) v += nCk(S + U, i); g *= v; }
      }
      return g;
    }
    case 'repeat':
      return m.baseGuesses * m.repeatCount;
    case 'sequence': {
      let base;
      if ('aAzZ019'.includes(m.token[0])) base = 4;
      else base = /\d/.test(m.token[0]) ? 10 : 26;
      if (!m.ascending) base *= 2;
      return base * m.token.length;
    }
    case 'regex':
      return Math.max(Math.abs(m.year - REFERENCE_YEAR), MIN_YEAR_SPACE);
    case 'date': {
      const g = Math.max(Math.abs(m.year - REFERENCE_YEAR), MIN_YEAR_SPACE) * 365;
      return m.separator ? g * 4 : g;
    }
    default:
      return 1;
  }
}

function estimateGuesses(m, pw) {
  if (m.guesses != null) return m.guesses;
  let min = 1;
  if (m.token.length < pw.length) min = m.token.length === 1 ? MIN_SUBMATCH_GUESSES_SINGLE_CHAR : MIN_SUBMATCH_GUESSES_MULTI_CHAR;
  m.guesses = cap(Math.max(patternGuesses(m), min));
  m.guessesLog10 = Math.log10(m.guesses);
  return m.guesses;
}

/**
 * Find the sequence of non-overlapping matches covering the password with
 * the fewest guesses; gaps are filled with brute-force segments.
 */
export function mostGuessable(pw, matches) {
  const n = pw.length;
  const byJ = Array.from({ length: n }, () => []);
  for (const m of matches) byJ[m.j].push(m);
  for (const list of byJ) list.sort((a, b) => a.i - b.i);
  const opt = {
    m: Array.from({ length: n }, () => new Map()),
    pi: Array.from({ length: n }, () => new Map()),
    g: Array.from({ length: n }, () => new Map()),
  };
  const update = (m, l) => {
    const k = m.j;
    let pi = estimateGuesses(m, pw);
    if (l > 1) pi = cap(pi * opt.pi[m.i - 1].get(l - 1));
    let g = cap(factorial(l) * pi);
    g = cap(g + MIN_GUESSES_BEFORE_GROWING_SEQUENCE ** (l - 1));
    for (const [compL, compG] of opt.g[k]) {
      if (compL > l) continue;
      if (compG <= g) return;
    }
    opt.g[k].set(l, g);
    opt.m[k].set(l, m);
    opt.pi[k].set(l, pi);
  };
  const bruteforce = (i, j) => ({ pattern: 'bruteforce', token: pw.slice(i, j + 1), i, j });
  const bruteforceUpdate = (k) => {
    update(bruteforce(0, k), 1);
    for (let i = 1; i <= k; i++) {
      const m = bruteforce(i, k);
      for (const [l, last] of opt.m[i - 1]) {
        if (last.pattern === 'bruteforce') continue;
        update(m, l + 1);
      }
    }
  };
  for (let k = 0; k < n; k++) {
    for (const m of byJ[k]) {
      if (m.i > 0) for (const l of [...opt.m[m.i - 1].keys()]) update(m, l + 1);
      else update(m, 1);
    }
    bruteforceUpdate(k);
  }
  if (n === 0) return { guesses: 1, guessesLog10: 0, sequence: [] };
  let bestL;
  let bestG = Infinity;
  for (const [l, g] of opt.g[n - 1]) if (g < bestG || bestL === undefined) { bestL = l; bestG = g; }
  const sequence = [];
  let k = n - 1;
  let l = bestL;
  while (k >= 0) {
    const m = opt.m[k].get(l);
    sequence.unshift(m);
    k = m.i - 1;
    l--;
  }
  return { guesses: bestG, guessesLog10: Math.log10(bestG), sequence };
}

// ----- Attack scenarios -----------------------------------------------------

export const SCENARIOS = [
  { id: 'online-throttled', name: 'Online, rate-limited', rate: 100 / 3600,
    detail: 'Guessing on a login page that locks out or slows down after failures (about 100 guesses an hour).' },
  { id: 'online', name: 'Online, no rate limit', rate: 10,
    detail: 'Guessing on a login page with no protection (about 10 guesses a second).' },
  { id: 'offline-slow', name: 'Stolen database, bcrypt', rate: 1e4,
    detail: 'A leaked database hashed with a slow algorithm like bcrypt (cost 12) or Argon2, attacked with a few GPUs (about 10 thousand guesses a second).' },
  { id: 'offline-fast', name: 'Stolen database, SHA-1', rate: 5e10,
    detail: 'A leaked database using a fast unsalted hash like SHA-1 or MD5, attacked with one modern GPU (about 50 billion guesses a second).' },
  { id: 'cluster', name: 'GPU cluster, fast hash', rate: 1e13,
    detail: 'A well-funded attacker with a rack of GPUs against a fast hash (about 10 trillion guesses a second).' },
];

const UNITS = [
  ['year', 31557600], ['month', 2629800], ['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1],
];

export function humanTime(seconds) {
  if (!Number.isFinite(seconds) || seconds > 4.35e17) return 'longer than the age of the universe';
  if (seconds < 1) return 'instantly';
  const years = seconds / 31557600;
  if (years >= 1e9) return `${Math.round(years / 1e9).toLocaleString('en-US')} billion years`;
  if (years >= 1e6) return `${Math.round(years / 1e6).toLocaleString('en-US')} million years`;
  if (years >= 1e3) return `${Math.round(years / 1e3).toLocaleString('en-US')} thousand years`;
  if (years >= 100) return 'centuries';
  for (const [unit, secs] of UNITS) {
    if (seconds >= secs) {
      const v = Math.round(seconds / secs);
      return `${v} ${unit}${v === 1 ? '' : 's'}`;
    }
  }
  return 'instantly';
}

export function crackTimes(guesses) {
  return SCENARIOS.map((s) => {
    const seconds = guesses / s.rate;
    return { ...s, seconds, display: humanTime(seconds) };
  });
}

// ----- Score and feedback ---------------------------------------------------

const DELTA = 5;
export const SCORE_LABELS = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'];

export function scoreFor(guesses) {
  if (guesses < 1e3 + DELTA) return 0;
  if (guesses < 1e6 + DELTA) return 1;
  if (guesses < 1e8 + DELTA) return 2;
  if (guesses < 1e10 + DELTA) return 3;
  return 4;
}

/** One-line label for a match, used by the highlighted breakdown. */
export function describeMatch(m) {
  switch (m.pattern) {
    case 'dictionary': {
      const what = { passwords: `Common password (#${m.rank.toLocaleString('en-US')})`, english: 'English word', names: 'Name', user_inputs: 'Personal or banned word' }[m.dictionaryName] ?? 'Word';
      const extras = [m.reversed && 'reversed', m.l33t && `l33t for “${m.matchedWord}”`, m.uppercaseVariations > 1 && 'capitalized'].filter(Boolean);
      return extras.length ? `${what}, ${extras.join(', ')}` : what;
    }
    case 'spatial': return m.turns === 1 ? 'Straight row of keys' : 'Keyboard pattern';
    case 'repeat': return `Repeated “${m.baseToken}” ×${m.repeatCount}`;
    case 'sequence': return 'Sequence';
    case 'regex': return 'Recent year';
    case 'date': return 'Date';
    case 'bruteforce': return 'Random characters';
    default: return m.pattern;
  }
}

/** Category used for colouring a match. */
export function matchKind(m) {
  if (m.pattern === 'dictionary') return m.dictionaryName === 'passwords' || m.dictionaryName === 'user_inputs' ? 'danger' : 'word';
  if (m.pattern === 'bruteforce') return 'random';
  return 'pattern';
}

function matchFeedback(m, isSole) {
  switch (m.pattern) {
    case 'dictionary': {
      let warning = '';
      if (m.dictionaryName === 'passwords') {
        if (isSole && !m.l33t && !m.reversed) {
          warning = m.rank <= 10 ? 'This is a top-10 most common password.' : m.rank <= 100 ? 'This is a top-100 most common password.' : 'This is a very common password.';
        } else if (m.guessesLog10 <= 4) warning = 'This is similar to a commonly used password.';
      } else if (m.dictionaryName === 'english') {
        if (isSole) warning = 'A word by itself is easy to guess.';
      } else if (m.dictionaryName === 'names') {
        warning = isSole ? 'Names and surnames by themselves are easy to guess.' : 'Common names and surnames are easy to guess.';
      } else if (m.dictionaryName === 'user_inputs') {
        warning = 'This contains a word from your banned or personal list.';
      }
      const suggestions = [];
      if (/^[A-Z][^A-Z]+$/.test(m.token)) suggestions.push('Capitalizing the first letter doesn’t help much.');
      else if (/^[^a-z]+$/.test(m.token) && m.token.toLowerCase() !== m.token) suggestions.push('All-uppercase is almost as easy to guess as all-lowercase.');
      if (m.reversed && m.token.length >= 4) suggestions.push('Reversed words aren’t much harder to guess.');
      if (m.l33t) suggestions.push('Predictable swaps like “@” for “a” don’t help much.');
      return { warning, suggestions };
    }
    case 'spatial':
      return { warning: m.turns === 1 ? 'Straight rows of keys are easy to guess.' : 'Short keyboard patterns are easy to guess.', suggestions: ['Use a longer keyboard pattern with more turns, or avoid them.'] };
    case 'repeat':
      return { warning: m.baseToken.length === 1 ? 'Repeated characters like “aaa” are easy to guess.' : `Repeats like “${m.token.slice(0, 12)}” are barely harder to guess than “${m.baseToken.slice(0, 6)}”.`, suggestions: ['Avoid repeated words and characters.'] };
    case 'sequence':
      return { warning: 'Sequences like “abc” or “6543” are easy to guess.', suggestions: ['Avoid sequences.'] };
    case 'regex':
      return { warning: 'Recent years are easy to guess.', suggestions: ['Avoid recent years and years that mean something to you.'] };
    case 'date':
      return { warning: 'Dates are often easy to guess.', suggestions: ['Avoid dates and years that mean something to you.'] };
    default:
      return { warning: '', suggestions: [] };
  }
}

export function feedback(result) {
  const { score, sequence, password, guessesLog10 } = result;
  if (!password) {
    return { warning: '', suggestions: ['Use a few words, avoid common phrases.', 'No need for symbols, digits or uppercase letters.'] };
  }
  const suggestions = [];
  let warning = '';
  if (score <= 2) {
    const longest = sequence.filter((m) => m.pattern !== 'bruteforce').sort((a, b) => b.token.length - a.token.length)[0];
    if (longest) {
      const f = matchFeedback(longest, sequence.length === 1);
      warning = f.warning;
      suggestions.push(...f.suggestions);
    }
  }
  if (score < 4) {
    const need = Math.max(1, Math.ceil(10 - guessesLog10));
    suggestions.push(`Add about ${need} more random character${need === 1 ? '' : 's'} (or another uncommon word) to reach “Very strong”.`);
  }
  if (score >= 4 && guessesLog10 < 14) {
    suggestions.push('Strong for most uses. For a master password or encryption key, aim for 16+ random characters or 6+ diceware words.');
  }
  return { warning, suggestions: [...new Set(suggestions)] };
}

/**
 * Analyze a password. `userInputs` are extra words (names, site, banned
 * words) treated as the most guessable dictionary of all.
 */
export function analyze(password, dicts, userInputs = []) {
  const start = performance.now();
  const truncated = password.length > MAX_ANALYZED;
  const pw = truncated ? password.slice(0, MAX_ANALYZED) : password;
  const allDicts = { ...dicts };
  const inputs = userInputs.map((w) => String(w).trim().toLowerCase()).filter(Boolean);
  if (inputs.length) allDicts.user_inputs = rankedDictionary(inputs);
  const matches = omnimatch(pw, allDicts);
  const best = mostGuessable(pw, matches);
  const result = {
    password: pw,
    truncated,
    guesses: best.guesses,
    guessesLog10: best.guessesLog10,
    entropyBits: Math.log2(best.guesses),
    sequence: best.sequence,
    score: scoreFor(best.guesses),
  };
  result.label = SCORE_LABELS[result.score];
  result.crackTimes = crackTimes(result.guesses);
  result.feedback = feedback(result);
  result.calcTimeMs = performance.now() - start;
  return result;
}
