// Random password and template generation.
import { randomInt, pick } from './random.js';

export const LOWER = 'abcdefghijklmnopqrstuvwxyz';
export const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
export const DIGITS = '0123456789';
export const DEFAULT_SYMBOLS = '!@#$%^&*()-_=+[]{};:,.?/~';
export const SIMILAR = 'Il1|O0o';
const VOWELS = 'aeiou';
const CONSONANTS = 'bcdfghjklmnpqrstvwxz';

const strip = (set, on) => (on ? [...set].filter((c) => !SIMILAR.includes(c)).join('') : set);
const uniq = (s) => [...new Set(s)].join('');
/** Symbols only: drop whitespace, letters, digits and duplicates. */
export const cleanSymbols = (s) => uniq([...(s ?? '')].filter((c) => /[\x21-\x7e]/.test(c) && !/[A-Za-z0-9]/.test(c)).join(''));

/** Character classes that are switched on, after look-alike removal. */
export function classes(opts) {
  const out = [];
  if (opts.lower) out.push({ name: 'lowercase', chars: strip(LOWER, opts.excludeSimilar) });
  if (opts.upper) out.push({ name: 'uppercase', chars: strip(UPPER, opts.excludeSimilar) });
  if (opts.digits) out.push({ name: 'digits', chars: strip(DIGITS, opts.excludeSimilar) });
  if (opts.symbols) {
    const sym = strip(cleanSymbols(opts.symbolSet ?? DEFAULT_SYMBOLS), opts.excludeSimilar);
    if (sym) out.push({ name: 'symbols', chars: sym });
  }
  return out;
}

/** Throws a user-facing Error when the options cannot produce a password. */
export function validate(opts) {
  const cls = classes(opts);
  if (!cls.length) throw new Error('Turn on at least one character type.');
  if (!Number.isInteger(opts.length) || opts.length < 4 || opts.length > 256) {
    throw new Error('Length must be a whole number from 4 to 256.');
  }
  if (opts.requireEach && opts.length < cls.length) {
    throw new Error(`Length must be at least ${cls.length} to include every character type.`);
  }
  if (opts.startWithLetter && !cls.some((c) => c.name === 'lowercase' || c.name === 'uppercase')) {
    throw new Error('“Start with a letter” needs lowercase or uppercase turned on.');
  }
  return cls;
}

/**
 * Generate one password. Constraints are met by rejection sampling: draw a
 * uniformly random candidate and retry if it breaks a rule. That keeps the
 * result uniform over every password that satisfies the rules.
 */
export function generatePassword(opts) {
  const cls = validate(opts);
  const pool = uniq(cls.map((c) => c.chars).join(''));
  const letters = uniq(cls.filter((c) => c.name === 'lowercase' || c.name === 'uppercase').map((c) => c.chars).join(''));
  for (let attempt = 0; attempt < 100000; attempt++) {
    let pw = '';
    for (let i = 0; i < opts.length; i++) {
      const set = i === 0 && opts.startWithLetter ? letters : pool;
      if (opts.noRepeats && i > 0) {
        // Draw from the set minus the previous character, still uniformly.
        const prev = pw[i - 1];
        const reduced = set.replace(prev, '');
        pw += reduced.length ? pick(reduced) : pick(set);
      } else {
        pw += pick(set);
      }
    }
    if (opts.requireEach && !cls.every((c) => [...pw].some((ch) => c.chars.includes(ch)))) continue;
    return pw;
  }
  throw new Error('Could not satisfy these rules. Try a longer length or fewer rules.');
}

/** Approximate entropy in bits of generatePassword with these options. */
export function passwordEntropy(opts) {
  const cls = validate(opts);
  const n = uniq(cls.map((c) => c.chars).join('')).length;
  const letters = cls.filter((c) => c.name === 'lowercase' || c.name === 'uppercase').reduce((s, c) => s + c.chars.length, 0);
  const L = opts.length;
  const per = opts.noRepeats ? Math.log2(Math.max(n - 1, 1)) : Math.log2(n);
  let bits = (opts.startWithLetter ? Math.log2(letters) : Math.log2(n)) + (L - 1) * per;
  if (opts.requireEach) {
    // Fraction of strings containing every class (inclusion–exclusion).
    let frac = 0;
    const k = cls.length;
    for (let mask = 0; mask < 1 << k; mask++) {
      let missing = 0;
      let bitsSet = 0;
      for (let i = 0; i < k; i++) if (mask & (1 << i)) { missing += cls[i].chars.length; bitsSet++; }
      frac += (bitsSet % 2 ? -1 : 1) * Math.pow(1 - missing / n, L);
    }
    if (frac > 0) bits += Math.log2(frac);
  }
  return bits;
}

// ----- Templates -----------------------------------------------------------

export const TEMPLATE_HELP = [
  ['l', 'lowercase letter'], ['L', 'uppercase letter'], ['a', 'any letter'],
  ['c', 'consonant'], ['C', 'Consonant'], ['v', 'vowel'], ['V', 'Vowel'],
  ['9', 'digit'], ['#', 'symbol'], ['*', 'any character'], ['\\x', 'literal x'],
];

export const TEMPLATE_PRESETS = [
  { name: 'Pronounceable', pattern: 'Cvcvcvc-99-cvcvcvC' },
  { name: 'Syllables', pattern: 'Cvc-cvc-cvc-cvc-99' },
  { name: 'PIN-friendly', pattern: '999999' },
  { name: 'Letters then digits', pattern: 'Laaaaaaaaa9999' },
  { name: 'Wi-Fi friendly', pattern: 'cvcv-cvcv-cvcv-cvcv' },
];

function templateSets(opts) {
  const ex = !!opts.excludeSimilar;
  const sym = strip(cleanSymbols(opts.symbolSet || DEFAULT_SYMBOLS), ex) || '!';
  const lower = strip(LOWER, ex);
  const upper = strip(UPPER, ex);
  return {
    l: lower, L: upper, a: lower + upper,
    c: strip(CONSONANTS, ex), C: strip(CONSONANTS.toUpperCase(), ex),
    v: strip(VOWELS, ex), V: strip(VOWELS.toUpperCase(), ex),
    9: strip(DIGITS, ex), '#': sym, '*': lower + upper + strip(DIGITS, ex) + sym,
  };
}

/** Parse a template into a list of character sets (literals become 1-char sets). */
export function parseTemplate(pattern, opts = {}) {
  if (!pattern) throw new Error('Enter a template, for example Cvcvcv-99.');
  if (pattern.length > 256) throw new Error('Templates can be at most 256 characters.');
  const sets = templateSets(opts);
  const out = [];
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i];
    if (ch === '\\') {
      i++;
      if (i >= pattern.length) throw new Error('A template can’t end with a single backslash.');
      out.push(pattern[i]);
    } else {
      out.push(sets[ch] ?? ch);
    }
  }
  return out;
}

export function generateFromTemplate(pattern, opts = {}) {
  return parseTemplate(pattern, opts).map((set) => pick(set)).join('');
}

export function templateEntropy(pattern, opts = {}) {
  return parseTemplate(pattern, opts).reduce((s, set) => s + Math.log2(set.length), 0);
}

// ----- Bulk export ---------------------------------------------------------

export function toCSV(items) {
  // Every field is quoted so commas and quotes survive. Passwords are written
  // exactly as generated (no formula-escaping prefix, which would change them).
  const q = (s) => `"${String(s).replace(/"/g, '""')}"`;
  return 'index,password,entropy_bits\r\n' +
    items.map((it, i) => `${i + 1},${q(it.value)},${it.bits.toFixed(1)}`).join('\r\n') + '\r\n';
}

export { randomInt };
