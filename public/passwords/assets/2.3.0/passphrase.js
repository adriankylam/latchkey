// Passphrases from the EFF large word list (7,776 words, one per five dice).
import { randomInt, pick } from './random.js';

export const DICE_PER_WORD = 5;
export const LIST_SIZE = 6 ** DICE_PER_WORD; // 7776

let listPromise;
/** Load the EFF list once. `fetchImpl` is injectable for tests. */
export function loadWordList(fetchImpl = fetch, url = 'data/eff-large.txt') {
  listPromise ??= fetchImpl(url)
    .then((r) => { if (!r.ok) throw new Error(`Word list failed to load (${r.status})`); return r.text(); })
    .then((t) => {
      const words = t.trim().split(/\r?\n/);
      if (words.length !== LIST_SIZE) throw new Error('Word list is incomplete.');
      return words;
    })
    .catch((e) => { listPromise = undefined; throw e; });
  return listPromise;
}

/** Dice code (e.g. "16655") for a word index. */
export function indexToDice(i) {
  let s = '';
  for (let k = 0; k < DICE_PER_WORD; k++) { s = String((i % 6) + 1) + s; i = Math.floor(i / 6); }
  return s;
}

export function diceToIndex(code) {
  let i = 0;
  for (const d of code) i = i * 6 + (Number(d) - 1);
  return i;
}

/**
 * Parse dice the user rolled themselves. Accepts any whitespace or
 * punctuation between groups; digits 1–6 only, grouped in fives.
 * Returns { codes, error } where error explains the first problem found.
 */
export function parseDice(text) {
  const digits = text.replace(/[^0-9]/g, '');
  const bad = digits.match(/[^1-6]/);
  if (bad) return { codes: [], error: `Dice only go from 1 to 6, but found “${bad[0]}”.` };
  const codes = digits.match(/.{1,5}/g) ?? [];
  const partial = codes.length && codes[codes.length - 1].length < DICE_PER_WORD;
  return {
    codes: partial ? codes.slice(0, -1) : codes,
    remainder: partial ? codes[codes.length - 1] : '',
    error: null,
  };
}

const capitalize = (w) => w[0].toUpperCase() + w.slice(1);

/**
 * Build a passphrase.
 * opts: { words, separator: string | 'digit' | 'symbol', capitalize: 'none'|'each'|'one', addNumber: bool, indices?: number[] }
 * When `indices` is given (from real dice), those words are used and only the
 * optional extras are random.
 */
export function generatePassphrase(list, opts) {
  const count = opts.indices ? opts.indices.length : opts.words;
  if (!opts.indices && (!Number.isInteger(count) || count < 3 || count > 20)) {
    throw new Error('Choose between 3 and 20 words.');
  }
  const indices = opts.indices ?? Array.from({ length: count }, () => randomInt(LIST_SIZE));
  let words = indices.map((i) => list[i]);
  if (opts.capitalize === 'each') words = words.map(capitalize);
  if (opts.capitalize === 'one' && words.length) {
    const k = randomInt(words.length);
    words[k] = capitalize(words[k]);
  }
  if (opts.addNumber && words.length) {
    const k = randomInt(words.length);
    words[k] += String(randomInt(10));
  }
  let value;
  if (opts.separator === 'digit') value = words.reduce((s, w, i) => (i ? s + String(randomInt(10)) + w : w), '');
  else if (opts.separator === 'symbol') value = words.reduce((s, w, i) => (i ? s + pick('!@#$%&*-_=+.?') + w : w), '');
  else value = words.join(opts.separator ?? '-');
  return { value, indices, dice: indices.map(indexToDice) };
}

/** Entropy in bits, counting only the random choices (the list itself is public). */
export function passphraseEntropy(opts) {
  const n = opts.indices ? opts.indices.length : opts.words;
  let bits = n * Math.log2(LIST_SIZE);
  if (opts.capitalize === 'one') bits += Math.log2(n);
  if (opts.addNumber) bits += Math.log2(n) + Math.log2(10);
  if (opts.separator === 'digit') bits += (n - 1) * Math.log2(10);
  if (opts.separator === 'symbol') bits += (n - 1) * Math.log2(13);
  return bits;
}
