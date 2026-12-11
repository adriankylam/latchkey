// Cryptographically secure randomness. Everything that picks a character,
// word or position goes through randomInt, which uses rejection sampling so
// every outcome is exactly equally likely (no modulo bias).

const cryptoObj = globalThis.crypto;

/** Uniform integer in [0, max). */
export function randomInt(max) {
  if (!Number.isInteger(max) || max <= 0 || max > 2 ** 32) {
    throw new RangeError(`randomInt: max must be an integer in 1..2^32, got ${max}`);
  }
  if (max === 1) return 0;
  const limit = 2 ** 32 - (2 ** 32 % max);
  const buf = new Uint32Array(1);
  for (;;) {
    cryptoObj.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % max;
  }
}

/** Uniformly random element of an array or string. */
export function pick(items) {
  return items[randomInt(items.length)];
}

/** Fisher–Yates shuffle, in place. */
export function shuffle(arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}
