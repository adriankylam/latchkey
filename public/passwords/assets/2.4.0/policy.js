// Password policy checks. Each rule returns { id, label, pass, detail }.
// `pass` is null when the rule can't be decided yet (e.g. breach check pending).

const hasLower = (p) => /\p{Ll}/u.test(p);
const hasUpper = (p) => /\p{Lu}/u.test(p);
const hasDigit = (p) => /\p{Nd}/u.test(p);
const hasLetter = (p) => /\p{L}/u.test(p);
const hasSymbol = (p) => /[^\p{L}\p{Nd}]/u.test(p);
/** Length in characters as a person counts them (emoji = 1). */
export const charLength = (p) => [...p].length;

function longestRun(p) {
  let best = 0; let run = 0; let prev;
  for (const c of p) { run = c === prev ? run + 1 : 1; prev = c; best = Math.max(best, run); }
  return best;
}

export const PRESETS = {
  nist: {
    name: 'NIST SP 800-63B-4',
    blurb: 'US federal guidance (rev. 4, 2025): at least 15 characters, no forced complexity, and block common, breached or personal passwords. Sites must also accept at least 64 characters.',
    settings: { minLength: 15, maxLength: 0, lower: false, upper: false, digit: false, symbol: false, letterAndDigit: false, blockCommon: true, blockBreached: true, blockContext: true, maxRepeat: 0, banned: '' },
  },
  nistMfa: {
    name: 'NIST with MFA',
    blurb: 'Same NIST rules when the password is only one factor of multi-factor login: 8 characters minimum.',
    settings: { minLength: 8, maxLength: 0, lower: false, upper: false, digit: false, symbol: false, letterAndDigit: false, blockCommon: true, blockBreached: true, blockContext: true, maxRepeat: 0, banned: '' },
  },
  pci: {
    name: 'PCI DSS 4.0',
    blurb: 'Payment-card industry requirement 8.3.6: at least 12 characters with both letters and numbers.',
    settings: { minLength: 12, maxLength: 0, lower: false, upper: false, digit: false, symbol: false, letterAndDigit: true, blockCommon: false, blockBreached: false, blockContext: false, maxRepeat: 0, banned: '' },
  },
  classic: {
    name: 'Classic complexity',
    blurb: 'The old-school rule many sites still use: 8+ characters with upper, lower, digit and symbol.',
    settings: { minLength: 8, maxLength: 0, lower: true, upper: true, digit: true, symbol: true, letterAndDigit: false, blockCommon: false, blockBreached: false, blockContext: false, maxRepeat: 0, banned: '' },
  },
};

export function parseBanned(text) {
  return (text ?? '').split(/[,\n]/).map((w) => w.trim().toLowerCase()).filter((w) => w.length >= 3);
}

/**
 * ctx: { analysis, breachCount (number | null while unknown | undefined if off), contextWords: string[] }
 */
export function evaluate(password, s, ctx = {}) {
  const rules = [];
  const len = charLength(password);
  const add = (id, label, pass, detail = '') => rules.push({ id, label, pass, detail });

  if (s.minLength > 0) add('min', `At least ${s.minLength} characters`, len >= s.minLength, `${len} now`);
  if (s.maxLength > 0) add('max', `No more than ${s.maxLength} characters`, len <= s.maxLength, `${len} now`);
  if (s.lower) add('lower', 'Contains a lowercase letter', hasLower(password));
  if (s.upper) add('upper', 'Contains an uppercase letter', hasUpper(password));
  if (s.digit) add('digit', 'Contains a number', hasDigit(password));
  if (s.symbol) add('symbol', 'Contains a symbol', hasSymbol(password));
  if (s.letterAndDigit) add('alnum', 'Contains both letters and numbers', hasLetter(password) && hasDigit(password));
  if (s.maxRepeat > 0) {
    const run = longestRun(password);
    add('repeat', `No character repeated more than ${s.maxRepeat} times in a row`, run <= s.maxRepeat, run > s.maxRepeat ? `${run} in a row` : '');
  }
  if (s.blockCommon) {
    const a = ctx.analysis;
    if (!a) add('common', 'Not a common or dictionary-based password', null, 'Loading word lists…');
    else {
      const hit = a.sequence.find((m) => m.pattern === 'dictionary' && m.dictionaryName === 'passwords' && m.token.length >= password.length * 0.6);
      add('common', 'Not a common or dictionary-based password', !hit && a.score >= 2, hit ? `Based on “${hit.matchedWord}”` : a.score < 2 ? 'Too easy to guess' : '');
    }
  }
  if (s.blockBreached) {
    const c = ctx.breachCount;
    if (c === undefined) add('breach', 'Not found in known data breaches', null, 'Turn on the breach check to verify');
    else if (c === null) add('breach', 'Not found in known data breaches', null, 'Checking…');
    else add('breach', 'Not found in known data breaches', c === 0, c ? `Seen ${c.toLocaleString('en-US')} times` : '');
  }
  const banned = [...(s.blockContext ? ctx.contextWords ?? [] : []), ...parseBanned(s.banned)];
  if (banned.length) {
    const lower = password.toLowerCase();
    const found = banned.filter((w) => lower.includes(w));
    add('banned', 'Doesn’t contain banned or personal words', found.length === 0, found.length ? `Contains “${found[0]}”` : '');
  }
  const decided = rules.filter((r) => r.pass !== null);
  return {
    rules,
    passed: decided.filter((r) => r.pass).length,
    total: rules.length,
    ok: rules.length > 0 && rules.every((r) => r.pass === true),
    pending: rules.some((r) => r.pass === null),
  };
}
