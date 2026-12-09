// Run with: node --test tests/
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import * as gen from '../public/passwords/assets/2.3.1/password-gen.js';
import * as pp from '../public/passwords/assets/2.3.1/passphrase.js';
import * as st from '../public/passwords/assets/2.3.1/strength.js';
import * as pol from '../public/passwords/assets/2.3.1/policy.js';
import * as hibp from '../public/passwords/assets/2.3.1/hibp.js';
import { randomInt } from '../public/passwords/assets/2.3.1/random.js';

const root = new URL('../public/passwords/', import.meta.url);
const fetchFile = async (u) => ({ ok: true, status: 200, text: async () => fs.readFileSync(new URL(u, root), 'utf8') });
const dicts = await st.loadDictionaries(fetchFile);
const effList = await pp.loadWordList(fetchFile);

test('randomInt is in range and roughly uniform', () => {
  const counts = new Array(7).fill(0);
  for (let i = 0; i < 70000; i++) counts[randomInt(7)]++;
  for (const c of counts) assert.ok(c > 9000 && c < 11000, `count ${c}`);
  assert.throws(() => randomInt(0));
});

test('password generator honours every option', () => {
  const base = { length: 24, lower: true, upper: true, digits: true, symbols: true, symbolSet: '-_', excludeSimilar: true, requireEach: true, startWithLetter: true, noRepeats: true };
  for (let i = 0; i < 500; i++) {
    const p = gen.generatePassword(base);
    assert.equal(p.length, 24);
    assert.match(p, /^[A-Za-z]/);
    assert.match(p, /[a-z]/); assert.match(p, /[A-Z]/); assert.match(p, /\d/); assert.match(p, /[-_]/);
    assert.doesNotMatch(p, /[Il1|O0o]/);
    assert.doesNotMatch(p, /[^A-Za-z0-9_-]/);
    assert.doesNotMatch(p, /(.)\1/);
  }
});

test('generator uses the full alphabet (old version stopped at T)', () => {
  const seen = new Set();
  for (let i = 0; i < 200; i++) for (const c of gen.generatePassword({ length: 64, upper: true })) seen.add(c);
  assert.equal(seen.size, 26);
});

test('generator rejects bad input with a message', () => {
  assert.throws(() => gen.generatePassword({ length: 12 }), /at least one character type/);
  assert.throws(() => gen.generatePassword({ length: 3, lower: true }), /4 to 256/);
  assert.throws(() => gen.generatePassword({ length: NaN, lower: true }), /4 to 256/);
  assert.throws(() => gen.generatePassword({ length: 4, digits: true, startWithLetter: true }), /letter/);
});

test('entropy figures are right for simple cases', () => {
  assert.equal(Math.round(gen.passwordEntropy({ length: 10, digits: true })), Math.round(10 * Math.log2(10)));
  assert.ok(gen.passwordEntropy({ length: 8, lower: true, digits: true, requireEach: true }) < 8 * Math.log2(36));
  assert.equal(gen.templateEntropy('99'), 2 * Math.log2(10));
});

test('templates', () => {
  for (let i = 0; i < 200; i++) {
    const p = gen.generateFromTemplate('Cvcv-99\\#');
    assert.match(p, /^[BCDFGHJKLMNPQRSTVWXZ][aeiou][bcdfghjklmnpqrstvwxz][aeiou]-\d\d#$/);
  }
  assert.throws(() => gen.parseTemplate('abc\\'), /backslash/);
});

test('CSV quotes fields and keeps passwords exact', () => {
  const csv = gen.toCSV([{ value: '=a,"b"', bits: 10 }]);
  assert.equal(csv, 'index,password,entropy_bits\r\n1,"=a,""b""",10.0\r\n');
});

test('EFF list and dice mapping', () => {
  assert.equal(effList.length, 7776);
  assert.equal(effList[pp.diceToIndex('11111')], 'abacus');
  assert.equal(effList[pp.diceToIndex('66666')], 'zoom');
  assert.equal(pp.indexToDice(pp.diceToIndex('35214')), '35214');
  const r = pp.parseDice('11111 66666, 1234');
  assert.deepEqual(r.codes, ['11111', '66666']);
  assert.equal(r.remainder, '1234');
  assert.match(pp.parseDice('11117').error, /1 to 6/);
});

test('passphrases', () => {
  const r = pp.generatePassphrase(effList, { words: 6, separator: '-', capitalize: 'each', addNumber: true });
  const parts = r.value.split('-');
  assert.equal(parts.length, 6);
  assert.ok(parts.every((w) => /^[A-Z]/.test(w)));
  assert.equal(parts.filter((w) => /\d$/.test(w)).length, 1);
  const dice = pp.generatePassphrase(effList, { indices: [0, 7775], separator: ' ', capitalize: 'none' });
  assert.equal(dice.value, 'abacus zoom');
  assert.ok(Math.abs(pp.passphraseEntropy({ words: 6 }) - 77.55) < 0.01);
});

test('strength engine finds the expected patterns', () => {
  const kinds = (p) => st.analyze(p, dicts).sequence.map((m) => m.pattern);
  assert.deepEqual(kinds('password'), ['dictionary']);
  assert.deepEqual(kinds('qwertyuiop'), ['dictionary']);
  assert.ok(kinds('zxcvfr').includes('spatial'));
  assert.deepEqual(kinds('aaaaaaaa'), ['repeat']);
  assert.deepEqual(kinds('abcdefg'), ['sequence']);
  assert.deepEqual(kinds('19/04/1987'), ['date']);
  const l = st.analyze('P@ssw0rd', dicts).sequence[0];
  assert.equal(l.l33t, true);
  assert.equal(l.matchedWord, 'password');
});

test('strength scores line up with zxcvbn for well-known passwords', () => {
  const s = (p) => st.analyze(p, dicts).score;
  assert.equal(s('password'), 0);
  assert.equal(s('P@ssw0rd'), 0);
  assert.equal(s('Tr0ub4dour&3'), 2);
  assert.equal(s('correcthorsebatterystaple'), 4);
  assert.equal(s('kx7#Qm2$vL9p'), 4);
});

test('personal words count as the most guessable dictionary', () => {
  const a = st.analyze('adrian2024', dicts, ['adrian']);
  assert.equal(a.sequence[0].dictionaryName, 'user_inputs');
});

test('long passwords are capped for speed but still analyzed', () => {
  const a = st.analyze('x9!'.repeat(100), dicts);
  assert.equal(a.truncated, true);
  assert.ok(a.calcTimeMs < 2000);
});

test('crack time strings', () => {
  assert.equal(st.humanTime(0.5), 'instantly');
  assert.equal(st.humanTime(90), '2 minutes');
  assert.equal(st.humanTime(1e30), 'longer than the age of the universe');
});

test('policy presets', () => {
  const a = st.analyze('correct horse battery staple', dicts);
  const nist = pol.evaluate('correct horse battery staple', pol.PRESETS.nist.settings, { analysis: a, breachCount: 0, contextWords: [] });
  assert.equal(nist.ok, true);
  const short = pol.evaluate('Ab1!', pol.PRESETS.nist.settings, { analysis: st.analyze('Ab1!', dicts), breachCount: 0 });
  assert.equal(short.ok, false);
  const pci = pol.evaluate('abcdefghijkl', pol.PRESETS.pci.settings, {});
  assert.equal(pci.rules.find((r) => r.id === 'alnum').pass, false);
  const pending = pol.evaluate('averylongpassphrase', pol.PRESETS.nist.settings, { analysis: null, breachCount: null });
  assert.equal(pending.pending, true);
  const banned = pol.evaluate('acme-rocks-2026', { ...pol.PRESETS.classic.settings, banned: 'acme' }, {});
  assert.equal(banned.rules.find((r) => r.id === 'banned').pass, false);
  assert.equal(pol.charLength('🔒🔒'), 2);
});

test('SHA-1 matches Node for every kind of character (old version broke on emoji)', async () => {
  for (const p of ['password', 'pässwörd', '密码123', '🔒secret', '']) {
    assert.equal(await hibp.sha1Hex(p), createHash('sha1').update(p, 'utf8').digest('hex').toUpperCase());
  }
});

test('breach lookup sends only the prefix, with padding, and matches locally', async () => {
  hibp.clearCache();
  const hash = createHash('sha1').update('hunter2').digest('hex').toUpperCase();
  let seen;
  const fakeFetch = async (url, init) => {
    seen = { url, init };
    return { ok: true, status: 200, text: async () => `0000000000000000000000000000000000A:0\r\n${hash.slice(5)}:17043\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:3` };
  };
  const r = await hibp.checkPassword('hunter2', { fetchImpl: fakeFetch });
  assert.equal(seen.url, `https://api.pwnedpasswords.com/range/${hash.slice(0, 5)}`);
  assert.equal(seen.init.headers['Add-Padding'], 'true');
  assert.ok(!JSON.stringify(seen).includes('hunter2'));
  assert.equal(r.count, 17043);
  assert.equal(r.paddedEntries, 1);
  assert.equal(r.realEntries, 2);
  const again = await hibp.checkPassword('hunter2', { fetchImpl: () => { throw new Error('should be cached'); } });
  assert.equal(again.cached, true);
  await assert.rejects(hibp.checkPassword('x', { fetchImpl: async () => ({ ok: false, status: 503 }) }), /503/);
});

test('falls back to a plain request if the padded one is blocked', async () => {
  hibp.clearCache();
  const calls = [];
  const r = await hibp.checkPassword('fallback-test', {
    fetchImpl: async (url, init) => {
      calls.push(init.headers);
      if (init.headers['Add-Padding']) throw new TypeError('Failed to fetch');
      return { ok: true, status: 200, text: async () => 'ABC:1' };
    },
  });
  assert.equal(calls.length, 2);
  assert.equal(r.paddingRequested, false);
  assert.equal(r.count, 0);
});
