// PassCheck UI. Everything here runs locally; the only network requests the
// page makes are the hash-prefix lookups in hibp.js and same-origin files
// (including the public breach list for the Watch tab, watch-ui.js).
import * as gen from './password-gen.js';
import * as pp from './passphrase.js';
import * as st from './strength.js';
import * as pol from './policy.js';
import * as hibp from './hibp.js';
import { initWatch, hasWatchData, clearWatch, onWatchShown } from './watch-ui.js';

const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') n.className = v;
    else if (k === 'text') n.textContent = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v);
  }
  for (const kid of kids) if (kid != null) n.append(kid);
  return n;
};

// ---------------------------------------------------------------- settings

const STORAGE_KEY = 'passcheck:settings';
const DEFAULTS = {
  idle: 120, clip: 45, autoBreach: true, mode: 'password', tab: 'generate',
  pw: { length: 20, lower: true, upper: true, digits: true, symbols: true, symbolSet: gen.DEFAULT_SYMBOLS, excludeSimilar: false, requireEach: true, startWithLetter: false, noRepeats: false },
  pp: { words: 6, separator: '-', capitalize: 'none', addNumber: false, dice: false },
  tp: { pattern: gen.TEMPLATE_PRESETS[0].pattern, excludeSimilar: false },
  policy: { preset: 'nist', custom: { ...pol.PRESETS.nist.settings } },
  bulkCount: 20,
};

function loadSettings() {
  try {
    const saved = JSON.parse(localStorage.getItem(STORAGE_KEY) || '{}');
    return {
      ...DEFAULTS, ...saved,
      pw: { ...DEFAULTS.pw, ...saved.pw },
      pp: { ...DEFAULTS.pp, ...saved.pp },
      tp: { ...DEFAULTS.tp, ...saved.tp },
      policy: { ...DEFAULTS.policy, ...saved.policy, custom: { ...DEFAULTS.policy.custom, ...saved.policy?.custom } },
    };
  } catch {
    return structuredClone(DEFAULTS);
  }
}
const S = loadSettings();
// The theme lives in shared/mini.*.js (window.MiniTheme), which migrated any theme saved here.
delete S.theme;
let saveTimer;
function save() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(S)); } catch { /* private mode */ }
  }, 200);
}

// ---------------------------------------------------------------- toast

let toastTimer;
function toast(msg, ms = 1800) {
  const t = $('toast');
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, ms);
}

// ---------------------------------------------------------------- theme

// The toggle is in the shared site bar. Keep the Settings select showing the same mode.
function showTheme() {
  $('set-theme').value = MiniTheme.get();
}
function toggleTheme() {
  MiniTheme.cycle();
  toast(`Theme: ${{ system: 'match system', light: 'light', dark: 'dark' }[MiniTheme.get()]}`);
}

// ---------------------------------------------------------------- tabs

const TABS = ['generate', 'check', 'watch', 'privacy'];
function showTab(name, focus = false) {
  if (!TABS.includes(name)) name = 'generate';
  for (const t of TABS) {
    const tab = $(`tab-${t}`);
    const on = t === name;
    tab.setAttribute('aria-selected', String(on));
    tab.tabIndex = on ? 0 : -1;
    $(`panel-${t}`).hidden = !on;
    if (on && focus) tab.focus();
  }
  S.tab = name;
  save();
  history.replaceState(null, '', name === 'generate' ? location.pathname + location.search : `#${name}`);
  if (name === 'check') ensureDictionaries();
  if (name === 'watch') onWatchShown();
}

// ---------------------------------------------------------------- generator

let current = null; // { value, bits, dice? }
let effList = null;
let bulkItems = [];

function colorize(value, target) {
  target.replaceChildren();
  const frag = document.createDocumentFragment();
  let run = '';
  let runCls = '';
  const flush = () => {
    if (!run) return;
    frag.append(runCls ? el('span', { class: runCls, text: run }) : document.createTextNode(run));
    run = '';
  };
  for (const ch of value) {
    const cls = /\p{Nd}/u.test(ch) ? 'd' : /[\p{L}]/u.test(ch) ? '' : 's';
    if (cls !== runCls) { flush(); runCls = cls; }
    run += ch;
  }
  flush();
  target.append(frag);
  target.classList.toggle('long', value.length > 28 && value.length <= 60);
  target.classList.toggle('xlong', value.length > 60);
}

function bitsLevel(bits) {
  return bits < 40 ? 0 : bits < 60 ? 1 : bits < 80 ? 2 : bits < 100 ? 3 : 4;
}
const BITS_WORDS = ['Weak', 'Fair', 'Good', 'Strong', 'Excellent'];

function renderEntropy(bits) {
  const meter = $('gen-meter');
  if (bits == null) {
    meter.style.width = '0';
    $('gen-entropy').textContent = '';
    return;
  }
  const lvl = bitsLevel(bits);
  meter.style.width = `${Math.min(100, Math.max(4, (bits / 128) * 100))}%`;
  meter.style.background = `var(--s${lvl})`;
  // Average-case crack time for the strongest attacker in our scenarios.
  const cluster = st.SCENARIOS[st.SCENARIOS.length - 1];
  const t = st.humanTime(2 ** (bits - 1) / cluster.rate);
  $('gen-entropy').textContent = `${Math.round(bits)} bits · ${BITS_WORDS[lvl]} · ${t === 'instantly' ? 'cracked instantly' : t} on a GPU cluster`;
}

function showGenError(msg) {
  const e = $('gen-error');
  e.textContent = msg || '';
  e.hidden = !msg;
}

async function makeOne(forBulk = false) {
  if (S.mode === 'password') {
    const opts = { ...S.pw };
    return { value: gen.generatePassword(opts), bits: gen.passwordEntropy(opts) };
  }
  if (S.mode === 'template') {
    const opts = { excludeSimilar: S.tp.excludeSimilar, symbolSet: S.pw.symbolSet };
    return { value: gen.generateFromTemplate(S.tp.pattern, opts), bits: gen.templateEntropy(S.tp.pattern, opts) };
  }
  effList ??= await pp.loadWordList();
  const opts = { words: S.pp.words, separator: S.pp.separator, capitalize: S.pp.capitalize, addNumber: S.pp.addNumber };
  if (S.pp.dice && !forBulk) {
    const parsed = pp.parseDice($('pp-dice-input').value);
    renderDiceStatus(parsed);
    if (parsed.error || parsed.codes.length === 0) return null;
    opts.indices = parsed.codes.map(pp.diceToIndex);
  }
  const r = pp.generatePassphrase(effList, opts);
  return { value: r.value, bits: pp.passphraseEntropy(opts), dice: r.dice };
}

function renderDiceStatus(parsed) {
  const s = $('pp-dice-status');
  if (parsed.error) { s.textContent = parsed.error; return; }
  const n = parsed.codes.length;
  const bits = Math.round(n * Math.log2(pp.LIST_SIZE));
  let msg = n ? `${n} word${n === 1 ? '' : 's'} from your dice (${bits} bits).` : 'No complete words yet.';
  if (parsed.remainder) msg += ` ${5 - parsed.remainder.length} more dice for the next word.`;
  if (n && n < 6) msg += ' Six or more words is recommended.';
  s.textContent = msg;
}

let genSeq = 0;
async function generate() {
  const seq = ++genSeq;
  showGenError('');
  try {
    const r = await makeOne();
    if (seq !== genSeq) return;
    current = r;
    const out = $('gen-output');
    const diceRow = $('gen-dice');
    if (!r) {
      out.replaceChildren(el('span', { class: 'sep', text: 'Type your dice rolls below' }));
      out.classList.remove('long', 'xlong');
      diceRow.hidden = true;
      renderEntropy(null);
      return;
    }
    colorize(r.value, out);
    if (r.dice) {
      diceRow.replaceChildren(...r.dice.map((d) => el('span', {}, `${d} `, el('b', { text: effList[pp.diceToIndex(d)] }))));
      diceRow.hidden = false;
    } else {
      diceRow.hidden = true;
    }
    renderEntropy(r.bits);
  } catch (e) {
    if (seq !== genSeq) return;
    current = null;
    $('gen-output').replaceChildren();
    $('gen-dice').hidden = true;
    renderEntropy(null);
    showGenError(e.message);
  }
}

let clipTimer;
async function copyText(text, what = 'Password') {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    toast('Copy failed. Select the text and copy it manually.');
    return;
  }
  clearTimeout(clipTimer);
  if (S.clip > 0) {
    toast(`${what} copied. The clipboard will clear in ${S.clip}s.`, 2200);
    clipTimer = setTimeout(async () => {
      try { await navigator.clipboard.writeText(''); toast('Clipboard cleared'); } catch { /* page not focused */ }
    }, S.clip * 1000);
  } else {
    toast(`${what} copied`);
  }
}

function setRange(range, num, value) {
  range.value = value;
  num.value = value;
  const pct = ((value - range.min) / (range.max - range.min)) * 100;
  range.style.setProperty('--pct', `${pct}%`);
}

function bindRange(rangeId, numId, get, set) {
  const range = $(rangeId);
  const num = $(numId);
  setRange(range, num, get());
  range.addEventListener('input', () => { set(Number(range.value)); setRange(range, num, get()); save(); generate(); });
  num.addEventListener('change', () => {
    const v = Math.round(Number(num.value));
    const clamped = Math.min(Number(num.max), Math.max(Number(num.min), Number.isFinite(v) ? v : get()));
    set(clamped); setRange(range, num, clamped); save(); generate();
  });
}

function bindCheck(id, obj, key, after = generate) {
  const c = $(id);
  c.checked = !!obj[key];
  c.addEventListener('change', () => { obj[key] = c.checked; save(); after(); });
}

function setMode(mode) {
  S.mode = mode;
  for (const b of $('gen-mode').querySelectorAll('button')) {
    b.setAttribute('aria-checked', String(b.dataset.mode === mode));
    b.tabIndex = b.dataset.mode === mode ? 0 : -1;
  }
  for (const card of document.querySelectorAll('.opts')) card.hidden = card.dataset.for !== mode;
  save();
  generate();
}

function initGenerator() {
  // Mode switcher (radio group with arrow keys).
  const modes = [...$('gen-mode').querySelectorAll('button')];
  for (const b of modes) {
    b.addEventListener('click', () => setMode(b.dataset.mode));
    b.addEventListener('keydown', (e) => {
      if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
      const i = modes.indexOf(b) + (e.key === 'ArrowRight' ? 1 : -1);
      const next = modes[(i + modes.length) % modes.length];
      setMode(next.dataset.mode);
      next.focus();
      e.preventDefault();
    });
  }

  bindRange('pw-length', 'pw-length-num', () => S.pw.length, (v) => { S.pw.length = v; });
  bindCheck('pw-lower', S.pw, 'lower');
  bindCheck('pw-upper', S.pw, 'upper');
  bindCheck('pw-digits', S.pw, 'digits');
  bindCheck('pw-symbols', S.pw, 'symbols', () => { $('pw-symbolset').disabled = !S.pw.symbols; generate(); });
  bindCheck('pw-similar', S.pw, 'excludeSimilar');
  bindCheck('pw-each', S.pw, 'requireEach');
  bindCheck('pw-start', S.pw, 'startWithLetter');
  bindCheck('pw-norepeat', S.pw, 'noRepeats');
  const symInput = $('pw-symbolset');
  symInput.value = S.pw.symbolSet;
  symInput.disabled = !S.pw.symbols;
  symInput.addEventListener('input', () => { S.pw.symbolSet = symInput.value; save(); generate(); });
  symInput.addEventListener('blur', () => {
    const clean = gen.cleanSymbols(symInput.value);
    if (!clean) { S.pw.symbolSet = gen.DEFAULT_SYMBOLS; toast('Symbols reset to the default set'); }
    else S.pw.symbolSet = clean;
    symInput.value = S.pw.symbolSet;
    save();
    generate();
  });

  bindRange('pp-words', 'pp-words-num', () => S.pp.words, (v) => { S.pp.words = v; });
  const sep = $('pp-sep');
  sep.value = S.pp.separator;
  sep.addEventListener('change', () => { S.pp.separator = sep.value; save(); generate(); });
  const capSel = $('pp-cap');
  capSel.value = S.pp.capitalize;
  capSel.addEventListener('change', () => { S.pp.capitalize = capSel.value; save(); generate(); });
  bindCheck('pp-num', S.pp, 'addNumber');
  bindCheck('pp-dice-on', S.pp, 'dice', () => { $('pp-dice').hidden = !S.pp.dice; $('pp-words').disabled = $('pp-words-num').disabled = S.pp.dice; generate(); });
  $('pp-dice').hidden = !S.pp.dice;
  $('pp-words').disabled = $('pp-words-num').disabled = S.pp.dice;
  $('pp-dice-input').addEventListener('input', generate);

  const tp = $('tp-pattern');
  tp.value = S.tp.pattern;
  tp.addEventListener('input', () => { S.tp.pattern = tp.value; save(); generate(); });
  bindCheck('tp-similar', S.tp, 'excludeSimilar');
  $('tp-presets').append(...gen.TEMPLATE_PRESETS.map((p) => el('button', {
    type: 'button', title: p.pattern, text: p.name,
    onclick: () => { tp.value = S.tp.pattern = p.pattern; save(); generate(); },
  })));
  $('tp-legend').append(...gen.TEMPLATE_HELP.map(([k, v]) => el('div', {}, el('dt', { text: k }), el('dd', { text: v }))));

  $('gen-again').addEventListener('click', generate);
  $('gen-copy').addEventListener('click', () => copyText(current?.value));
  $('gen-check').addEventListener('click', () => {
    if (!current?.value) return;
    $('ck-input').value = current.value;
    showTab('check');
    onCheckInput();
    $('ck-input').focus();
  });

  // Bulk
  const count = $('bulk-count');
  count.value = S.bulkCount;
  count.addEventListener('change', () => {
    S.bulkCount = Math.min(1000, Math.max(1, Math.round(Number(count.value)) || 20));
    count.value = S.bulkCount;
    save();
  });
  $('bulk-go').addEventListener('click', async () => {
    showGenError('');
    try {
      const n = S.bulkCount;
      const items = [];
      for (let i = 0; i < n; i++) items.push(await makeOne(true));
      bulkItems = items;
      $('bulk-list').replaceChildren(...items.map((it) => el('li', { text: it.value })));
      for (const id of ['bulk-copy', 'bulk-txt', 'bulk-csv']) $(id).disabled = false;
      if (S.mode === 'passphrase' && S.pp.dice) toast('Bulk passphrases use random words, not your dice', 2600);
    } catch (e) {
      showGenError(e.message);
    }
  });
  $('bulk-copy').addEventListener('click', () => copyText(bulkItems.map((i) => i.value).join('\n'), `${bulkItems.length} passwords`));
  $('bulk-txt').addEventListener('click', () => download('passwords.txt', bulkItems.map((i) => i.value).join('\n') + '\n', 'text/plain'));
  $('bulk-csv').addEventListener('click', () => download('passwords.csv', gen.toCSV(bulkItems), 'text/csv'));
}

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type: `${type};charset=utf-8` }));
  const a = el('a', { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ---------------------------------------------------------------- checker

let dicts = null;
let dictLoading = null;
function ensureDictionaries() {
  if (dicts || dictLoading) return dictLoading;
  $('ck-loading').hidden = false;
  dictLoading = st.loadDictionaries()
    .then((d) => { dicts = d; $('ck-loading').hidden = true; onCheckInput(); })
    .catch((e) => {
      dictLoading = null;
      $('ck-loading').textContent = `${e.message}. The analysis is running without word lists.`;
    });
  return dictLoading;
}

const breach = { status: 'idle', result: null, error: '', forPassword: null, controller: null, timer: null };
let lastAnalysis = null;

function personalWords() {
  return pol.parseBanned($('ck-personal').value).flatMap((w) => {
    // Also include pieces of emails and domains: "ann.lee@example.com" -> ann, lee, example
    const parts = w.split(/[@.\s_-]+/).filter((p) => p.length >= 3);
    return [w, ...parts];
  });
}

let rafPending = false;
function onCheckInput() {
  if (rafPending) return;
  rafPending = true;
  requestAnimationFrame(() => { rafPending = false; runCheck(); });
}

function runCheck() {
  const pw = $('ck-input').value;
  const revealed = $('ck-reveal').getAttribute('aria-pressed') === 'true';
  if (!pw) {
    lastAnalysis = null;
    $('ck-breakdown').replaceChildren();
    $('ck-meter').removeAttribute('data-score');
    $('ck-label').textContent = 'Start typing';
    $('ck-guesses').replaceChildren();
    $('ck-feedback').replaceChildren();
    renderScenarios(null);
    resetBreach();
    renderPolicy();
    return;
  }
  const a = st.analyze(pw, dicts ?? {}, personalWords());
  lastAnalysis = dicts ? a : null;

  // Highlighted breakdown
  $('ck-breakdown').replaceChildren(...a.sequence.map((m) => {
    const shown = revealed ? m.token : '•'.repeat([...m.token].length);
    return el('div', { class: `seg-tok ${st.matchKind(m)}`, title: st.describeMatch(m) },
      el('code', { text: shown }), el('small', { text: st.describeMatch(m) }));
  }));
  if (a.truncated) $('ck-breakdown').append(el('div', { class: 'seg-tok random' }, el('code', { text: '…' }), el('small', { text: `Only the first ${st.MAX_ANALYZED} characters are analyzed` })));

  $('ck-meter').dataset.score = a.score;
  $('ck-label').textContent = a.label;
  const bits = Math.round(a.entropyBits);
  $('ck-guesses').replaceChildren(`· about 10`, el('sup', { text: String(Math.max(0, Math.round(a.guessesLog10))) }), ` guesses (${bits} bits)`);

  const fb = a.feedback;
  $('ck-feedback').replaceChildren(
    fb.warning ? el('p', { class: 'warn', text: fb.warning }) : '',
    fb.suggestions.length ? el('ul', {}, ...fb.suggestions.map((s) => el('li', { text: s }))) : '',
  );
  renderScenarios(a);

  if (breach.forPassword !== pw) {
    resetBreach(true);
    if (S.autoBreach) {
      breach.status = 'waiting';
      renderBreach();
      breach.timer = setTimeout(() => runBreach(pw), 700);
    }
  }
  renderPolicy();
}

function renderScenarios(a) {
  const list = $('ck-scenarios');
  const times = a ? a.crackTimes : st.SCENARIOS.map((s) => ({ ...s, display: '—', seconds: null }));
  list.replaceChildren(...times.map((t) => {
    let cls = '';
    if (t.seconds != null) {
      const y = t.seconds / 31557600;
      cls = t.seconds < 86400 ? 't0' : y < 1 ? 't1' : y < 100 ? 't2' : y < 1e6 ? 't3' : 't4';
    }
    return el('li', {},
      el('span', { class: 'name', text: t.name }),
      el('span', { class: `time ${cls}`, text: t.display }),
      el('span', { class: 'detail', text: t.detail }));
  }));
}

function resetBreach(keepPrivacy = false) {
  clearTimeout(breach.timer);
  breach.controller?.abort();
  Object.assign(breach, { status: 'idle', error: '', forPassword: null, controller: null });
  if (!keepPrivacy) breach.result = null;
  renderBreach();
}

async function runBreach(pw) {
  clearTimeout(breach.timer);
  breach.controller?.abort();
  if (!pw) return;
  const controller = new AbortController();
  Object.assign(breach, { status: 'busy', controller, forPassword: pw, error: '' });
  renderBreach();
  renderPolicy();
  try {
    const r = await hibp.checkPassword(pw, { signal: controller.signal });
    if (breach.controller !== controller) return;
    Object.assign(breach, { status: r.count ? 'bad' : 'ok', result: r, controller: null });
  } catch (e) {
    if (e.name === 'AbortError' || breach.controller !== controller) return;
    Object.assign(breach, { status: 'err', error: e.message, controller: null, forPassword: null });
  }
  renderBreach();
  renderPolicy();
}

function renderBreach() {
  const box = $('br-status');
  const status = breach.status;
  box.className = `breach-status ${{ ok: 'ok', bad: 'bad', busy: 'busy', waiting: 'busy', err: 'err' }[status] ?? ''}`;
  let text;
  const hasPw = !!$('ck-input').value;
  if (status === 'busy' || status === 'waiting') text = 'Checking Have I Been Pwned…';
  else if (status === 'ok') text = 'Not found in any known data breach. That’s good, but it doesn’t make a weak password strong.';
  else if (status === 'bad') text = `Found in data breaches ${breach.result.count.toLocaleString('en-US')} time${breach.result.count === 1 ? '' : 's'}. Don’t use this password anywhere.`;
  else if (status === 'err') text = breach.error;
  else text = hasPw ? 'Not checked yet.' : 'Type a password above to check it against more than 900 million leaked passwords.';
  box.replaceChildren(el('span', { class: 'dot' }), el('span', { text }));
  $('br-go').disabled = !hasPw || status === 'busy';
  renderPrivacy();
}

function renderPrivacy() {
  const body = $('br-privacy-body');
  const r = breach.result;
  if (!r) {
    body.replaceChildren(el('p', { text: 'Nothing has been sent yet. When a check runs, this shows the exact request.' }));
    return;
  }
  const hash = el('dd', {}, el('mark', { text: r.prefix }), el('span', { class: 'stays', text: r.suffix }));
  body.replaceChildren(
    el('dl', {},
      el('dt', { text: 'SHA-1 of password' }), hash,
      el('dt', { text: 'Sent' }), el('dd', { text: `GET ${r.url}` }),
      el('dt', { text: 'Header' }), el('dd', { text: r.paddingRequested ? 'Add-Padding: true' : 'none (padding request was blocked, sent a plain request)' }),
      el('dt', { text: 'Not sent' }), el('dd', { text: `your password, the other ${r.suffix.length} hash characters, cookies, referrer` }),
      el('dt', { text: 'Received' }), el('dd', { text: `${r.realEntries.toLocaleString('en-US')} real hash suffixes + ${r.paddedEntries.toLocaleString('en-US')} padding entries (${(r.bytes / 1024).toFixed(1)} KB)` }),
      el('dt', { text: 'Matched here' }), el('dd', { text: r.count ? `yes, seen ${r.count.toLocaleString('en-US')} times` : 'no match' }),
      el('dt', { text: 'Source' }), el('dd', { text: r.cached ? 'reused from earlier in this tab (no new request)' : `network, ${r.ms} ms` }),
    ),
    el('p', { text: 'Thousands of different passwords share any 5-character prefix, so the service can’t tell which one you checked. The highlighted part is all that left this device.' }),
  );
}

// ---------------------------------------------------------------- policy

function policySettings() {
  return S.policy.preset === 'custom' ? S.policy.custom : pol.PRESETS[S.policy.preset].settings;
}

const POLICY_FIELDS = {
  'pol-min': ['minLength', 'num'], 'pol-max': ['maxLength', 'num'], 'pol-repeat': ['maxRepeat', 'num'],
  'pol-lower': ['lower'], 'pol-upper': ['upper'], 'pol-digit': ['digit'], 'pol-symbol': ['symbol'],
  'pol-alnum': ['letterAndDigit'], 'pol-common': ['blockCommon'], 'pol-breached': ['blockBreached'],
  'pol-context': ['blockContext'], 'pol-banned': ['banned', 'text'],
};

function fillCustom() {
  const c = S.policy.custom;
  for (const [id, [key, kind]] of Object.entries(POLICY_FIELDS)) {
    const input = $(id);
    if (kind === 'num' || kind === 'text') input.value = c[key];
    else input.checked = !!c[key];
  }
}

function initPolicy() {
  const sel = $('pol-preset');
  sel.value = S.policy.preset;
  sel.addEventListener('change', () => {
    if (sel.value === 'custom' && S.policy.preset !== 'custom') {
      S.policy.custom = { ...pol.PRESETS[S.policy.preset].settings, banned: S.policy.custom.banned ?? '' };
    }
    S.policy.preset = sel.value;
    fillCustom();
    save();
    renderPolicy();
  });
  for (const [id, [key, kind]] of Object.entries(POLICY_FIELDS)) {
    const input = $(id);
    input.addEventListener(kind === 'text' ? 'input' : 'change', () => {
      if (kind === 'num') {
        const v = Math.max(Number(input.min), Math.min(Number(input.max), Math.round(Number(input.value)) || 0));
        input.value = v;
        S.policy.custom[key] = v;
      } else if (kind === 'text') S.policy.custom[key] = input.value;
      else S.policy.custom[key] = input.checked;
      save();
      renderPolicy();
    });
  }
  fillCustom();
}

function renderPolicy() {
  const preset = S.policy.preset;
  $('pol-custom').hidden = preset !== 'custom';
  $('pol-blurb').textContent = preset === 'custom' ? 'Set your own rules. They’re saved in this browser.' : pol.PRESETS[preset].blurb;
  const pw = $('ck-input').value;
  const summary = $('pol-summary');
  const rulesList = $('pol-rules');
  const name = preset === 'custom' ? 'your custom policy' : pol.PRESETS[preset].name;
  if (!pw) { summary.replaceChildren(); summary.className = 'pol-summary'; rulesList.replaceChildren(); return; }
  let breachCount;
  if (S.autoBreach || breach.status !== 'idle' || breach.result) {
    breachCount = breach.forPassword === pw && (breach.status === 'ok' || breach.status === 'bad') ? breach.result.count
      : breach.status === 'busy' || breach.status === 'waiting' ? null : undefined;
  }
  const res = pol.evaluate(pw, policySettings(), { analysis: lastAnalysis, breachCount, contextWords: personalWords() });
  if (!res.total) {
    summary.className = 'pol-summary';
    summary.textContent = 'This policy has no rules turned on.';
  } else if (res.ok) {
    summary.className = 'pol-summary ok';
    summary.textContent = `✓ Meets ${name}`;
  } else if (res.pending && res.passed === res.rules.filter((r) => r.pass !== null).length) {
    summary.className = 'pol-summary';
    summary.textContent = `${res.passed} of ${res.total} rules pass so far…`;
  } else {
    summary.className = 'pol-summary bad';
    summary.textContent = `✗ Doesn’t meet ${name} (${res.passed} of ${res.total} rules pass)`;
  }
  rulesList.replaceChildren(...res.rules.map((r) => {
    const state = r.pass === null ? 'pending' : r.pass ? 'pass' : 'fail';
    return el('li', { class: state },
      el('span', { class: 'mark', 'aria-label': state, text: state === 'pass' ? '✓' : state === 'fail' ? '✕' : '…' }),
      el('span', { text: r.label }),
      r.detail ? el('span', { class: 'detail', text: r.detail }) : '');
  }));
}

function initChecker() {
  const input = $('ck-input');
  input.addEventListener('input', onCheckInput);
  input.addEventListener('focus', ensureDictionaries, { once: true });
  $('ck-reveal').addEventListener('click', () => {
    const btn = $('ck-reveal');
    const on = btn.getAttribute('aria-pressed') !== 'true';
    btn.setAttribute('aria-pressed', String(on));
    btn.setAttribute('aria-label', on ? 'Hide password' : 'Show password');
    input.type = on ? 'text' : 'password';
    runCheck();
  });
  $('ck-clear').addEventListener('click', () => { input.value = ''; runCheck(); input.focus(); });
  $('ck-personal').addEventListener('input', onCheckInput);
  const auto = $('br-auto');
  auto.checked = S.autoBreach;
  auto.addEventListener('change', () => {
    S.autoBreach = auto.checked;
    save();
    if (S.autoBreach && input.value && breach.forPassword !== input.value) runBreach(input.value);
    else renderPolicy();
  });
  $('br-go').addEventListener('click', () => runBreach(input.value));
  renderScenarios(null);
  renderBreach();
  renderPolicy();
}

// ---------------------------------------------------------------- idle clear

let lastActive = Date.now();
function hasSensitive() {
  return !!(current?.value || bulkItems.length || $('ck-input').value || $('ck-personal').value || $('pp-dice-input').value || hasWatchData());
}
function clearEverything() {
  current = null;
  genSeq++;
  $('gen-output').replaceChildren(el('span', { class: 'sep', text: 'Cleared. Press New for another.' }));
  $('gen-output').classList.remove('long', 'xlong');
  $('gen-dice').hidden = true;
  renderEntropy(null);
  bulkItems = [];
  $('bulk-list').replaceChildren();
  for (const id of ['bulk-copy', 'bulk-txt', 'bulk-csv']) $(id).disabled = true;
  $('ck-input').value = '';
  $('ck-personal').value = '';
  $('pp-dice-input').value = '';
  $('pp-dice-status').textContent = '';
  const rev = $('ck-reveal');
  rev.setAttribute('aria-pressed', 'false');
  $('ck-input').type = 'password';
  hibp.clearCache();
  clearWatch();
  resetBreach();
  runCheck();
}
function initIdle() {
  for (const ev of ['pointerdown', 'keydown', 'input', 'wheel', 'touchstart']) {
    addEventListener(ev, () => { lastActive = Date.now(); }, { passive: true, capture: true });
  }
  setInterval(() => {
    if (S.idle > 0 && Date.now() - lastActive > S.idle * 1000 && hasSensitive()) {
      clearEverything();
      const mins = S.idle >= 60 ? `${S.idle / 60} minute${S.idle === 60 ? '' : 's'}` : `${S.idle} seconds`;
      toast(`Cleared after ${mins} of inactivity`, 3000);
    }
  }, 1000);
}

// ---------------------------------------------------------------- settings UI

function initSettings() {
  const idle = $('set-idle');
  idle.value = String(S.idle);
  idle.addEventListener('change', () => { S.idle = Number(idle.value); save(); });
  const clip = $('set-clip');
  clip.value = String(S.clip);
  clip.addEventListener('change', () => { S.clip = Number(clip.value); save(); });
  const theme = $('set-theme');
  theme.addEventListener('change', () => MiniTheme.set(theme.value));
  document.addEventListener('mini:theme', showTheme);
}

// ---------------------------------------------------------------- keyboard

function isTyping(t) {
  return t instanceof HTMLElement && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName));
}
function initKeys() {
  const tabs = TABS.map((t) => $(`tab-${t}`));
  tabs.forEach((tab, i) => {
    tab.addEventListener('click', () => showTab(TABS[i]));
    tab.addEventListener('keydown', (e) => {
      if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
      const j = (i + (e.key === 'ArrowRight' ? 1 : -1) + TABS.length) % TABS.length;
      showTab(TABS[j], true);
      e.preventDefault();
    });
  });
  document.addEventListener('keydown', (e) => {
    if (e.metaKey || e.ctrlKey || e.altKey || document.querySelector('dialog[open]')) return;
    if (isTyping(e.target)) {
      if (e.key === 'Escape') e.target.blur();
      return;
    }
    const k = e.key;
    const acts = {
      1: () => showTab('generate'), 2: () => showTab('check'), 3: () => showTab('watch'), 4: () => showTab('privacy'),
      n: () => { showTab('generate'); generate(); },
      c: () => copyText(current?.value),
      p: () => { showTab('generate'); setMode('password'); },
      w: () => { showTab('generate'); setMode('passphrase'); },
      m: () => { showTab('generate'); setMode('template'); },
      '/': () => { showTab('check'); $('ck-input').focus(); },
      t: toggleTheme,
    };
    // ? is handled by the shared shortcuts dialog (MiniHelp).
    const act = acts[k.length === 1 ? k.toLowerCase() : k];
    if (act) { e.preventDefault(); act(); }
  });
}

// ---------------------------------------------------------------- offline

function initOffline() {
  const status = $('set-offline');
  const secure = location.protocol === 'https:' || ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
  if (!('serviceWorker' in navigator) || !secure) {
    status.textContent = 'Available when opened over https';
    return;
  }
  navigator.serviceWorker.register('../sw.js').then(() => navigator.serviceWorker.ready).then(() => {
    status.textContent = 'Ready. Works without internet, except the breach check.';
  }).catch(() => { status.textContent = 'Not available in this browser'; });
}

// ---------------------------------------------------------------- start

showTheme();
initSettings();
initGenerator();
initChecker();
initPolicy();
initWatch({ toast });
initKeys();
initIdle();
initOffline();
setMode(S.mode);
const fromHash = location.hash.slice(1);
showTab(TABS.includes(fromHash) ? fromHash : 'generate');
document.documentElement.dataset.ready = 'true';
