// Watch tab UI (breach watch). The logic is in watch.js; this file only
// draws. Every value from the export is set as text, never as HTML.
import * as w from './watch.js';
import * as hibp from './hibp.js';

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
const fmt = (n) => n.toLocaleString('en-US');
const plural = (n, one, many = one + 's') => `${fmt(n)} ${n === 1 ? one : many}`;
const month = (iso) => {
  const d = w.parseDate(iso);
  return d ? d.toLocaleDateString('en-AU', { month: 'short', year: 'numeric' }) : 'unknown date';
};

// Only site names and the time of the last look are ever stored, and only
// when "Remember on this device" is on.
const STORE = 'latchkey:watch';
function loadStore() {
  try {
    const s = JSON.parse(localStorage.getItem(STORE) || 'null');
    if (s && Array.isArray(s.sites)) return { sites: s.sites.filter((x) => typeof x === 'string').slice(0, 2000), seen: typeof s.seen === 'string' ? s.seen : null };
  } catch { /* ignore */ }
  return null;
}
function saveStore() {
  try {
    if (watch.remember) localStorage.setItem(STORE, JSON.stringify({ sites: watch.sites, seen: watch.seen }));
    else localStorage.removeItem(STORE);
  } catch { /* private mode */ }
}

const state = { entries: [], run: 0, controller: null, sent: null, breachList: null, breachPromise: null, toast: () => {} };
const watch = { remember: false, sites: [], seen: null };

// ---------------------------------------------------------------- breach list

async function loadBreaches() {
  if (state.breachList) return state.breachList;
  if (!state.breachPromise) {
    state.breachPromise = (async () => {
      let res;
      try {
        res = await fetch('../api/breaches', { credentials: 'omit', referrerPolicy: 'no-referrer' });
      } catch {
        throw new Error(navigator.onLine === false ? 'You’re offline, so the breach list can’t load.' : 'Couldn’t load the breach list. Check your connection and try again.');
      }
      if (res.status === 429) throw new Error('Too many requests. Wait a minute and try again.');
      if (!res.ok) throw new Error('The breach list isn’t available right now. Try again later.');
      const body = await res.json();
      const list = { updated: body.updated, count: body.breaches.length, byDomain: w.indexBreaches(body.breaches) };
      state.breachList = list;
      return list;
    })().finally(() => { state.breachPromise = null; });
  }
  return state.breachPromise;
}

// ---------------------------------------------------------------- status

function status(kind, text) {
  const s = $('wt-status');
  s.hidden = !text;
  s.className = `breach-status ${kind}`;
  s.replaceChildren(el('span', { class: 'dot', 'aria-hidden': 'true' }), el('span', { text }));
}
function showError(msg) {
  const e = $('wt-error');
  e.hidden = !msg;
  e.textContent = msg || '';
}

// ---------------------------------------------------------------- import

async function runImport(text) {
  clearResults(false); // also stops any check still running
  const run = state.run;
  const controller = new AbortController();
  state.controller = controller;
  showError('');
  status('busy', 'Reading the export…');
  try {
    const { entries, skipped } = await w.readExport(text);
    text = null; // drop the only copy of the plain-text export
    if (run !== state.run) return;
    if (!entries.length) throw new Error('No passwords found in that file.');
    w.markReuse(entries);
    state.entries = entries;
    $('wt-clear').disabled = false;
    status('busy', `Checking ${plural(entries.length, 'password')} against breaches…`);
    const listPromise = loadBreaches().catch((e) => e);
    const { requests } = await w.checkPwned(entries, {
      checkHash: w.hibpCheckHash(),
      signal: controller.signal,
      onProgress: (done, total) => { if (run === state.run) status('busy', `Checking passwords… ${fmt(done)} of ${fmt(total)}`); },
    });
    const list = await listPromise;
    if (run !== state.run) return;
    let listNote = '';
    if (list instanceof Error) listNote = ` Site breaches weren’t checked: ${list.message}`;
    else w.markSiteBreaches(entries, list.byDomain);
    state.sent = { requests, list: !(list instanceof Error), skipped, listCount: list instanceof Error ? 0 : list.count };
    const sum = w.summarise(entries);
    const problems = sum.total - sum.fine;
    status(problems ? 'bad' : 'ok', (problems ? `${plural(problems, 'login')} need attention.` : 'No problems found.') + listNote);
    renderResults();
    $('wt-add-import').hidden = !watch.remember || !entries.some((e) => e.site);
  } catch (e) {
    if (run !== state.run || e.name === 'AbortError') return;
    status('err', '');
    $('wt-status').hidden = true;
    showError(e.message || String(e));
    if (!state.entries.length) $('wt-clear').disabled = true;
  }
}

function badge(kind, text) { return el('span', { class: `wbadge ${kind}`, text }); }

function renderResults() {
  const entries = state.entries;
  const card = $('wt-results-card');
  card.hidden = !entries.length;
  if (!entries.length) return;
  const sum = w.summarise(entries);
  $('wt-summary').replaceChildren(
    el('span', { class: sum.pwned ? 'n bad' : 'n', text: `${fmt(sum.pwned)} breached` }),
    el('span', { class: sum.reused ? 'n warn' : 'n', text: `${fmt(sum.reused)} reused` }),
    el('span', { class: sum.siteBreached ? 'n warn' : 'n', text: `${fmt(sum.siteBreached)} on breached sites` }),
    el('span', { class: 'n ok', text: `${fmt(sum.fine)} of ${fmt(sum.total)} fine` }),
  );
  const showAll = $('wt-all').checked;
  const rows = entries.map((e) => ({ e, risk: w.riskOf(e) }))
    .filter((r) => showAll || r.risk > 0)
    .sort((a, b) => b.risk - a.risk || a.e.name.localeCompare(b.e.name));
  const list = $('wt-results');
  const MAX = 500;
  list.replaceChildren(...rows.slice(0, MAX).map(({ e }) => {
    const badges = [];
    if (e.pwned > 0) badges.push(badge('bad', `Password seen in breaches ${fmt(e.pwned)} time${e.pwned === 1 ? '' : 's'}`));
    if (e.reuse > 0) badges.push(badge('warn', `Same password on ${plural(e.reuse, 'other login')}`));
    if (e.length < 10) badges.push(badge('soft', `Short (${e.length} characters)`));
    const notes = (e.breaches || []).map((b) => el('li', {},
      el('strong', { text: b.title }), ` breach, ${month(b.breachDate)}, ${fmt(b.pwnCount)} accounts`,
      b.dataClasses.includes('Passwords') ? ', passwords included' : '',
      b.since === 'after' ? el('span', { class: 'since bad', text: ' · after you last changed this password' })
        : b.since === 'before' ? el('span', { class: 'since ok', text: ' · password changed since' }) : null,
    ));
    if (!badges.length && !notes.length) badges.push(badge('ok', 'No problems found'));
    return el('li', { class: 'watch-row' },
      el('div', { class: 'who' },
        el('span', { class: 'name', text: e.name }),
        el('span', { class: 'muted', text: [e.user, e.host && e.host !== e.name ? e.host : ''].filter(Boolean).join(' · ') })),
      el('div', { class: 'badges' }, ...badges),
      notes.length ? el('ul', { class: 'site-breaches' }, ...notes) : null);
  }));
  if (rows.length > MAX) list.append(el('li', { class: 'muted', text: `…and ${fmt(rows.length - MAX)} more.` }));
  if (!rows.length) list.append(el('li', { class: 'muted', text: 'Nothing needs attention. Turn on “Show all” to see every login.' }));

  const s = state.sent || {};
  $('wt-sent').replaceChildren(el('dl', {},
    el('dt', { text: 'Pwned Passwords' }), el('dd', { text: `${plural(s.requests || 0, 'request')} to api.pwnedpasswords.com/range/, each with only the first 5 characters of one password’s SHA-1 hash, with padding` }),
    el('dt', { text: 'Breach list' }), el('dd', { text: s.list ? `1 request to this site for the public list of ${fmt(s.listCount)} breached sites; matched here` : 'not loaded' }),
    el('dt', { text: 'Not sent' }), el('dd', { text: 'the file, passwords, full hashes, usernames, site names' }),
    el('dt', { text: 'Kept' }), el('dd', { text: 'hashes and results in this tab’s memory, until Clear, inactivity or closing the page' }),
  ), s.skipped ? el('p', { text: `${plural(s.skipped, 'row')} without a password ${s.skipped === 1 ? 'was' : 'were'} skipped.` }) : null);
}

function clearResults(all = true) {
  state.run++;
  state.controller?.abort();
  state.entries = [];
  state.sent = null;
  $('wt-results').replaceChildren();
  $('wt-summary').replaceChildren();
  $('wt-sent').replaceChildren();
  $('wt-results-card').hidden = true;
  $('wt-add-import').hidden = true;
  if (all) {
    $('wt-text').value = '';
    $('wt-file').value = '';
    $('wt-status').hidden = true;
    showError('');
    $('wt-clear').disabled = true;
    hibp.clearCache();
  }
}

// ---------------------------------------------------------------- watched sites

function addSites(list) {
  const set = new Set(watch.sites);
  let added = 0;
  for (const s of list) if (s && !set.has(s)) { set.add(s); added++; }
  watch.sites = [...set].sort();
  if (!watch.seen) watch.seen = new Date().toISOString();
  saveStore();
  renderWatch();
  return added;
}

async function renderWatch(load = true) {
  const body = $('wt-sites-body');
  body.hidden = !watch.remember;
  if (!watch.remember) return;
  $('wt-site-count').textContent = `${plural(watch.sites.length, 'site')} watched`;
  $('wt-site-list').replaceChildren(...watch.sites.map((s) => el('li', {},
    el('span', { text: s }),
    el('button', { type: 'button', class: 'chip-x', 'aria-label': `Stop watching ${s}`, title: 'Remove', text: '×', onclick: () => {
      watch.sites = watch.sites.filter((x) => x !== s);
      saveStore();
      renderWatch();
    } }))));
  const st = $('wt-watch-status');
  const list = $('wt-watch');
  if (!watch.sites.length) {
    st.replaceChildren(el('span', { class: 'muted', text: 'Add sites by name, or from an export above.' }));
    list.replaceChildren();
    $('wt-seen').hidden = true;
    return;
  }
  if (!load && !state.breachList) return;
  st.replaceChildren(el('span', { class: 'muted', text: 'Checking the breach list…' }));
  let bl;
  try { bl = await loadBreaches(); } catch (e) {
    st.replaceChildren(el('span', { class: 'muted', text: e.message }));
    return;
  }
  const rows = w.watchReport(watch.sites, bl.byDomain, watch.seen);
  const fresh = rows.filter((r) => r.isNew).length;
  st.replaceChildren(
    el('span', { class: fresh ? 'n bad' : 'n ok', text: fresh ? `${plural(fresh, 'new breach', 'new breaches')} since your last look` : 'Nothing new since your last look' }),
    el('span', { class: 'muted small', text: `${plural(rows.length, 'known breach', 'known breaches')} on watched sites · list updated ${bl.updated ? new Date(bl.updated).toLocaleString('en-AU', { dateStyle: 'medium', timeStyle: 'short' }) : 'recently'}` }),
  );
  list.replaceChildren(...rows.map((r) => el('li', { class: `watch-row${r.isNew ? ' new' : ''}` },
    el('div', { class: 'who' },
      el('span', { class: 'name', text: r.breach.title }),
      el('span', { class: 'muted', text: `${r.site} · ${month(r.breach.breachDate)} · ${fmt(r.breach.pwnCount)} accounts` })),
    el('div', { class: 'badges' },
      r.isNew ? badge('bad', 'New') : null,
      r.breach.dataClasses.includes('Passwords') ? badge('warn', 'Passwords leaked') : null,
      el('span', { class: 'muted small', text: r.breach.dataClasses.slice(0, 5).join(', ') })))));
  $('wt-seen').hidden = !fresh;
}

// ---------------------------------------------------------------- public

export function hasWatchData() { return state.entries.length > 0 || !!$('wt-text').value; }
export function clearWatch() { clearResults(true); }
export function onWatchShown() { if (watch.remember && watch.sites.length) renderWatch(); }

export function initWatch({ toast } = {}) {
  state.toast = toast || (() => {});
  const saved = loadStore();
  if (saved) Object.assign(watch, saved, { remember: true });
  $('wt-remember').checked = watch.remember;

  $('wt-file').addEventListener('change', async () => {
    const f = $('wt-file').files[0];
    if (!f) return;
    if (f.size > 10 * 1024 * 1024) { showError('That file is over 10 MB. Is it a password export?'); return; }
    const text = await f.text();
    $('wt-file').value = '';
    runImport(text);
  });
  $('wt-go').addEventListener('click', () => {
    const text = $('wt-text').value;
    $('wt-text').value = '';
    if (text.trim()) runImport(text);
  });
  $('wt-clear').addEventListener('click', () => { clearResults(true); state.toast('Cleared'); });
  $('wt-all').addEventListener('change', renderResults);

  $('wt-remember').addEventListener('change', () => {
    watch.remember = $('wt-remember').checked;
    if (!watch.remember) { watch.sites = []; watch.seen = null; }
    saveStore();
    $('wt-add-import').hidden = !watch.remember || !state.entries.some((e) => e.site);
    renderWatch();
    state.toast(watch.remember ? 'Watched sites are kept on this device' : 'Watched sites removed from this device');
  });
  const add = () => {
    const site = w.cleanSite($('wt-site').value);
    if (!site) { state.toast('Type a site name, like example.com'); return; }
    $('wt-site').value = '';
    state.toast(addSites([site]) ? `Watching ${site}` : `Already watching ${site}`);
  };
  $('wt-add').addEventListener('click', add);
  $('wt-site').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); add(); } });
  $('wt-add-import').addEventListener('click', () => {
    const n = addSites(state.entries.map((e) => e.site));
    state.toast(`Added ${plural(n, 'site')}`);
  });
  $('wt-seen').addEventListener('click', () => {
    watch.seen = new Date().toISOString();
    saveStore();
    renderWatch();
  });
  renderWatch(false); // the list loads when the tab is opened (onWatchShown)
}
