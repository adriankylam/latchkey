// Kennel's cost guard: is one of this app's heavy features paused because a
// free allowance is nearly used up? Asks Kennel over the GUARD service binding
// (KennelGuard RPC entrypoint; service binding calls aren't billed as extra
// requests), keeps the answer for 5 minutes per isolate, and fails open: if
// Kennel can't be reached or answers slowly, nothing is paused.
const TTL = 5 * 60_000;
const TIMEOUT = 2000;
let cache = { at: 0, flags: null };

export function resetGuardCache() { cache = { at: 0, flags: null }; }

export async function guardFlags(env, now = Date.now()) {
  if (!env.GUARD || typeof env.GUARD.flags !== 'function') return {};
  if (cache.flags && now - cache.at < TTL) return cache.flags;
  let flags = {};
  try {
    let timer;
    const late = new Promise((resolve) => { timer = setTimeout(() => resolve(null), TIMEOUT); });
    flags = (await Promise.race([env.GUARD.flags(), late])) || {};
    clearTimeout(timer);
  } catch (err) {
    console.warn('cost guard unreachable', err && err.message);
  }
  cache = { at: now, flags: flags && typeof flags === 'object' ? flags : {} };
  return cache.flags;
}

// { until, reason, by } when the feature is paused now, else null. until: null
// means paused by hand in Kennel, with no end time.
export async function guardPaused(env, feature, now = Date.now()) {
  const f = (await guardFlags(env, now))[feature];
  if (!f) return null;
  if (f.until && !(Date.parse(f.until) > now)) return null;
  return { until: f.until || null, reason: String(f.reason || 'Paused by Kennel'), by: f.by === 'manual' ? 'manual' : 'auto' };
}

// Seconds until a pause ends, for Retry-After (an hour at most, so clients check back).
export function retryAfter(p, now = Date.now()) {
  if (!p || !p.until) return 3600;
  return Math.max(60, Math.min(3600, Math.ceil((Date.parse(p.until) - now) / 1000)));
}
