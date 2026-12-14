// ═══════════════════════════════════════════════════
//  backup.js — JSON backup export/import + the Google sign-in UI
//  (modal, sidebar account widget, Settings "Cloud sync" panel and the
//  retirement notice). Classic script on purpose: it keeps working when the
//  gauth.js module fails to load, and then says sign-in is unavailable.
//
//  window.SentinelBackup = { exportAll(), importFile(file) }
//  Node self-check for the validator / sanitiser / merge:  node js/backup.js
// ═══════════════════════════════════════════════════
(function (root) {
  'use strict';

  const K = {
    blocklist: 'sentinelx_blocklist',
    cases: 'sentinelx_cases',
    hist: 'sentinelx_intel_history',
    theme: 'nsd_theme',
  };
  const FORMAT = 'sentinelx-backup';
  const VERSION = 1;
  const MAX_BYTES = 5 * 1024 * 1024;
  const SEVERITIES = ['danger', 'warn', 'info'];
  const LIMITS = { blocklist: 10000, cases: 1000, items: 1000, hist: 12 };   // intel.js keeps 12

  // ── Pure helpers: hostile input in, known-field records out ──────────
  // Fields are read only when they are the object's OWN properties, and every
  // record is rebuilt from scratch (no spread / Object.assign of parsed data),
  // so "__proto__" / "constructor" keys are just ignored.
  const isObj = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
  const get = (o, k) => (isObj(o) && Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined);
  const str = (v, max = 500) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
  const iso = (v) => {
    const d = typeof v === 'string' || typeof v === 'number' ? new Date(v) : new Date(NaN);
    return Number.isNaN(d.getTime()) ? new Date().toISOString() : d.toISOString();
  };
  const ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
  const validIp = (ip) => typeof root.isValidBlockIP === 'function' && root.isValidBlockIP(ip);

  // Shape stored by blocklist.js: { id?, ip, reason, severity, added }
  function cleanBlock(e) {
    const ip = str(get(e, 'ip'), 64);
    if (!ip || !validIp(ip)) return null;
    const sev = get(e, 'severity');
    const out = {
      ip,
      reason: str(get(e, 'reason')) || 'Manually blocked',
      severity: SEVERITIES.includes(sev) ? sev : 'info',
      added: iso(get(e, 'added') ?? get(e, 'created_at')),
    };
    const id = get(e, 'id');
    if (typeof id === 'string' && ID_RE.test(id)) out.id = id;
    return out;
  }

  // Shape stored by cases.js: { id, name, notes, items:[{value, added}], created }
  let seq = 0;
  function cleanCase(c) {
    if (!isObj(c)) return null;
    const id = get(c, 'id');
    const rawItems = get(c, 'items');
    const items = [];
    for (const it of Array.isArray(rawItems) ? rawItems.slice(0, LIMITS.items) : []) {
      const value = str(get(it, 'value'));
      if (value) items.push({ value, added: iso(get(it, 'added')) });
    }
    return {
      id: typeof id === 'string' && ID_RE.test(id) ? id : `local-${Date.now()}-${seq++}`,
      name: str(get(c, 'name')) || 'Untitled case',
      notes: str(get(c, 'notes'), 20000),
      items,
      created: iso(get(c, 'created')),
    };
  }

  // Shape stored by intel.js: { type, value, ts:number }
  function cleanHist(h) {
    const value = str(get(h, 'value'));
    if (!value) return null;
    return { type: str(get(h, 'type'), 32) || 'unknown', value, ts: Date.parse(iso(get(h, 'ts'))) };
  }

  const cleanTheme = (t) => (t === 'dark' || t === 'light' ? t : null);

  // Run a cleaner over a list, counting why records were dropped.
  function cleanList(v, cleaner, max, label, skipped) {
    if (v === undefined) return [];
    if (!Array.isArray(v)) { skipped[`${label}: not a list`] = 1; return []; }
    const out = [];
    for (const x of v) {
      const c = out.length < max ? cleaner(x) : null;
      if (c) out.push(c);
      else {
        const why = out.length >= max ? `${label}: over the ${max} limit` : `${label}: invalid or incomplete`;
        skipped[why] = (skipped[why] || 0) + 1;
      }
    }
    return out;
  }

  // text → { ok:false, error } | { ok:true, exported_at, data, skipped }
  function parseBackup(text) {
    if (typeof text !== 'string' || text.length > MAX_BYTES) return { ok: false, error: 'Backup file is larger than 5 MB.' };
    let doc;
    try { doc = JSON.parse(text); } catch { return { ok: false, error: 'This file is not valid JSON.' }; }
    if (get(doc, 'format') !== FORMAT) return { ok: false, error: 'This is not a SentinelX backup file.' };
    if (get(doc, 'version') !== VERSION) return { ok: false, error: `Unsupported backup version (expected ${VERSION}).` };
    const data = get(doc, 'data');
    if (!isObj(data)) return { ok: false, error: 'The backup has no data section.' };
    const skipped = Object.create(null);
    const theme = get(get(data, 'settings'), 'theme');
    if (theme !== undefined && !cleanTheme(theme)) skipped['theme: not dark/light'] = 1;
    return {
      ok: true,
      exported_at: iso(get(doc, 'exported_at')),
      skipped,
      data: {
        blocklist: cleanList(get(data, 'blocklist'), cleanBlock, LIMITS.blocklist, 'blocklist entries', skipped),
        cases: cleanList(get(data, 'cases'), cleanCase, LIMITS.cases, 'cases', skipped),
        intel_history: cleanList(get(data, 'intel_history'), cleanHist, 1000, 'history entries', skipped),
        theme: cleanTheme(theme),
      },
    };
  }

  // Merge imported records into the local ones. Never replaces: existing
  // entries win, imports only add what is missing.
  function mergeAll(local, inc) {
    const added = { blocklist: 0, cases: 0, intel_history: 0 };
    const dupes = { blocklist: 0, cases: 0, intel_history: 0 };

    const blocklist = local.blocklist.slice();
    const ips = new Set(blocklist.map((e) => get(e, 'ip')));
    for (const e of inc.blocklist) {
      if (ips.has(e.ip)) { dupes.blocklist++; continue; }
      ips.add(e.ip);
      // Imports live on this device only: drop any cloud id.
      blocklist.push({ ip: e.ip, reason: e.reason, severity: e.severity, added: e.added });
      added.blocklist++;
    }

    // Cloud ids become local-<id> so a later sign-in uploads them instead of dropping them.
    const key = (id) => String(id).replace(/^local-/, '');
    const cases = local.cases.slice();
    const ids = new Set(cases.map((c) => key(get(c, 'id'))));
    for (const c of inc.cases) {
      const k = key(c.id);
      if (ids.has(k)) { dupes.cases++; continue; }
      ids.add(k);
      cases.push({ id: 'local-' + k, name: c.name, notes: c.notes, items: c.items, created: c.created });
      added.cases++;
    }

    const hist = local.intel_history.slice();
    const vals = new Set(hist.map((h) => get(h, 'value')));
    for (const h of inc.intel_history) {
      if (vals.has(h.value)) { dupes.intel_history++; continue; }
      vals.add(h.value);
      hist.push({ type: h.type, value: h.value, ts: h.ts });
      added.intel_history++;
    }
    hist.sort((a, b) => (Number(get(b, 'ts')) || 0) - (Number(get(a, 'ts')) || 0));
    const intel_history = hist.slice(0, LIMITS.hist);

    const theme = !local.theme && inc.theme ? inc.theme : null;   // only fills an unset theme
    return { blocklist, cases, intel_history, theme, added, dupes };
  }

  // Local + (optional) cloud copy → export document. Same cleaners as import,
  // so only known fields leave the device (no keys, tokens or geo cache).
  function buildExport(local, cloud, now = new Date()) {
    const skipped = Object.create(null);
    const byKey = (list, keyOf) => {
      const seen = new Set();
      return list.filter((x) => { const k = keyOf(x); if (seen.has(k)) return false; seen.add(k); return true; });
    };
    const cloudBlocks = (cloud?.blocklist || []).map((e) => ({
      id: get(e, 'id'), ip: get(e, 'ip'), reason: get(e, 'reason'), severity: get(e, 'severity'), added: get(e, 'created_at'),
    }));
    const blocklist = byKey(cleanList([...local.blocklist, ...cloudBlocks], cleanBlock, LIMITS.blocklist, 'b', skipped), (e) => e.ip);
    const cases = byKey(cleanList([...local.cases, ...(cloud?.cases || [])], cleanCase, LIMITS.cases, 'c', skipped), (c) => c.id);
    const intel_history = cleanList(local.intel_history, cleanHist, LIMITS.hist, 'h', skipped);
    const theme = cleanTheme(local.theme) || cleanTheme(get(cloud?.prefs, 'theme'));
    return {
      format: FORMAT,
      version: VERSION,
      exported_at: now.toISOString(),
      data: { blocklist, cases, intel_history, settings: { theme } },
      meta: {
        cloud_included: !!cloud,
        counts: { blocklist: blocklist.length, cases: cases.length, intel_history: intel_history.length },
      },
    };
  }

  function summary(parsed, m) {
    const lines = [
      `Import this SentinelX backup (exported ${parsed.exported_at.slice(0, 10)})?`,
      '',
      `Blocklist: ${m.added.blocklist} new IPs (${m.dupes.blocklist} already here)`,
      `Cases: ${m.added.cases} new (${m.dupes.cases} already here)`,
      `Intel history: ${m.added.intel_history} new (${m.dupes.intel_history} already here; the newest 12 are kept)`,
    ];
    if (m.theme) lines.push(`Theme: ${m.theme} (you have none set)`);
    const sk = Object.entries(parsed.skipped);
    lines.push('', sk.length ? 'Skipped:' : 'Nothing was skipped.');
    for (const [why, n] of sk) lines.push(`  ${n} × ${why}`);
    lines.push('', 'Data is merged into this device only; nothing existing is replaced.');
    return lines.join('\n');
  }

  const pure = { parseBackup, mergeAll, buildExport, cleanBlock, cleanCase, cleanHist, summary };

  if (typeof window === 'undefined') { root.__backupPure = pure; return; }

  // ── Browser ─────────────────────────────────────────
  const $ = (id) => document.getElementById(id);
  const toast = (m, t) => (window.showToast || (() => {}))(m, t);
  const arr = (k) => { try { const v = JSON.parse(localStorage.getItem(k)); return Array.isArray(v) ? v : []; } catch { return []; } };
  const readLocal = () => ({
    blocklist: arr(K.blocklist), cases: arr(K.cases), intel_history: arr(K.hist), theme: localStorage.getItem(K.theme),
  });
  const signedIn = () => !!window.GAuth?.isSignedIn?.();

  async function exportAll() {
    let cloud = null;
    if (signedIn()) {
      try {
        const [blocklist, cases, prefs] = await Promise.all([
          GAuth.store.listBlocklist(), GAuth.store.listCases(), GAuth.loadPrefs?.(),
        ]);
        cloud = { blocklist, cases, prefs };
      } catch (e) {
        console.warn('cloud export failed:', e);
        toast('Could not read your cloud copy; exporting this device only', 'warn');
      }
    }
    const doc = buildExport(readLocal(), cloud);
    const day = new Date().toLocaleDateString('en-CA');   // YYYY-MM-DD, local date
    SentinelDownload(`sentinelx-backup-${day}.json`, JSON.stringify(doc, null, 2), 'application/json');
    toast(`Backup exported${cloud ? ' (includes your cloud copy)' : ''}`, 'success');
  }

  async function importFile(file) {
    if (!file) return;
    if (signedIn()) { toast('Sign out first: imports go to this device only, and cloud sync is being retired', 'warn'); return; }
    if (file.size > MAX_BYTES) { toast('Backup file is larger than 5 MB; not imported', 'danger'); return; }
    let text;
    try { text = await file.text(); } catch { toast('Could not read that file', 'danger'); return; }
    const parsed = parseBackup(text);
    if (!parsed.ok) { toast(parsed.error, 'danger'); return; }
    const m = mergeAll(readLocal(), parsed.data);
    if (!confirm(summary(parsed, m))) return;
    const keys = [K.blocklist, K.cases, K.hist, K.theme];
    const snap = keys.map(k => localStorage.getItem(k));
    try {
      localStorage.setItem(K.blocklist, JSON.stringify(m.blocklist));
      localStorage.setItem(K.cases, JSON.stringify(m.cases));
      localStorage.setItem(K.hist, JSON.stringify(m.intel_history));
      if (m.theme) localStorage.setItem(K.theme, m.theme);
    } catch {
      // Clear first, then restore: the footprint never exceeds the original, so this can't hit the quota.
      keys.forEach(k => localStorage.removeItem(k));
      keys.forEach((k, i) => { if (snap[i] !== null) localStorage.setItem(k, snap[i]); });
      toast('Not enough browser storage for this backup; nothing was imported', 'danger');
      return;
    }
    location.reload();
  }

  window.SentinelBackup = { exportAll, importFile };

  // ── Auth modal + account widget + cloud panel + retirement notice ──
  const DISMISS_KEY = 'sentinelx_retire_dismissed';
  const userNow = () => {
    const u = window.GAuth?.user?.();
    return u ? { email: u.email || '', name: u.displayName || '' } : null;
  };
  const unavailable = () => !window.GAuth
    ? 'Google sign-in is unavailable right now (it could not load). Everything else works without an account.'
    : window.GAuth.configured === false ? 'Google sign-in isn’t configured on this site.' : '';

  function render(user) {
    const signin = $('account-signin'), info = $('account-info');
    if (signin && info) {
      signin.style.display = user ? 'none' : 'flex';
      info.style.display = user ? 'flex' : 'none';
      if (user) {
        info.setAttribute('data-tip', user.email || 'Google account');
        const avatar = $('account-avatar'), email = $('account-email'), st = $('account-status');
        if (avatar) avatar.textContent = (user.email[0] || user.name[0] || 'G').toUpperCase();
        if (email) email.textContent = user.email || user.name || 'Google account';
        if (st) { st.textContent = 'Synced'; st.className = 'account-status'; }
      }
    }
    const state = $('cloud-sync-state');
    if (state) state.textContent = user ? `Signed in as ${user.email || user.name || 'Google account'}` : (unavailable() || 'Not signed in');
    const cin = $('cloud-signin'), cout = $('cloud-signout');
    if (cin) { cin.hidden = !!user; cin.disabled = !!unavailable(); }
    if (cout) cout.hidden = !user;
    const notice = $('cloud-retire');
    if (notice) notice.hidden = !user || sessionStorage.getItem(DISMISS_KEY) === '1';
  }

  function openAuth() {
    const modal = $('auth-modal');
    if (!modal) return;
    const why = unavailable();
    if (why) {
      const sub = $('auth-sub');
      if (sub) sub.textContent = why;
      const g = $('auth-google');
      if (g) g.disabled = true;
    }
    modal.classList.add('modal-open');   // main.js moves focus in and restores it on close
  }
  const closeAuth = () => $('auth-modal')?.classList.remove('modal-open');

  function googleSignIn() {
    const why = unavailable();
    if (why) { toast(why, 'warn'); return; }
    GAuth.signIn();   // reports its own failures
  }

  // Sign-out hygiene: nothing from the account stays on a shared device.
  function afterSignOut() {
    for (const k of [K.cases, K.hist, 'sentinelx_geo_cache_v2']) localStorage.removeItem(k);
    sessionStorage.removeItem('sentinelx_anthropic_key');
    window.refreshCases?.();
  }

  document.addEventListener('sentinel:auth', (e) => {
    const { user, signedOut } = e.detail || {};
    render(user || null);
    if (user && $('auth-modal')?.classList.contains('modal-open')) {
      closeAuth();
      $('account-signout')?.focus();   // the trigger (#account-signin) is now hidden
    }
    if (signedOut) afterSignOut();
  });

  function init() {
    render(userNow());
    $('account-signin')?.addEventListener('click', openAuth);
    $('auth-close')?.addEventListener('click', closeAuth);
    $('auth-modal')?.addEventListener('click', (e) => { if (e.target === e.currentTarget) closeAuth(); });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && $('auth-modal')?.classList.contains('modal-open')) closeAuth();
    });
    $('auth-google')?.addEventListener('click', googleSignIn);
    $('cloud-signin')?.addEventListener('click', googleSignIn);
    const signOut = () => window.GAuth?.signOut?.();
    $('account-signout')?.addEventListener('click', signOut);
    $('cloud-signout')?.addEventListener('click', signOut);

    $('cloud-retire-dismiss')?.addEventListener('click', () => {
      sessionStorage.setItem(DISMISS_KEY, '1');
      const n = $('cloud-retire');
      if (n) n.hidden = true;
    });

    // Every export button carries data-backup="export" (settings, panel, notice).
    document.addEventListener('click', (e) => {
      if (e.target.closest?.('[data-backup="export"]')) exportAll();
    });
    const input = $('backup-import-file');
    $('backup-import-btn')?.addEventListener('click', () => input?.click());
    input?.addEventListener('change', () => {
      const f = input.files?.[0];
      input.value = '';   // allow re-picking the same file
      importFile(f);
    });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})(typeof window !== 'undefined' ? window : globalThis);

// ── Self-check (Node only): `node js/backup.js` ──────────
if (typeof window === 'undefined' && typeof require !== 'undefined' && require.main === module) {
  const assert = require('assert');
  const fs = require('fs');
  const path = require('path');
  // Use the real isValidBlockIP from blocklist.js (which touches the DOM, so only the function is loaded).
  const src = fs.readFileSync(path.join(__dirname, 'blocklist.js'), 'utf8');
  const fnSrc = src.match(/function isValidBlockIP\([\s\S]*?\n}\n/)[0];
  globalThis.isValidBlockIP = new Function(`${fnSrc}; return isValidBlockIP;`)();
  const { parseBackup, mergeAll, buildExport, summary } = globalThis.__backupPure;

  const doc = (data, extra = {}) => JSON.stringify({ format: 'sentinelx-backup', version: 1, exported_at: '2026-01-02T00:00:00Z', data, ...extra });
  assert.strictEqual(parseBackup('{nope').ok, false, 'bad JSON');
  assert.strictEqual(parseBackup(JSON.stringify({ format: 'other', version: 1, data: {} })).ok, false, 'wrong format');
  assert.strictEqual(parseBackup(JSON.stringify({ format: 'sentinelx-backup', version: '1', data: {} })).ok, false, 'version must be exactly 1');
  assert.strictEqual(parseBackup(JSON.stringify({ format: 'sentinelx-backup', version: 2, data: {} })).ok, false, 'future version');
  assert.strictEqual(parseBackup('x'.repeat(5 * 1024 * 1024 + 1)).ok, false, '5 MB cap');

  const xss = '<script>alert(1)</script><img src=x onerror="alert(2)">';
  const big = 'A'.repeat(100 * 1024);
  const hostile = '{"format":"sentinelx-backup","version":1,"exported_at":"garbage","__proto__":{"polluted":1},' +
    '"constructor":{"prototype":{"polluted":2}},"data":{"__proto__":{"polluted":3},' +
    '"blocklist":[{"ip":"1.2.3.4","reason":' + JSON.stringify(xss) + ',"severity":"evil\\" onclick=\\"x","added":"not a date","__proto__":{"polluted":4},"extra":"dropped"},' +
    '{"ip":"1.2.3.4","reason":"dup"},{"ip":"999.1.1.1"},{"ip":"<img src=x>"},{"ip":12345},null,"str",' +
    '{"ip":"2001:db8::1","reason":' + JSON.stringify(big) + ',"severity":"warn","id":"cloudId1"}],' +
    '"cases":[{"id":"\\"><img src=x>","name":' + JSON.stringify(xss) + ',"notes":' + JSON.stringify(big) + ',"items":[{"value":' + JSON.stringify(xss) + ',"added":123},{"value":""},{"nope":1},5],"created":"2020-01-01","constructor":"x"},' +
    '{"id":"abc","name":"Case B","items":"not array"},{"id":"abc","name":"dup"},[]],' +
    '"intel_history":[{"type":"ip","value":"8.8.8.8","ts":1700000000000},{"value":""},{"type":' + JSON.stringify(big) + ',"value":"x.com","ts":"bad"}],' +
    '"settings":{"theme":"neon"}}}';
  const p = parseBackup(hostile);
  assert.ok(p.ok, 'hostile but well-formed file parses');
  const { blocklist, cases, intel_history, theme } = p.data;
  assert.strictEqual(blocklist.length, 3, '1.2.3.4 (twice, deduped at merge) + IPv6');
  assert.deepStrictEqual(Object.keys(blocklist[0]).sort(), ['added', 'ip', 'reason', 'severity'], 'known fields only');
  assert.strictEqual(blocklist[0].reason, xss.trim(), 'markup is stored as inert text');
  assert.strictEqual(blocklist[0].severity, 'info', 'severity clamped');
  assert.ok(!Number.isNaN(Date.parse(blocklist[0].added)), 'bad date → now');
  assert.strictEqual(blocklist[2].reason.length, 500, 'reason capped');
  assert.strictEqual(blocklist[2].id, 'cloudId1');
  assert.strictEqual(cases.length, 3, 'array entry dropped; dup kept until merge');
  assert.ok(/^local-/.test(cases[0].id), 'unsafe id replaced');
  assert.strictEqual(cases[0].notes.length, 20000, 'notes capped');
  assert.strictEqual(cases[0].name, xss.trim(), 'name kept as inert text');
  assert.deepStrictEqual(cases[0].items.map((i) => i.value), [xss.trim().slice(0, 500)], 'only valid items');
  assert.deepStrictEqual(Object.keys(cases[0]).sort(), ['created', 'id', 'items', 'name', 'notes']);
  assert.deepStrictEqual(cases[1].items, [], 'non-array items → []');
  assert.strictEqual(intel_history.length, 2);
  assert.strictEqual(intel_history[1].type.length, 32, 'type capped');
  assert.strictEqual(theme, null, 'bad theme rejected');
  const skippedText = Object.keys(p.skipped).join('|');
  assert.ok(skippedText.includes('blocklist entries') && skippedText.includes('theme'), 'skips are reported');

  const local = { blocklist: [{ ip: '2001:db8::1', reason: 'mine', severity: 'danger', added: '2026-01-01T00:00:00Z' }],
    cases: [{ id: 'local-abc', name: 'Existing', notes: '', items: [], created: '2026-01-01T00:00:00Z' }],
    intel_history: [{ type: 'ip', value: '8.8.8.8', ts: 1 }], theme: null };
  const m = mergeAll(local, p.data);
  assert.deepStrictEqual(m.blocklist.map((e) => e.ip), ['2001:db8::1', '1.2.3.4'], 'deduped by ip, local kept');
  assert.strictEqual(m.blocklist[0].reason, 'mine', 'never replaces');
  assert.ok(!('id' in m.blocklist[1]), 'imported entries are device-only');
  assert.strictEqual(m.added.blocklist, 1);
  assert.strictEqual(m.dupes.blocklist, 2);
  assert.strictEqual(m.cases.filter((c) => c.id === 'local-abc').length, 1, 'abc deduped against local-abc');
  assert.strictEqual(m.cases[0].name, 'Existing');
  assert.ok(m.cases.every((c) => c.id.startsWith('local-')), 'imported cases are local');
  assert.deepStrictEqual(m.intel_history.map((h) => h.value).sort(), ['8.8.8.8', 'x.com']);
  assert.ok(summary(p, m).includes('Skipped:'));

  const merged = mergeAll({ blocklist: [], cases: [], intel_history: [], theme: null },
    parseBackup(doc({ settings: { theme: 'light' } })).data);
  assert.strictEqual(merged.theme, 'light', 'theme fills an unset theme');
  assert.strictEqual(mergeAll({ ...local, theme: 'dark' }, { blocklist: [], cases: [], intel_history: [], theme: 'light' }).theme, null, 'existing theme kept');

  // Export: merges the cloud copy, dedupes, and round-trips through import.
  const ex = buildExport(
    { blocklist: [{ id: 'a1', ip: '1.1.1.1', reason: 'r', severity: 'danger', added: '2026-01-01T00:00:00Z', token: 'secret' }],
      cases: [{ id: 'c1', name: 'n', notes: '', items: [], created: '2026-01-01T00:00:00Z' }], intel_history: [], theme: 'dark' },
    { blocklist: [{ id: 'a1', ip: '1.1.1.1', reason: 'r', severity: 'danger', created_at: '2026-01-01T00:00:00Z' },
      { id: 'a2', ip: '9.9.9.9', reason: 'cloud', severity: 'warn', created_at: '2026-01-03T00:00:00Z' }],
      cases: [{ id: 'c1', name: 'n' }, { id: 'c2', name: 'cloud case', items: [] }], prefs: { theme: 'light' } },
    new Date('2026-02-01T00:00:00Z'));
  assert.deepStrictEqual(ex.meta, { cloud_included: true, counts: { blocklist: 2, cases: 2, intel_history: 0 } });
  assert.strictEqual(ex.data.settings.theme, 'dark', 'local theme wins');
  assert.ok(!JSON.stringify(ex).includes('secret'), 'unknown fields never exported');
  assert.strictEqual(parseBackup(JSON.stringify(ex)).data.blocklist.length, 2, 'export round-trips');

  assert.strictEqual(({}).polluted, undefined, 'Object.prototype untouched');
  assert.deepStrictEqual(Object.keys(Object.prototype), [], 'no keys added to Object.prototype');
  console.log('backup.js self-check ok');
}
