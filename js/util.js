// ═══════════════════════════════════════════════════
//  util.js — shared browser helpers used across modules.
//  Loaded FIRST, before toast.js and every feature module.
//  Dependency-free. Self-check under Node: `node js/util.js`.
// ═══════════════════════════════════════════════════
(function (root) {
  'use strict';

  // ── Safe HTML ─────────────────────────────────────
  // Every HTML string the app renders is built with the html`` tag: each
  // ${value} is escaped unless it is itself html`` output, and arrays are
  // rendered item by item (so list.map(x => html`<li>${x}</li>`) nests).
  // null, undefined and false render as nothing, so `${cond && html`…`}` works.
  //
  // setHTML(el, value) is the ONLY place in the app that writes innerHTML,
  // and it accepts nothing but html`` output. Under Trusted Types it goes
  // through the single 'sentinelx-html' policy, whose createHTML refuses any
  // string setHTML is not passing at that moment: no raw passthrough and no
  // 'default' policy. Static markup is written as html`…` too.
  const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };
  const escHtml = (s) => String(s ?? '').replace(/[&<>"'`]/g, (c) => ESC[c]);

  const MINT = Symbol('sentinelx-html');
  class SafeHTML {
    #s;
    constructor(s, mint) {
      if (mint !== MINT) throw new TypeError('Build HTML with the html`` tag');
      this.#s = s;
      Object.freeze(this);
    }
    static is(v) { return typeof v === 'object' && v !== null && #s in v; }
    toString() { return SafeHTML.is(this) ? this.#s : ''; }   // a forged prototype object renders as nothing
  }

  const part = (v) =>
    v == null || v === false ? ''
      : SafeHTML.is(v) ? v.toString()
        : Array.isArray(v) ? v.map(part).join('')
          : escHtml(v);

  function html(strings, ...values) {
    if (!Array.isArray(strings) || !Array.isArray(strings.raw) || !Object.isFrozen(strings)) {
      throw new TypeError('html is a template tag: html`<b>${value}</b>`');
    }
    let out = strings[0];
    for (let i = 0; i < values.length; i++) out += part(values[i]) + strings[i + 1];
    return new SafeHTML(out, MINT);
  }

  let passing = null;
  let policy = null;
  try {
    policy = root.trustedTypes?.createPolicy('sentinelx-html', {
      createHTML(s) {
        if (passing === null || s !== passing) throw new TypeError('sentinelx-html only renders html`` output');
        return s;
      },
      // The only script URL the app loads at runtime is its own service worker.
      createScriptURL(u) {
        if (u !== 'sw.js') throw new TypeError('sentinelx-html only allows the sw.js script URL');
        return u;
      },
    }) ?? null;
  } catch (e) {
    console.warn('Trusted Types policy unavailable:', e);
  }

  // Trusted Types: navigator.serviceWorker.register needs a TrustedScriptURL.
  root.SentinelSWURL = () => (policy ? policy.createScriptURL('sw.js') : 'sw.js');

  function setHTML(el, value) {
    if (!SafeHTML.is(value)) throw new TypeError('setHTML() only accepts html`` output');
    const s = value.toString();
    if (!policy) { el.innerHTML = s; return; }
    passing = s;
    try { el.innerHTML = policy.createHTML(s); } finally { passing = null; }
  }

  // For an href/src that comes from data: http(s) and mailto pass, anything
  // else (javascript:, data:, vbscript:…) becomes '#'. Escaping still applies.
  function safeUrl(u) {
    try {
      const p = new URL(String(u), 'https://invalid.example/').protocol;
      return p === 'https:' || p === 'http:' || p === 'mailto:' ? String(u) : '#';
    } catch {
      return '#';
    }
  }

  // ── Geolocation (ipwho.is, cached) ────────────────────
  // One implementation for every module that needs an IP's location.
  // Contract: resolves to a normalized entry
  //   { ok:true, lat, lon, city, country, code, isp }  on success,
  //   { ok:false }                                      on a definite miss (cached),
  //   { ok:false, transient:true }                      on a network error (NOT cached — retry later).
  // Successes and definite misses are cached under the shared key so a known IP
  // is never re-fetched; transient failures are left uncached.
  const SentinelGeo = (function () {
    const KEY = 'sentinelx_geo_cache_v2';
    const load = () => { try { return JSON.parse(localStorage.getItem(KEY)) || {}; } catch { return {}; } };

    async function geo(ip) {
      const cache = load();
      if (cache[ip]) return cache[ip];               // any cached verdict, ok or miss
      let d;
      try {
        const res = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`);
        if (!res.ok) return { ok: false, transient: true };
        d = await res.json();
      } catch {
        return { ok: false, transient: true };
      }
      const entry = d && d.success
        ? { ok: true, lat: d.latitude, lon: d.longitude, city: d.city || '', country: d.country || '', code: d.country_code || '', isp: d.connection?.isp || '' }
        : { ok: false };
      const c = load(); c[ip] = entry; localStorage.setItem(KEY, JSON.stringify(c));
      return entry;
    }
    geo.cached = (ip) => !!load()[ip];   // for pacing decisions (skip the sleep on a cache hit)
    geo.KEY = KEY;
    return geo;
  })();

  // ── RDAP via the IANA bootstrap ───────────────────────
  // data.iana.org/rdap/dns.json maps ~1,200 TLDs to ~380 registry hosts. A CSP
  // cannot list them all, so only the registries below are reachable; they
  // cover .com .net .org and the largest gTLD back-ends. KEEP THIS LIST IN
  // SYNC with connect-src in app.html. Any other TLD gets an honest reason
  // instead of a silent failure.
  const RDAP_HOSTS = [
    'rdap.verisign.com',                 // .com .net
    'rdap.publicinterestregistry.org',   // .org
    'rdap.identitydigital.services',     // ~450 gTLDs: .info .ai .live .pro …
    'rdap.centralnic.com',               // .xyz .icu …
    'rdap.radix.host',                   // .online .site .store .tech …
    'pubapi.registry.google',            // .app .dev …
    'rdap.nominet.uk',                   // .uk and ~80 brand gTLDs
    'rdap.gmoregistry.net',              // .shop …
    'rdap.zdnsgtld.com',                 // .top …
    'tld-rdap.verisign.com',             // .cc and other Verisign-run TLDs
  ];
  let rdapBoot = null;
  function rdapBootstrap() {
    rdapBoot ??= fetch('https://data.iana.org/rdap/dns.json')
      .then((r) => { if (!r.ok) throw new Error(`IANA bootstrap returned ${r.status}`); return r.json(); })
      .then((j) => {
        const map = new Map();
        for (const [tlds, urls] of j.services || []) {
          const u = (urls || []).find((x) => String(x).startsWith('https://'));
          if (u) for (const t of tlds) map.set(String(t).toLowerCase(), u.endsWith('/') ? u : u + '/');
        }
        return map;
      })
      .catch((e) => { rdapBoot = null; throw e; });   // retry on the next lookup
    return rdapBoot;
  }

  // Resolves to { ok:true, data, host } or { ok:false, reason, tld?, host?, status? }.
  // reason: 'bootstrap'  IANA bootstrap unreachable
  //         'no-rdap'    the TLD's registry publishes no RDAP service
  //         'blocked'    registry exists but is not on the CSP allowlist above
  //         'not-found'  registry answered 404 (domain not registered)
  //         'http' | 'network'  any other failure
  async function rdapDomain(domain) {
    const name = String(domain ?? '').trim().toLowerCase().replace(/\.$/, '');
    const tld = name.split('.').pop();
    let map;
    try { map = await rdapBootstrap(); } catch { return { ok: false, reason: 'bootstrap' }; }
    const base = map.get(tld);
    if (!base) return { ok: false, reason: 'no-rdap', tld };
    const host = new URL(base).host;
    if (!RDAP_HOSTS.includes(host)) return { ok: false, reason: 'blocked', tld, host };
    let res;
    try { res = await fetch(base + 'domain/' + encodeURIComponent(name)); }
    catch { return { ok: false, reason: 'network', host }; }
    // Registries only hold registered (two-label) names; a 404 on a deeper name says nothing about registration.
    if (res.status === 404) return name.split('.').length === 2 ? { ok: false, reason: 'not-found', host } : { ok: false, reason: 'not-found', registrable: false, host };
    if (!res.ok) return { ok: false, reason: 'http', status: res.status, host };
    try { return { ok: true, data: await res.json(), host }; }
    catch { return { ok: false, reason: 'http', status: res.status, host }; }
  }

  // One-line, user-facing explanation for a failed rdapDomain() result.
  function rdapReason(r) {
    switch (r?.reason) {
      case 'no-rdap':   return `.${r.tld} publishes no RDAP service, so registration data is unavailable.`;
      case 'blocked':   return `The .${r.tld} registry (${r.host}) is not on this site's connection allowlist (CSP), so it can't be queried from the browser.`;
      case 'not-found': return r.registrable === false
        ? 'The registry has no record of this exact name. Registries only hold registered domains, so try the parent domain.'
        : 'The registry has no record of this domain (not registered).';
      case 'bootstrap': return 'Could not reach the IANA RDAP bootstrap (data.iana.org).';
      case 'http':      return `The registry returned HTTP ${r.status}.`;
      default:          return 'The registry could not be reached.';
    }
  }

  // ── File download (Blob → object URL → click) ─────────
  function SentinelDownload(filename, text, mime = 'text/plain') {
    const url = URL.createObjectURL(new Blob([text], { type: mime }));
    const a = document.createElement('a');
    a.href = url; a.download = filename; a.click();
    URL.revokeObjectURL(url);
  }

  Object.assign(root, {
    html, setHTML, escHtml, safeUrl,
    SentinelGeo, SentinelDownload,
    SentinelRDAP: { domain: rdapDomain, reason: rdapReason, HOSTS: RDAP_HOSTS },
  });
})(typeof window !== 'undefined' ? window : globalThis);

// ── Self-check (Node only): `node js/util.js` ──────────
if (typeof window === 'undefined' && typeof require !== 'undefined' && require.main === module) {
  const assert = require('assert');
  const evil = '<img src=x onerror="alert(1)">\'`&';
  const out = String(html`<p title="${evil}">${evil}</p>`);
  assert.ok(!out.includes('<img'), 'interpolations are escaped');
  assert.strictEqual(out, '<p title="&lt;img src=x onerror=&quot;alert(1)&quot;&gt;&#39;&#96;&amp;">&lt;img src=x onerror=&quot;alert(1)&quot;&gt;&#39;&#96;&amp;</p>');
  assert.strictEqual(String(html`<ul>${['a', '<b>'].map((x) => html`<li>${x}</li>`)}</ul>`), '<ul><li>a</li><li>&lt;b&gt;</li></ul>', 'nested + arrays');
  assert.strictEqual(String(html`${null}${undefined}${false}${0}`), '0', 'null/undefined/false render nothing, 0 renders');
  assert.throws(() => html('<b>raw</b>'), TypeError, 'html must be used as a tag');
  assert.throws(() => html(Object.assign(['<b>'], { raw: ['<b>'] })), TypeError, 'unfrozen fake strings array is refused');
  const fake = Object.create(Object.getPrototypeOf(html``));
  assert.strictEqual(String(html`<i>${fake}</i>`), '<i></i>', 'a forged SafeHTML is not trusted and renders nothing');
  assert.throws(() => new (Object.getPrototypeOf(html``).constructor)('<script>'), TypeError, 'constructor is not usable directly');
  const el = {};
  setHTML(el, html`<b>${'<i>'}</b>`);
  assert.strictEqual(el.innerHTML, '<b>&lt;i&gt;</b>');
  assert.throws(() => setHTML(el, '<b>raw</b>'), TypeError, 'setHTML refuses raw strings');
  assert.throws(() => setHTML(el, fake), TypeError, 'setHTML refuses forged SafeHTML');
  for (const bad of ['javascript:alert(1)', ' JaVaScRiPt:alert(1)', 'data:text/html,x', 'vbscript:x']) assert.strictEqual(safeUrl(bad), '#', bad);
  for (const ok of ['https://nvd.nist.gov/vuln/detail/CVE-2024-1', 'http://example.com', 'mailto:a@b.c', '#intel']) assert.strictEqual(safeUrl(ok), ok, ok);

  (async () => {
    const realFetch = globalThis.fetch;
    const calls = [];
    globalThis.fetch = async (url) => {
      calls.push(String(url));
      if (String(url).includes('data.iana.org')) {
        return new Response(JSON.stringify({ services: [
          [['com', 'net'], ['https://rdap.verisign.com/com/v1/']],
          [['io'], ['https://rdap.example-io.net/']],
        ] }), { status: 200 });
      }
      if (String(url).includes('nosuch')) return new Response('', { status: 404 });
      return new Response(JSON.stringify({ ldhName: 'EXAMPLE.COM' }), { status: 200 });
    };
    try {
      const ok = await SentinelRDAP.domain('Example.com.');
      assert.ok(ok.ok && ok.data.ldhName === 'EXAMPLE.COM', 'allowlisted registry answers');
      assert.ok(calls.includes('https://rdap.verisign.com/com/v1/domain/example.com'), 'queries the bootstrap base URL');
      assert.deepStrictEqual(await SentinelRDAP.domain('x.io'), { ok: false, reason: 'blocked', tld: 'io', host: 'rdap.example-io.net' });
      assert.deepStrictEqual(await SentinelRDAP.domain('x.zz'), { ok: false, reason: 'no-rdap', tld: 'zz' });
      const nf = await SentinelRDAP.domain('nosuch.com');
      assert.ok(nf.reason === 'not-found' && nf.registrable === undefined && SentinelRDAP.reason(nf).includes('not registered'));
      const sub = await SentinelRDAP.domain('www.nosuch.com');
      assert.ok(sub.reason === 'not-found' && sub.registrable === false, 'subdomain 404 is not "unregistered"');
      assert.ok(!SentinelRDAP.reason(sub).includes('not registered') && SentinelRDAP.reason(sub).includes('parent domain'));
      assert.strictEqual(calls.filter((u) => u.includes('data.iana.org')).length, 1, 'bootstrap fetched once');
      assert.ok(SentinelRDAP.reason({ reason: 'blocked', tld: 'io', host: 'h' }).includes('allowlist'));
      console.log('util.js self-check ok');
    } finally {
      globalThis.fetch = realFetch;
    }
  })().catch((e) => { console.error(e); process.exit(1); });
}
