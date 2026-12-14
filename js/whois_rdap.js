// ═══════════════════════════════════════════════════
//  whois_rdap.js — domain registration lookup via RDAP
//  (the modern, structured successor to WHOIS). RDAP is
//  CORS-enabled by spec; SentinelRDAP (util.js) resolves
//  the registry through the IANA bootstrap and queries it
//  directly, limited to the CSP-allowlisted registries.
//
//  The headline signal for SOC work is DOMAIN AGE: a
//  domain registered days ago is a classic phishing /
//  malware-C2 tell.
// ═══════════════════════════════════════════════════

(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);

  function cleanDomain(d) {
    return d.trim().toLowerCase()
      .replace(/^https?:\/\//, '')
      .replace(/\/.*$/, '')
      .replace(/^www\./, '');
  }

  function daysBetween(a, b) { return Math.floor((b - a) / 86400000); }

  function ageText(days) {
    if (days < 0) return '—';
    if (days < 90)  return `${days} day${days === 1 ? '' : 's'}`;
    if (days < 730) return `${Math.floor(days / 30)} months`;
    return `${(days / 365).toFixed(1)} years`;
  }

  // Risk read purely from age — young domains are the flag
  function ageRisk(days) {
    if (days < 0) return { cls: 'info',   label: 'UNKNOWN AGE' };
    if (days <= 30)  return { cls: 'danger', label: 'VERY NEW — HIGH RISK' };
    if (days <= 90)  return { cls: 'warn',   label: 'RECENTLY REGISTERED' };
    if (days <= 365) return { cls: 'info',   label: 'ESTABLISHED (< 1 YR)' };
    return { cls: 'success', label: 'MATURE DOMAIN' };
  }

  // Pure: RDAP domain JSON → the fields the panel shows. Registry data is
  // untrusted, so every value is coerced to a string (or null) here.
  function summarizeRDAP(d) {
    d = d && typeof d === 'object' ? d : {};
    const str = (v) => (typeof v === 'string' && v.trim() ? v.trim() : null);
    const events = Array.isArray(d.events) ? d.events : [];
    const eventDate = (action) => str(events.find(x => x?.eventAction === action)?.eventDate);
    const reg = (Array.isArray(d.entities) ? d.entities : [])
      .find(e => Array.isArray(e?.roles) && e.roles.includes('registrar'));
    const fn = Array.isArray(reg?.vcardArray?.[1]) ? reg.vcardArray[1].find(f => Array.isArray(f) && f[0] === 'fn') : null;
    const signed = d.secureDNS?.delegationSigned;
    return {
      registrar: str(fn?.[3]) || str(reg?.handle),
      registered: eventDate('registration'),
      expires: eventDate('expiration'),
      changed: eventDate('last changed'),
      status: (Array.isArray(d.status) ? d.status : []).map(str).filter(Boolean),
      nameservers: (Array.isArray(d.nameservers) ? d.nameservers : []).map(n => str(n?.ldhName)?.toLowerCase()).filter(Boolean),
      dnssec: typeof signed === 'boolean' ? signed : null,
    };
  }

  function fmt(dateStr) {
    const t = dateStr ? new Date(dateStr) : null;
    if (!t || isNaN(t)) return '—';
    return t.toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric' });
  }

  async function lookup(domainRaw) {
    const domain = cleanDomain(domainRaw);
    if (!domain || !domain.includes('.')) { showError('Enter a valid domain, e.g. example.com'); return; }

    show('whois-loading'); hide('whois-error'); hide('whois-result');

    const result = await SentinelRDAP.domain(domain);
    hide('whois-loading');
    if (!result.ok) { showError(`${domain}: ${SentinelRDAP.reason(result)}`); return; }
    renderResult(domain, summarizeRDAP(result.data));
  }

  function renderResult(domain, sum) {
    const reg = sum.registered;
    const regTime = reg ? new Date(reg) : null;
    const days = regTime && !isNaN(regTime) ? daysBetween(regTime, new Date()) : -1;
    const risk = ageRisk(days);
    const dnssec = sum.dnssec;

    $('whois-domain').textContent = domain;
    setHTML($('whois-risk-badge'), html`<span class="alert-badge ${risk.cls}">${risk.label}</span>`);

    const set = (id, v) => { $(id).textContent = v; };
    set('whois-age', days >= 0 ? ageText(days) : '—');
    set('whois-registered', fmt(reg));
    set('whois-expires', fmt(sum.expires));
    set('whois-changed', fmt(sum.changed));
    set('whois-registrar', sum.registrar || '—');
    set('whois-dnssec', dnssec === true ? 'Signed' : dnssec === false ? 'Unsigned' : '—');

    // Colour the age value by risk
    $('whois-age').className = 'ip-detail-val';
    $('whois-age').style.color = `var(--${risk.cls === 'success' ? 'green' : risk.cls === 'danger' ? 'red' : risk.cls === 'warn' ? 'amber' : 'cyan'}-ink)`;

    const ns = sum.nameservers;
    setHTML($('whois-ns'), ns.length
      ? html`${ns.map(h => html`<span class="host-tag">${h}</span>`)}`
      : html`<span class="exposure-none">none published</span>`);

    const status = sum.status;
    setHTML($('whois-status'), status.length
      ? html`${status.map(s => html`<span class="subdomain-tag">${s}</span>`)}`
      : html`<span class="exposure-none">none</span>`);

    show('whois-result');
  }

  function show(id) { const e = $(id); if (e) { e.classList.remove('is-hidden'); e.style.display = e.classList.contains('loading-row') ? 'flex' : ''; } }
  function hide(id) { const e = $(id); if (e) e.style.display = 'none'; }
  function showError(msg) { $('whois-error-msg').textContent = msg; show('whois-error'); }

  if (typeof window !== 'undefined' && window.SentinelRDAP) window.SentinelRDAP.summarize = summarizeRDAP;
  if (typeof module !== 'undefined' && module.exports) module.exports = { summarizeRDAP };
  if (typeof document === 'undefined') return;

  document.addEventListener('DOMContentLoaded', () => {
    if (!$('whois-input')) return;
    $('whois-lookup-btn')?.addEventListener('click', () => lookup($('whois-input').value));
    $('whois-input')?.addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.value.trim()) lookup(e.target.value); });
    document.querySelectorAll('.quick-whois').forEach(b =>
      b.addEventListener('click', () => { $('whois-input').value = b.dataset.domain; lookup(b.dataset.domain); }));
  });
})();

// ── Self-check (Node only): `node js/whois_rdap.js` ───
if (typeof window === 'undefined' && typeof require !== 'undefined' && require.main === module) {
  const assert = require('assert');
  const { summarizeRDAP } = module.exports;
  const sample = {   // trimmed from rdap.verisign.com/com/v1/domain/example.com
    status: ['client delete prohibited', 'client transfer prohibited'],
    events: [
      { eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' },
      { eventAction: 'expiration', eventDate: '2027-08-13T04:00:00Z' },
      { eventAction: 'last changed', eventDate: '2026-08-14T08:01:43Z' },
      { eventAction: 'last update of RDAP database', eventDate: '2026-12-14T05:01:14Z' },
    ],
    nameservers: [{ ldhName: 'ELLIOTT.NS.CLOUDFLARE.COM' }, { ldhName: 'HERA.NS.CLOUDFLARE.COM' }],
    secureDNS: { delegationSigned: true },
    entities: [
      { roles: ['technical'], handle: 'X', vcardArray: ['vcard', [['fn', {}, 'text', 'Not me']]] },
      { roles: ['registrar'], handle: '376', vcardArray: ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'RESERVED-Internet Assigned Numbers Authority']]] },
    ],
  };
  assert.deepStrictEqual(summarizeRDAP(sample), {
    registrar: 'RESERVED-Internet Assigned Numbers Authority',
    registered: '1995-08-14T04:00:00Z',
    expires: '2027-08-13T04:00:00Z',
    changed: '2026-08-14T08:01:43Z',
    status: ['client delete prohibited', 'client transfer prohibited'],
    nameservers: ['elliott.ns.cloudflare.com', 'hera.ns.cloudflare.com'],
    dnssec: true,
  });
  assert.strictEqual(summarizeRDAP({ entities: [{ roles: ['registrar'], handle: '292' }] }).registrar, '292', 'handle fallback');
  assert.deepStrictEqual(summarizeRDAP(null), { registrar: null, registered: null, expires: null, changed: null, status: [], nameservers: [], dnssec: null });
  assert.deepStrictEqual(summarizeRDAP({ status: 'x', nameservers: [{}, { ldhName: 5 }], events: [null] }).status, [], 'garbage tolerated');
  console.log('whois_rdap.js self-check ok');
}
