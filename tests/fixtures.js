// Shared hermetic fixture: every non-localhost request is either fulfilled
// from a small JSON fixture or aborted. Page errors and console errors fail
// the test, except the noise caused by the deliberately blocked Firebase /
// Google hosts (gauth.js is expected to fail to load).
const base = require('@playwright/test');

const NOW = '2026-12-01T00:00:00.000Z';

// Default fixture data; specs override pieces with test.use({ net: {...} }).
const DEFAULT_NET = {
  ip: {
    success: true, ip: '8.8.8.8', type: 'IPv4', country: 'United States', country_code: 'US',
    region: 'California', city: 'Mountain View', latitude: 37.4, longitude: -122.1,
    connection: { asn: 15169, org: 'Google LLC', isp: 'Google LLC', domain: 'google.com' },
    timezone: { id: 'America/Los_Angeles' },
  },
  internetdb: { ip: '8.8.8.8', ports: [53, 443], hostnames: ['dns.google'], tags: [], vulns: [], cpes: [] },
  dnsTxt: 'v=spf1 -all',
  crt: [{ id: 1, issuer_name: 'C=US, O=Example CA', common_name: 'example.com', name_value: 'example.com\nwww.example.com', not_before: '2026-01-01T00:00:00', not_after: '2027-01-01T00:00:00', serial_number: '01' }],
  ripe: { status: 'ok', data: { asns: ['15169'], prefix: '8.8.8.0/24', holder: 'GOOGLE', announced: true, prefixes: [], records: [], abuse_contacts: ['network-abuse@google.com'] } },
  onionoo: { version: '9.0', relays: [], bridges: [] },
  nvd: {
    totalResults: 1,
    vulnerabilities: [{ cve: {
      id: 'CVE-2026-0001', published: NOW, lastModified: NOW,
      descriptions: [{ lang: 'en', value: 'Example vulnerability used by the test suite.' }],
      metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } }] },
      references: [{ url: 'https://example.com/advisory' }],
    } }],
  },
  epss: { data: [{ cve: 'CVE-2026-0001', epss: '0.5', percentile: '0.9' }] },
  registrar: 'Example Registrar, Inc.',
};

const IANA_BOOTSTRAP = { version: '1.0', services: [[['com'], ['https://rdap.verisign.com/com/v1/']]] };

const rdap = (name, registrar) => ({
  objectClassName: 'domain', ldhName: name.toUpperCase(), handle: '1_DOMAIN_COM-VRSN',
  status: ['client transfer prohibited'],
  events: [
    { eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' },
    { eventAction: 'expiration', eventDate: '2027-08-13T04:00:00Z' },
    { eventAction: 'last changed', eventDate: '2026-08-14T07:01:38Z' },
  ],
  entities: [{
    objectClassName: 'entity', roles: ['registrar'], handle: '376',
    publicIds: [{ type: 'IANA Registrar ID', identifier: '376' }],
    vcardArray: ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', registrar]]],
  }],
  nameservers: [{ objectClassName: 'nameserver', ldhName: 'A.IANA-SERVERS.NET' }],
  secureDNS: { delegationSigned: false },
});

const DNS_TYPES = { 1: 'A', 2: 'NS', 5: 'CNAME', 15: 'MX', 16: 'TXT', 28: 'AAAA', 6: 'SOA', 12: 'PTR', 257: 'CAA' };
const DNS_NUM = Object.fromEntries(Object.entries(DNS_TYPES).map(([n, t]) => [t, Number(n)]));
function dnsAnswer(name, type, txt) {
  const t = DNS_NUM[String(type).toUpperCase()] || Number(type) || 1;
  const data = { 1: '93.184.216.34', 2: 'a.iana-servers.net.', 15: '10 mail.example.com.', 12: 'dns.google.', 16: `"${txt}"`, 28: '2606:2800:220:1::1' }[t];
  if (!data) return { Status: 0, Question: [{ name, type: t }] };
  return { Status: 0, AD: false, Question: [{ name, type: t }], Answer: [{ name: name + '.', type: t, TTL: 300, data }] };
}

// Hosts whose failure is expected noise (Firebase / Google sign-in).
const BLOCKED_NOISE = /firebase|gstatic\.com|googleapis\.com|google\.com|firebaseapp|identitytoolkit|securetoken/i;

function respond(url, net) {
  const u = new URL(url);
  const h = u.hostname;
  const q = (k) => u.searchParams.get(k) || '';
  if (h === 'ipwho.is') return { ...net.ip, ip: decodeURIComponent(u.pathname.slice(1)) || net.ip.ip };
  if (h === 'internetdb.shodan.io') return { ...net.internetdb, ip: decodeURIComponent(u.pathname.slice(1)) };
  if (h === 'dns.google') return dnsAnswer(q('name'), q('type') || 'A', net.dnsTxt);
  if (h === 'crt.sh') return net.crt;
  if (h === 'stat.ripe.net') return net.ripe;
  if (h === 'onionoo.torproject.org') return net.onionoo;
  if (h === 'services.nvd.nist.gov') return net.nvd;
  if (h === 'api.first.org') return net.epss;
  if (h === 'data.iana.org') return IANA_BOOTSTRAP;
  if (h === 'rdap.verisign.com') return rdap(decodeURIComponent(u.pathname.split('/').pop()), net.registrar);
  return null;
}

const test = base.test.extend({
  net: [DEFAULT_NET, { option: true }],
  // { pageErrors, consoleErrors } collected for the whole test; asserted empty at the end.
  problems: [async ({ context, net }, use) => {
    const problems = { pageErrors: [], consoleErrors: [], blocked: new Set() };
    await context.route('**/*', async (route) => {
      const url = route.request().url();
      const { hostname, protocol } = new URL(url);
      if (protocol === 'data:' || protocol === 'blob:' || hostname === 'localhost' || hostname === '127.0.0.1') return route.fallback();
      const body = respond(url, { ...DEFAULT_NET, ...net });
      if (body === null) { problems.blocked.add(url); return route.abort('blockedbyclient'); }
      return route.fulfill({ status: 200, contentType: 'application/json', headers: { 'access-control-allow-origin': '*' }, body: JSON.stringify(body) });
    });
    context.on('page', (p) => attach(p, problems));
    await use(problems);
  }, { auto: true }],
  page: async ({ page, problems }, use) => {
    attach(page, problems);
    await use(page);
    const errs = [...problems.pageErrors, ...problems.consoleErrors];
    base.expect(errs, 'page errors / console errors').toEqual([]);
  },
});

const attached = new WeakSet();
function attach(page, problems) {
  if (attached.has(page)) return;
  attached.add(page);
  page.on('pageerror', (e) => problems.pageErrors.push(`pageerror: ${e.message}`));
  page.on('console', (m) => {
    if (m.type() !== 'error') return;
    const where = m.location()?.url || '';
    const text = m.text();
    if (BLOCKED_NOISE.test(where) || BLOCKED_NOISE.test(text)) return;
    if (/Failed to load resource/.test(text) && [...problems.blocked].some((b) => b.startsWith(where) || where.startsWith(b))) return;
    problems.consoleErrors.push(`console: ${text} @ ${where}`);
  });
}

const PAGES = ['dashboard', 'intel', 'logs', 'ips', 'dns', 'blocklist', 'cases', 'hash', 'password', 'cve', 'ssl',
  'email', 'typosquat', 'ioc', 'decoder', 'headers', 'whois', 'asn', 'settings'];

// Navigate within the SPA and wait until the view swap has landed.
async function go(page, name) {
  await page.locator(`.nav-item[data-page="${name}"]`).click();
  await base.expect(page.locator(`#page-${name}`)).toHaveClass(/\bactive\b/);
}

module.exports = { test, expect: base.expect, PAGES, DEFAULT_NET, go };
