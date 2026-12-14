// ── CVE Live Feed — NVD API v2.0 ─────────────────────
// Fetches latest CVEs from the National Vulnerability Database
// No API key required, free and public
// Lazy: nothing is fetched until the CVE page is first opened (the
// 'sentinel:page' event from main.js); auto-refresh starts after that.
// ──────────────────────────────────────────────────────

(function () {
'use strict';
let feed = null;   // null = not set up yet, false = no CVE page in this document

// main.js dispatches the first 'sentinel:page' from its own DOMContentLoaded
// handler, which runs before ours, so set up on whichever comes first.
function setup() {
  if (feed !== null) return feed;
  const feedContainer = document.getElementById('cve-feed-list');
  const refreshBtn    = document.getElementById('cve-refresh-btn');
  const filterSelect  = document.getElementById('cve-severity-filter');
  const loadingEl     = document.getElementById('cve-loading');
  const errorEl       = document.getElementById('cve-error');
  const countBadge    = document.getElementById('cve-count');
  const lastUpdated   = document.getElementById('cve-last-updated');
  const searchInput   = document.getElementById('cve-search');

  if (!feedContainer) return (feed = false);

  let allCves = [];
  let autoRefreshTimer = null;

  // CVSS severity color mapping
  function getSeverityInfo(score) {
    if (score === null || score === undefined) return { label: 'N/A', cls: 'na', color: 'var(--text-3)' };
    if (score >= 9.0) return { label: 'CRITICAL', cls: 'critical', color: 'var(--red)' };
    if (score >= 7.0) return { label: 'HIGH',     cls: 'high',     color: 'var(--amber)' };
    if (score >= 4.0) return { label: 'MEDIUM',   cls: 'medium',   color: 'var(--cyan)' };
    return { label: 'LOW', cls: 'low', color: 'var(--green)' };
  }

  function formatDate(dateStr) {
    const d = new Date(dateStr);
    const now = new Date();
    const diffMs = now - d;
    const diffH = Math.floor(diffMs / 3600000);
    const diffM = Math.floor(diffMs / 60000);

    if (diffM < 60) return `${diffM}m ago`;
    if (diffH < 24) return `${diffH}h ago`;
    return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
  }

  function extractCVSS(vuln) {
    // Try CVSS v3.1 first, then v3.0, then v2.0
    const metrics = vuln.cve?.metrics;
    if (!metrics) return null;

    if (metrics.cvssMetricV40?.length > 0) return metrics.cvssMetricV40[0].cvssData?.baseScore;
    if (metrics.cvssMetricV31?.length > 0) return metrics.cvssMetricV31[0].cvssData?.baseScore;
    if (metrics.cvssMetricV30?.length > 0) return metrics.cvssMetricV30[0].cvssData?.baseScore;
    if (metrics.cvssMetricV2?.length > 0)  return metrics.cvssMetricV2[0].cvssData?.baseScore;
    return null;
  }

  function extractVector(vuln) {
    const metrics = vuln.cve?.metrics;
    if (!metrics) return '';
    if (metrics.cvssMetricV40?.length > 0) return metrics.cvssMetricV40[0].cvssData?.vectorString || '';
    if (metrics.cvssMetricV31?.length > 0) return metrics.cvssMetricV31[0].cvssData?.vectorString || '';
    if (metrics.cvssMetricV30?.length > 0) return metrics.cvssMetricV30[0].cvssData?.vectorString || '';
    return '';
  }

  function truncateDesc(desc, max = 180) {
    if (!desc || desc.length <= max) return desc || 'No description available.';
    return desc.substring(0, max).trim() + '…';
  }

  async function fetchCVEs() {
    loadingEl.style.display = 'flex';
    errorEl.style.display = 'none';
    feedContainer.replaceChildren();

    try {
      // Fetch last 20 published CVEs from the last 7 days
      const now = new Date();
      const weekAgo = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
      const pubStart = weekAgo.toISOString().split('.')[0] + '.000';
      const pubEnd   = now.toISOString().split('.')[0] + '.000';

      const base = `https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=${pubStart}&pubEndDate=${pubEnd}`;
      // NVD pages oldest-first, so read the total, then fetch the last page (the newest 20).
      const head = await fetch(`${base}&resultsPerPage=1`);
      if (!head.ok) throw new Error(`NVD API returned ${head.status}`);
      const total = (await head.json()).totalResults || 0;
      const res = await fetch(`${base}&resultsPerPage=20&startIndex=${Math.max(0, total - 20)}`);
      if (!res.ok) throw new Error(`NVD API returned ${res.status}`);

      const data = await res.json();
      data.vulnerabilities = (data.vulnerabilities || []).reverse();   // newest first
      window.__cveTotal = data.totalResults ?? null;   // full weekly count for the facts ticker
      allCves = (data.vulnerabilities || []).map(v => {
        const cve = v.cve;
        const cvss = extractCVSS(v);
        const severity = getSeverityInfo(cvss);
        const desc = cve.descriptions?.find(d => d.lang === 'en')?.value || '';
        const vector = extractVector(v);
        const refs = cve.references?.slice(0, 3) || [];
        const products = cve.configurations?.[0]?.nodes?.[0]?.cpeMatch?.slice(0, 3)?.map(c => {
          const parts = c.criteria?.split(':');
          return parts?.length > 4 ? `${parts[3]} ${parts[4]}` : c.criteria;
        }) || [];

        return {
          id: cve.id,
          desc,
          cvss,
          severity,
          vector,
          published: cve.published,
          modified: cve.lastModified,
          refs,
          products,
          // CISA Known-Exploited flag ships inline in the NVD record
          kev: cve.cisaExploitAdd || null,
          kevName: cve.cisaVulnerabilityName || null,
          epss: null,       // filled in by enrichEPSS below
          epssPct: null
        };
      });

      // Sort by CVSS score descending (critical first)
      allCves.sort((a, b) => (b.cvss || 0) - (a.cvss || 0));

      renderCVEs();
      publishCVEData();
      if (lastUpdated) lastUpdated.textContent = `Updated ${new Date().toLocaleTimeString()}`;

      // Enrich with EPSS exploit-probability in the background (one batch call),
      // then re-render so the scores pop in without blocking the feed.
      enrichEPSS();
    } catch (err) {
      console.error('CVE fetch error:', err);
      errorEl.style.display = 'block';
      document.getElementById('cve-error-msg').textContent = `Failed to fetch CVEs: ${err.message}. The NVD API may be rate-limited — try again in 30s.`;
    } finally {
      loadingEl.style.display = 'none';
    }
  }

  // EPSS = FIRST.org's probability a CVE will be exploited in the next 30 days.
  // One request enriches the whole feed (comma-separated CVE ids).
  async function enrichEPSS() {
    const ids = allCves.map(c => c.id);
    if (!ids.length) return;
    try {
      const res = await fetch(`https://api.first.org/data/v1/epss?cve=${ids.map(encodeURIComponent).join(',')}`);
      if (!res.ok) return;
      const data = await res.json();
      const byId = Object.fromEntries((data.data || []).map(r => [r.cve, r]));
      allCves.forEach(c => {
        const r = byId[c.id];
        if (r) { c.epss = parseFloat(r.epss); c.epssPct = parseFloat(r.percentile); }
      });
      renderCVEs();
      publishCVEData();
    } catch { /* enrichment is best-effort; feed already rendered */ }
  }

  // Publish the live NVD data (window.SentinelCVE + 'sentinel-cve' event) so any
  // other module can reuse it without a second hit to the rate-limited NVD API.
  function publishCVEData() {
    window.SentinelCVE = { list: allCves, total: window.__cveTotal, updated: Date.now() };
    window.dispatchEvent(new Event('sentinel-cve'));
  }

  function renderCVEs() {
    const filter = filterSelect?.value || 'all';
    const search = (searchInput?.value || '').toLowerCase().trim();

    let filtered = allCves;

    if (filter === 'kev') {
      filtered = filtered.filter(c => c.kev);           // CISA Known-Exploited only
    } else if (filter !== 'all') {
      filtered = filtered.filter(c => c.severity.cls === filter);
    }
    if (search) {
      filtered = filtered.filter(c =>
        c.id.toLowerCase().includes(search) ||
        c.desc.toLowerCase().includes(search)
      );
    }

    if (countBadge) {
      const kevCount = filtered.filter(c => c.kev).length;
      countBadge.textContent = kevCount ? `${filtered.length} CVEs · ${kevCount} KEV` : `${filtered.length} CVEs`;
    }

    if (filtered.length === 0) {
      setHTML(feedContainer, html`<div class="cve-empty">No CVEs match your filters.</div>`);
      return;
    }

    // NVD descriptions routinely contain literal "<script>"/"<img>" text
    // (they describe injection bugs) — everything external is escaped, and
    // reference hrefs go through safeUrl (http/https/mailto only).
    setHTML(feedContainer, html`${filtered.map((c) => html`
      <div class="cve-item" data-action="toggle-cve">
        <div class="cve-top">
          <span class="feed-sev ${c.severity.cls}">${c.severity.label}</span>
          <div class="cve-id-row">
            <span class="cve-id-text">${c.id}</span>
            <span class="cve-score ${c.severity.cls}">${c.cvss !== null ? c.cvss.toFixed(1) : '—'}</span>
            ${c.kev && html`<span class="kev-badge" title="Listed in the CISA Known Exploited Vulnerabilities catalog — exploited in the wild">⚠ KEV</span>`}
            ${c.epss !== null && html`<span class="epss-badge" title="EPSS: ${(c.epss * 100).toFixed(1)}% chance of exploitation in the next 30 days (${(c.epssPct * 100).toFixed(0)}th percentile)">EPSS ${(c.epss * 100).toFixed(c.epss >= 0.1 ? 0 : 1)}%</span>`}
          </div>
          <span class="feed-time">${formatDate(c.published)}</span>
        </div>
        <div class="cve-desc">${truncateDesc(c.desc)}</div>
        <div class="cve-details">
          ${c.kev && html`<div class="cve-products"><span class="cve-detail-label">CISA KEV:</span> exploited in the wild — added ${formatDate(c.kev)}${c.kevName && html` · ${c.kevName}`}</div>`}
          ${c.epss !== null && html`<div class="cve-products"><span class="cve-detail-label">EPSS:</span> ${(c.epss * 100).toFixed(2)}% exploitation probability (30d) · ${(c.epssPct * 100).toFixed(0)}th percentile</div>`}
          ${c.vector && html`<div class="cve-vector"><span class="cve-detail-label">Vector:</span> <code>${c.vector}</code></div>`}
          ${c.products.length > 0 && html`<div class="cve-products"><span class="cve-detail-label">Affected:</span> ${c.products.join(', ')}</div>`}
          ${c.refs.length > 0 && html`<div class="cve-refs">${c.refs.map((r, j) => html`${j ? ' ' : ''}<a href="${safeUrl(r.url)}" target="_blank" rel="noopener" class="cve-ref-link">${r.source || 'Reference'}</a>`)}</div>`}
        </div>
      </div>
    `)}`);
    // Stagger the entry animation (CSSOM: the CSP forbids inline style attributes)
    feedContainer.querySelectorAll('.cve-item').forEach((el, i) => { el.style.animationDelay = `${i * 0.03}s`; });
  }

  // Event listeners
  refreshBtn?.addEventListener('click', load);
  filterSelect?.addEventListener('change', renderCVEs);
  searchInput?.addEventListener('input', renderCVEs);

  // Auto-refresh every 5 minutes — skipped while the tab is hidden so idle
  // tabs don't burn the NVD's unauthenticated rate limit.
  function startAutoRefresh() {
    if (autoRefreshTimer) clearInterval(autoRefreshTimer);
    autoRefreshTimer = setInterval(() => { if (!document.hidden) fetchCVEs(); }, 5 * 60 * 1000);
  }

  // First load (and the Refresh button): fetch, then keep the 5-minute timer running.
  function load() {
    fetchCVEs();
    if (!autoRefreshTimer) startAutoRefresh();
  }

  return (feed = { load, loaded: false });
}

document.addEventListener('DOMContentLoaded', setup);
document.addEventListener('sentinel:page', (e) => {
  if (e.detail?.page !== 'cve') return;
  const f = setup();
  if (f && !f.loaded) { f.loaded = true; f.load(); }
});
})();
