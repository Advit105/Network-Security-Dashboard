// ── IP Lookup via ipwho.is ─────────────────────────
// Free, keyless, works over HTTPS with CORS
// (ip-api.com returns 403 over HTTPS on the free tier)

// The verdict badge comes from the shared scorer, window.SentinelIntel.scoreIP
// (intel.js), so IP Lookup and Threat Intel always agree. It re-fetches
// InternetDB alongside lookupExposure below: one duplicate keyless request per
// lookup, accepted to keep the two independent.
let ipLookupSeq = 0;   // ignore verdicts that resolve after a newer lookup started

async function lookupIP(ip) {
    const loading = document.getElementById('ip-loading');
    const result = document.getElementById('ip-result-panel');
    const errBox = document.getElementById('ip-error');

    // reset
    loading.style.display = 'flex';
    result.style.display = 'none';
    errBox.style.display = 'none';
    const shodanPanel = document.getElementById('ip-shodan-panel');
    if (shodanPanel) shodanPanel.style.display = 'none';

    try {
        const res = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`);
        const raw = await res.json();

        loading.style.display = 'none';

        if (!raw.success) {
            document.getElementById('ip-error-msg').textContent = `Lookup failed: ${raw.message || 'Invalid IP address'}`;
            errBox.style.display = 'flex';
            return;
        }

        // Normalize to the field names the rest of this file expects
        const data = {
            query: raw.ip,
            country: raw.country,
            countryCode: raw.country_code,
            regionName: raw.region,
            city: raw.city,
            lat: raw.latitude,
            lon: raw.longitude,
            timezone: raw.timezone?.id || '—',
            isp: raw.connection?.isp || '',
            org: raw.connection?.org || '',
        };

        // Populate fields
        document.getElementById('result-ip').textContent = data.query;
        document.getElementById('result-org').textContent = data.org || data.isp || '—';
        document.getElementById('result-country').textContent = `${data.country} (${data.countryCode})`;
        document.getElementById('result-region').textContent = data.regionName || '—';
        document.getElementById('result-city').textContent = data.city || '—';
        document.getElementById('result-timezone').textContent = data.timezone || '—';
        document.getElementById('result-isp').textContent = data.isp || '—';
        document.getElementById('result-coords').textContent = `${data.lat}, ${data.lon}`;

        // Shared exposure verdict (short loading state, honest fallback)
        const badge = document.getElementById('result-risk-badge');
        const seq = ++ipLookupSeq;
        let verdictText = 'pending';
        setHTML(badge, html`<div class="alert-badge">Scoring…</div>`);
        Promise.resolve()
            .then(() => window.SentinelIntel.scoreIP(data.query))
            .then(({ verdict: v }) => {
                if (seq !== ipLookupSeq) return;
                verdictText = `${v.label} (signal score ${v.score}, exposure-based)`;
                setHTML(badge, html`<div class="alert-badge ${v.cls}" title="Exposure-based verdict, same as Threat Intel">${v.label}</div>`);
            })
            .catch(() => {
                if (seq !== ipLookupSeq) return;
                verdictText = 'verdict unavailable';
                setHTML(badge, html`<div class="alert-badge">verdict unavailable</div>`);
            });

        result.style.display = 'block';

        // Real exposure data from Shodan's free InternetDB (keyless, CORS-open)
        lookupExposure(data.query);

        // Wire up action buttons with current IP data
        document.getElementById('block-ip-btn').onclick = () => {
            if (typeof addToBlocklist === 'function') {
                addToBlocklist(data.query, `Flagged via IP Lookup — ${data.org || data.isp}`, 'danger');
                navigateTo('blocklist');
            }
        };

        // Watching is not blocking: its own store, never exported as a DROP rule.
        document.getElementById('watch-ip-btn').onclick = () => {
            let list = [];
            try { list = JSON.parse(localStorage.getItem('sentinelx_watchlist')) || []; } catch {}
            if (!Array.isArray(list)) list = [];
            if (list.some(e => e.ip === data.query)) return showToast(`${data.query} is already on the watchlist`, 'info');
            list.unshift({ ip: data.query, note: [data.city, data.country].filter(Boolean).join(', '), added: new Date().toISOString() });
            localStorage.setItem('sentinelx_watchlist', JSON.stringify(list.slice(0, 1000)));
            showToast(`Watching ${data.query} — not added to the blocklist`, 'success');
        };

        document.getElementById('copy-report-btn').onclick = () => {
            const report = `
IP Lookup Report — SentinelX
============================
IP Address : ${data.query}
Country    : ${data.country} (${data.countryCode})
Region     : ${data.regionName}
City       : ${data.city}
Timezone   : ${data.timezone}
ISP        : ${data.isp}
Org        : ${data.org}
Coordinates: ${data.lat}, ${data.lon}
Verdict    : ${verdictText}
      `.trim();
            navigator.clipboard.writeText(report);
            document.getElementById('copy-report-btn').textContent = 'Copied!';
            setTimeout(() => {
                document.getElementById('copy-report-btn').textContent = 'Copy Report';
            }, 2000);
        };

    } catch (err) {
        loading.style.display = 'none';
        document.getElementById('ip-error-msg').textContent = 'Network error — could not reach ipwho.is. Check your internet connection.';
        errBox.style.display = 'flex';
    }
}

// ── Exposure via Shodan InternetDB ─────────────────
// Free, keyless endpoint: open ports, known CVEs, tags, hostnames
// from Shodan's own internet-wide scans (no scanning done by us).
const KNOWN_PORTS = {
    21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
    80: 'HTTP', 110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB',
    993: 'IMAPS', 995: 'POP3S', 1433: 'MSSQL', 3306: 'MySQL',
    3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis',
    8080: 'HTTP-Alt', 9200: 'Elasticsearch', 27017: 'MongoDB',
};

async function lookupExposure(ip) {
    const panel = document.getElementById('ip-shodan-panel');
    const body = document.getElementById('ip-shodan-body');
    if (!panel || !body) return;

    panel.style.display = 'block';
    setHTML(body, html`<div class="loading-row"><div class="spinner"></div><span>Querying exposure data…</span></div>`);

    let d;
    try {
        const res = await fetch(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`);
        if (res.status === 404) {
            setHTML(body, html`<div class="exposure-clean">✓ No exposed services found in Shodan's scan data for this IP.</div>`);
            return;
        }
        if (!res.ok) throw new Error('HTTP ' + res.status);
        d = await res.json();
    } catch {
        setHTML(body, html`<div class="ip-exposure-na">Exposure data unavailable (network error).</div>`);
        return;
    }

    const ports = (d.ports || []).sort((a, b) => a - b);
    const vulns = d.vulns || [];
    const tags = d.tags || [];
    const hostnames = d.hostnames || [];

    if (!ports.length && !vulns.length && !tags.length) {
        setHTML(body, html`<div class="exposure-clean">✓ No exposed services, CVEs, or tags in Shodan's scan data.</div>`);
        return;
    }

    const block = (label, tagsMarkup) =>
        html`<div class="exposure-block"><span class="exposure-label">${label}</span><div class="exposure-tags">${tagsMarkup}</div></div>`;

    const portTags = ports.length
        ? ports.map(p => {
            const name = KNOWN_PORTS[p];
            const risky = [23, 3389, 445, 5900, 6379, 27017, 9200, 3306, 5432, 1433].includes(p);
            return html`<span class="port-tag${risky ? ' risky' : ''}" title="${name || 'port ' + p}">${p}${name ? ' · ' + name : ''}</span>`;
        })
        : html`<span class="exposure-none">none</span>`;

    const vulnTags = vulns.length
        ? html`${vulns.slice(0, 20).map(v =>
            html`<a class="cve-tag" href="${safeUrl('https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(v))}" target="_blank" rel="noopener">${v}</a>`
          )}${vulns.length > 20 && html`<span class="exposure-none">+${vulns.length - 20} more</span>`}`
        : html`<span class="exposure-none">none reported</span>`;

    // Summary line
    const flags = [];
    if (vulns.length) flags.push(html`<strong class="ip-flag">${vulns.length} known CVE${vulns.length === 1 ? '' : 's'}</strong>`);
    if (ports.length) flags.push(`${ports.length} open port${ports.length === 1 ? '' : 's'}`);
    if (tags.some(t => ['malware','c2','compromised'].includes(t))) flags.push(html`<strong class="ip-flag">flagged malicious</strong>`);

    setHTML(body, html`${flags.length > 0 && html`<div class="exposure-summary">${flags.map((f, i) => html`${i ? ' · ' : ''}${f}`)}</div>`}<div class="exposure-grid">${[
        block('Open Ports', portTags),
        block('Known Vulnerabilities', vulnTags),
        tags.length > 0 && block('Tags', tags.map(t => html`<span class="port-tag${['malware','c2','compromised','honeypot'].includes(t) ? ' risky' : ''}">${t}</span>`)),
        hostnames.length > 0 && block('Hostnames', hostnames.slice(0, 8).map(h => html`<span class="host-tag">${h}</span>`)),
    ]}</div>`);
}

// ── Detect My Public IP (ipify API) ────────────────
async function detectMyIP() {
    const input = document.getElementById('ip-input');
    const btn = document.getElementById('myip-btn');
    if (!input || !btn) return;

    btn.disabled = true;
    btn.textContent = 'Detecting...';

    try {
        const res = await fetch('https://api.ipify.org?format=json');
        const data = await res.json();
        input.value = data.ip;
        btn.textContent = 'My IP';
        btn.disabled = false;

        lookupIP(data.ip);
    } catch {
        btn.textContent = 'My IP';
        btn.disabled = false;
        if (typeof showToast === 'function') showToast('Could not detect your IP. Check internet connection.', 'warn');
    }
}

// ── Event Listeners ────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('lookup-btn')?.addEventListener('click', () => {
        const ip = document.getElementById('ip-input').value.trim();
        if (!ip) return;
        lookupIP(ip);
    });

    document.getElementById('ip-input')?.addEventListener('keydown', e => {
        if (e.key === 'Enter') lookupIP(e.target.value.trim());
    });

    document.getElementById('myip-btn')?.addEventListener('click', detectMyIP);

    // Quick test buttons — scoped to this page: .quick-btn is shared by the
    // DNS/SSL/Abuse pages, whose buttons have no data-ip.
    document.querySelectorAll('#page-ips .quick-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            const ip = btn.dataset.ip;
            document.getElementById('ip-input').value = ip;
            lookupIP(ip);
        });
    });

});