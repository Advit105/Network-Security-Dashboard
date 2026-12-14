// ── Storage Key ────────────────────────────────────
const STORAGE_KEY = 'sentinelx_blocklist';

// ── Load / Save ────────────────────────────────────
// Severity is interpolated into class names by every renderer, and it can
// arrive from localStorage or Firestore, so it is clamped to the known enum
// here, where all readers pass through.
const SEVERITIES = ['danger', 'warn', 'info'];
const SEV_LABEL = { danger: 'Critical', warn: 'Warning', info: 'Info' };
function loadBlocklist() {
    try {
        const list = JSON.parse(localStorage.getItem(STORAGE_KEY));
        return Array.isArray(list)
            ? list.map(e => ({ ...e, severity: SEVERITIES.includes(e?.severity) ? e.severity : 'info' }))
            : [];
    } catch {
        return [];
    }
}

function saveBlocklist(list) {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(list));
}

// ── Refresh dependent views after any change ───────
function refreshBlocklistViews() {
    renderBlocklist();
    updateDashboardBlocklist();
    updateBlockedMetric();
    window.refreshWorldMap?.();
}

// Active remote store: Google (Firestore) when signed in, else null =
// guest, save to localStorage only.
function remoteStore() {
    return window.GAuth?.isSignedIn() ? window.GAuth.store : null;
}
const loggedIn = () => !!remoteStore();
const notify = (msg, kind) => (typeof showToast === 'function' ? showToast(msg, kind) : null);

// IPv4 or (rough) IPv6 — junk must be rejected here or it pollutes the
// list and map. Syntax only; see blockRefusal for ranges that must never be blocked.
function isValidBlockIP(ip) {
    if (/^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(ip)) return true;
    return ip.includes(':') && /^(?:[0-9a-f]{0,4}:){1,7}[0-9a-f]{0,4}$/i.test(ip);
}

// Ranges an export must never DROP: your own network, loopback, CGNAT,
// documentation, multicast and reserved space. [base, prefix, label]
const PROTECTED_V4 = [
    ['0.0.0.0', 8, 'unspecified / "this network"'], ['10.0.0.0', 8, 'private (RFC 1918)'],
    ['100.64.0.0', 10, 'carrier-grade NAT'], ['127.0.0.0', 8, 'loopback'],
    ['169.254.0.0', 16, 'link-local'], ['172.16.0.0', 12, 'private (RFC 1918)'],
    ['192.0.0.0', 24, 'IETF protocol assignments'], ['192.0.2.0', 24, 'documentation'],
    ['192.168.0.0', 16, 'private (RFC 1918)'], ['198.18.0.0', 15, 'benchmarking'],
    ['198.51.100.0', 24, 'documentation'], ['203.0.113.0', 24, 'documentation'],
    ['224.0.0.0', 4, 'multicast'], ['240.0.0.0', 4, 'reserved'],
];
// Public resolvers: blocking one silently breaks DNS for the whole host.
const PROTECTED_HOSTS = { '1.1.1.1': 'Cloudflare DNS', '1.0.0.1': 'Cloudflare DNS', '8.8.8.8': 'Google DNS', '8.8.4.4': 'Google DNS', '9.9.9.9': 'Quad9 DNS', '208.67.222.222': 'OpenDNS', '208.67.220.220': 'OpenDNS' };
const v4int = (ip) => ip.split('.').reduce((n, o) => n * 256 + Number(o), 0);
function blockRefusal(ip) {
    if (PROTECTED_HOSTS[ip]) return `${ip} is a public resolver (${PROTECTED_HOSTS[ip]})`;
    if (ip.includes(':')) {
        const l = ip.toLowerCase();
        if (l === '::' || l === '::1') return `${ip} is loopback/unspecified`;
        if (/^(fe[89ab]|fc|fd|ff)/.test(l)) return `${ip} is link-local, private or multicast`;
        if (l.startsWith('2001:db8')) return `${ip} is documentation space`;
        return null;
    }
    const n = v4int(ip);
    for (const [base, bits, label] of PROTECTED_V4) {
        const size = 2 ** (32 - bits);
        if (Math.floor(n / size) === Math.floor(v4int(base) / size)) return `${ip} is ${label} (${base}/${bits})`;
    }
    return null;
}

// Serialise read-modify-write so concurrent adds (Block all) don't lose updates.
const withLock = (fn) => (navigator.locks ? navigator.locks.request('sentinelx-blocklist', fn) : fn());

// ── Add Entry ──────────────────────────────────────
// When signed in, Firestore is source of truth (per-user, synced); the entry it
// returns (with a real id) is mirrored into localStorage so the map/KPIs — which
// read localStorage — keep working unchanged. Offline/guest → localStorage only.
function addToBlocklist(ip, reason = '', severity = 'danger') {
    return withLock(() => addToBlocklistUnlocked(ip, reason, severity));
}
async function addToBlocklistUnlocked(ip, reason, severity) {
    if (!ip) return;
    ip = String(ip).trim();
    if (!isValidBlockIP(ip)) {
        notify(`"${ip.slice(0, 40)}" is not a valid IP address`, 'danger');
        return;
    }
    const refusal = blockRefusal(ip);
    if (refusal) {
        notify(`Not blocked: ${refusal}`, 'warn');
        return;
    }

    const list = loadBlocklist();
    if (list.find(e => e.ip === ip)) {
        notify(`${ip} is already in the blocklist`, 'warn');
        return;
    }

    const reasonText = reason || 'Manually blocked';

    const remote = remoteStore();
    if (remote) {
        try {
            const entry = await remote.addBlocklist(ip, reasonText, severity);
            list.unshift({ id: entry.id, ip: entry.ip, reason: entry.reason, severity: entry.severity, added: entry.created_at });
            saveBlocklist(list);
            refreshBlocklistViews();
            return;
        } catch {
            notify('Sync unreachable — saved to this device only', 'warn');
            // fall through to local save
        }
    }

    list.unshift({ ip, reason: reasonText, severity, added: new Date().toISOString() });
    saveBlocklist(list);
    refreshBlocklistViews();
}

// ── Remove Entry ───────────────────────────────────
function removeFromBlocklist(ip) { return withLock(() => removeUnlocked(ip)); }
async function removeUnlocked(ip) {
    const list = loadBlocklist();
    const entry = list.find(e => e.ip === ip);

    const remote = remoteStore();
    if (remote && entry && entry.id) {
        try { await remote.removeBlocklist(entry.id); }
        catch { notify('Sync unreachable — removed on this device only', 'warn'); }
    }

    saveBlocklist(list.filter(e => e.ip !== ip));
    refreshBlocklistViews();
}

// ── Clear All ──────────────────────────────────────
async function clearBlocklist() {
    if (!confirm('Remove all blocked IPs?')) return;

    await withLock(async () => {
        // Keep entries whose remote delete failed, or the next sync resurrects them
        // while this device shows an empty list.
        const remote = remoteStore();
        const kept = [];
        for (const e of loadBlocklist()) {
            if (remote && e.id) {
                try { await remote.removeBlocklist(e.id); } catch { kept.push(e); }
            }
        }
        saveBlocklist(kept);
        if (kept.length) notify(`${kept.length} entr${kept.length === 1 ? 'y' : 'ies'} could not be removed from sync and were kept`, 'warn');
        refreshBlocklistViews();
    });
}

// ── Replace the local mirror with the synced list (called by gauth.js) ──
function setBlocklistFromServer(serverList) {
    const mapped = (serverList || []).map(e => ({
        id: e.id, ip: e.ip, reason: e.reason, severity: e.severity, added: e.created_at,
    }));
    saveBlocklist(mapped);
    refreshBlocklistViews();
}

// ── Format Date ────────────────────────────────────
function formatDate(iso) {
    const d = new Date(iso);
    return d.toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' });
}

// ── Render Blocklist Table ─────────────────────────
function renderBlocklist() {
    const list = loadBlocklist();
    const tbody = document.getElementById('blocklist-tbody');
    const table = document.getElementById('blocklist-table');
    const empty = document.getElementById('blocklist-empty');
    const counter = document.getElementById('blocklist-count');

    if (!tbody) return;

    counter.textContent = `${list.length} ${list.length === 1 ? 'entry' : 'entries'}`;

    if (list.length === 0) {
        empty.style.display = 'block';
        table.style.display = 'none';
        return;
    }

    empty.style.display = 'none';
    table.style.display = 'table';

    // ip/reason are user data → escaped; Remove is a delegated listener on
    // the tbody (no inline onclick, so quotes in data can't break out).
    setHTML(tbody, html`${list.map(e => html`
    <tr>
      <td class="mono">${e.ip}</td>
      <td class="bl-reason">${e.reason}</td>
      <td><div class="alert-badge ${e.severity}">${SEV_LABEL[e.severity]}</div></td>
      <td class="bl-date">${formatDate(e.added)}</td>
      <td><button class="remove-btn" data-ip="${e.ip}">Remove</button></td>
    </tr>
  `)}`);
}

// ── Update Dashboard Blocklist Preview ────────────
function updateDashboardBlocklist() {
    const el = document.getElementById('dash-blocklist');
    const list = loadBlocklist();

    if (!el) return;

    if (list.length === 0) {
        setHTML(el, html`<div class="bl-dash-empty">No blocks yet. Use the Log Analyzer or IP Lookup to identify threats, or add IPs directly in the Blocklist.</div>`);
        return;
    }

    setHTML(el, html`${list.slice(0, 4).map(e => html`
    <div class="alert-row">
      <div class="alert-dot ${e.severity}"></div>
      <div class="alert-info">
        <span class="alert-msg bl-dash-ip">${e.ip}</span>
        <span class="alert-meta">${e.reason}</span>
      </div>
      <div class="alert-badge ${e.severity}">${SEV_LABEL[e.severity]}</div>
    </div>
  `)}`);
}

// ── Update Dashboard KPIs (values count up) ────────
function updateBlockedMetric() {
    const list = loadBlocklist();
    const critical = list.filter(e => e.severity === 'danger').length;
    const count = (id, val) => {
        const el = document.getElementById(id);
        if (!el) return;
        if (typeof animateNumber === 'function') animateNumber(el, val); else el.textContent = val;
    };
    const set = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
    count('kpi-blocked', list.length);
    set('kpi-blocked-count-label', list.length);
    count('kpi-critical', critical);
    set('kpi-critical-label', critical);
    const warn = list.filter(e => e.severity === 'warn').length;
    count('kpi-warn', warn);
    set('kpi-warn-label', warn);
    updateSeverityDonut(list);
}

// ── Dashboard severity donut (real blocklist data) ──
function updateSeverityDonut(list) {
    const svg = document.getElementById('sev-donut');
    if (!svg) return;
    list = list || loadBlocklist();

    const wrap = document.getElementById('sev-donut-wrap');
    const empty = document.getElementById('sev-empty');
    const badge = document.getElementById('sev-total-badge');
    const legend = document.getElementById('sev-legend');
    const total = list.length;

    if (badge) badge.textContent = `${total} blocked`;
    if (wrap) { wrap.classList.remove('is-hidden'); wrap.style.display = total ? '' : 'none'; }
    if (empty) empty.style.display = total ? 'none' : '';
    if (!total) return;

    // Colors come from the severity class (danger / warn / info) in style.css.
    const counts = Object.fromEntries(SEVERITIES.map(k => [k, 0]));
    list.forEach(e => { counts[e.severity]++; });   // severity is clamped by loadBlocklist

    // r=15.915 → circumference ≈ 100, so dash lengths are percentages
    let offset = 25; // start segments at 12 o'clock
    const rings = SEVERITIES.filter(k => counts[k] > 0).map(k => {
        const pct = (counts[k] / total) * 100;
        const c = html`<circle class="sev-seg ${k}" cx="21" cy="21" r="15.915" fill="none" stroke-width="4.5"
            stroke-dasharray="${pct.toFixed(2)} ${(100 - pct).toFixed(2)}"
            stroke-dashoffset="${offset.toFixed(2)}"></circle>`;
        offset -= pct;
        return c;
    });

    setHTML(svg, html`${rings}
        <text class="sev-total" x="21" y="21" text-anchor="middle" dominant-baseline="central">${total}</text>`);

    if (legend) setHTML(legend, html`${SEVERITIES.map(k => html`
        <div class="legend-row">
            <span class="legend-dot ${k}"></span>
            <span>${SEV_LABEL[k]}</span>
            <span class="legend-pct ${k}">${counts[k]}</span>
        </div>`)}`);
}

// ── Export (deployable formats) ────────────────────
const isV6 = (ip) => ip.includes(':');

function blocklistToFormat(list, fmt) {
    const now = new Date().toISOString();
    switch (fmt) {
        case 'plain':                                   // bare IPs, one per line
            return list.map(e => e.ip).join('\n') + '\n';
        case 'csv': {
            // Leading = + - @ (or tab/CR) makes spreadsheets run the cell as a formula.
            const q = (s) => `"${String(s ?? '').replace(/^[=+\-@\t\r]/, "'$&").replace(/"/g, '""')}"`;
            return 'ip,severity,reason,added\n' +
                list.map(e => [e.ip, e.severity, e.reason, e.added].map(q).join(',')).join('\n') + '\n';
        }
        case 'iptables':                                // Linux netfilter drop rules (v4 + v6)
            // -I inserts ahead of any existing ACCEPT rules; -A would land after them and never match.
            return list.map(e => `${isV6(e.ip) ? 'ip6tables' : 'iptables'} -I INPUT -s ${e.ip} -j DROP`).join('\n') + '\n';
        case 'pf':                                      // BSD/macOS pf table
            return `table <sentinelx> persist { ${list.map(e => e.ip).join(', ')} }\nblock drop in quick from <sentinelx> to any\n`;
        case 'cisco':                                   // Cisco extended ACL entries
            // Named ACL ending in permit-any: an ACL without it denies ALL traffic once applied.
            // (IPv6 entries need an ipv6 access-list; they are left out here.)
            return 'ip access-list extended SENTINELX-BLOCK\n' +
                list.filter(e => !isV6(e.ip)).map(e => ` deny ip host ${e.ip} any`).join('\n') +
                '\n permit ip any any\n';
        case 'stix': {                                  // STIX 2.1 bundle of indicators
            const objects = list.map(e => ({
                type: 'indicator', spec_version: '2.1',
                id: 'indicator--' + crypto.randomUUID(),
                created: now, modified: now,
                name: `Blocked ${e.ip}`, description: e.reason || '',
                indicator_types: ['malicious-activity'],
                pattern: `[${isV6(e.ip) ? 'ipv6-addr' : 'ipv4-addr'}:value = '${e.ip}']`,
                pattern_type: 'stix', valid_from: e.added || now,
            }));
            return JSON.stringify({ type: 'bundle', id: 'bundle--' + crypto.randomUUID(), objects }, null, 2);
        }
        default:                                        // txt — human-readable table
            return 'IP\tSEVERITY\tREASON\tDATE\n' +
                list.map(e => `${e.ip}\t${e.severity.toUpperCase()}\t${e.reason}\t${formatDate(e.added)}`).join('\n') + '\n';
    }
}

const EXPORT_META = {
    txt:      { ext: 'txt',  mime: 'text/plain' },
    plain:    { ext: 'txt',  mime: 'text/plain' },
    csv:      { ext: 'csv',  mime: 'text/csv' },
    iptables: { ext: 'sh',   mime: 'text/plain' },
    pf:       { ext: 'conf', mime: 'text/plain' },
    cisco:    { ext: 'txt',  mime: 'text/plain' },
    stix:     { ext: 'json', mime: 'application/json' },
};

function downloadBlocklist(fmt) {
    const list = loadBlocklist();
    if (list.length === 0) { notify('Blocklist is empty — nothing to export', 'warn'); return; }
    const meta = EXPORT_META[fmt] || EXPORT_META.txt;
    SentinelDownload(`sentinelx-blocklist.${meta.ext}`, blocklistToFormat(list, fmt), meta.mime);
}

// ── Event Listeners ────────────────────────────────
// Render the Blocklist page whenever it is navigated to (main.js contract)
document.addEventListener('sentinel:page', e => {
    if (e.detail?.page === 'blocklist') renderBlocklist();
});

document.addEventListener('DOMContentLoaded', () => {
    // Add IP button
    document.getElementById('add-block-btn').addEventListener('click', () => {
        const ip = document.getElementById('block-ip-input').value.trim();
        const reason = document.getElementById('block-reason-input').value.trim();
        const severity = document.getElementById('block-severity').value;

        if (!ip) {
            document.getElementById('block-ip-input').focus();
            return;
        }

        addToBlocklist(ip, reason, severity);

        // Clear inputs
        document.getElementById('block-ip-input').value = '';
        document.getElementById('block-reason-input').value = '';
    });

    // Enter key on IP input
    document.getElementById('block-ip-input').addEventListener('keydown', e => {
        if (e.key === 'Enter') document.getElementById('add-block-btn').click();
    });

    // Remove buttons (delegated — rows re-render on every change)
    document.getElementById('blocklist-tbody')?.addEventListener('click', e => {
        const btn = e.target.closest('.remove-btn');
        if (btn?.dataset.ip) removeFromBlocklist(btn.dataset.ip);
    });

    // Table search filter (folded in from the former search_filter.js)
    document.getElementById('blocklist-search')?.addEventListener('input', (e) => {
        const q = e.target.value.trim().toLowerCase();
        document.getElementById('blocklist-tbody')?.querySelectorAll('tr').forEach(row => {
            row.style.display = q && !row.textContent.toLowerCase().includes(q) ? 'none' : '';
        });
    });

    // Export menu (native <details>; each item carries data-export="<format>")
    document.getElementById('export-menu')?.addEventListener('click', (e) => {
        const btn = e.target.closest('[data-export]');
        if (!btn) return;
        downloadBlocklist(btn.dataset.export);
        document.getElementById('export-menu').removeAttribute('open');
    });
    // Close the menu when clicking outside it
    document.addEventListener('click', (e) => {
        const m = document.getElementById('export-menu');
        if (m && m.open && !m.contains(e.target)) m.removeAttribute('open');
    });

    // Clear all
    document.getElementById('clear-all-btn').addEventListener('click', clearBlocklist);

    // Init on load
    renderBlocklist();
    updateDashboardBlocklist();
    updateBlockedMetric();
});