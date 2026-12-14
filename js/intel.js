// ═══════════════════════════════════════════════════
//  intel.js — Unified Threat Intel: paste any indicator
//  (IP / domain / URL / hash) → every keyless source at
//  once + an evidence-based exposure verdict.
//
//  Sources (all verified keyless + CORS, already in CSP):
//    ipwho.is (geo) · internetdb.shodan.io (ports/CVEs/tags)
//    dns.google (records, rDNS) · stat.ripe.net (ASN)
//    onionoo.torproject.org (Tor) · RDAP via the IANA
//    bootstrap (domain age, SentinelRDAP in util.js)
//  Reputation feeds (VT, abuse.ch, GreyNoise) now require
//  keys AND block browser CORS (probed 2026-08-01), so
//  verdicts here are exposure-based — the caveat is shown,
//  and one-click pivots deep-link into those services.
//  Multi-line input with 2+ IPs → bulk triage table.
//
//  window.SentinelIntel.scoreIP(ip) is the ONE IP scorer;
//  IP Lookup uses it for its badge.
// ═══════════════════════════════════════════════════
(function (root) {
  'use strict';

  let lastEvidence = null; // { kind, value, text } for the AI "Explain" button (single-indicator views only)

  // ── Indicator type detection ──────────────────────
  const RE = {
    ipv4: /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/,
    ipv6: /^(?:[0-9a-f]{0,4}:){1,7}[0-9a-f]{0,4}$/i,
    hash: /^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$/i,
    domain: /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i,
  };
  function detect(raw) {
    const v = raw.trim().replace(/^hxxp/i, 'http').replace(/\[\.\]/g, '.');
    if (RE.ipv4.test(v)) return { type: 'ip', value: v };
    if (v.includes(':') && RE.ipv6.test(v)) return { type: 'ip', value: v };
    if (RE.hash.test(v)) return { type: 'hash', value: v.toLowerCase() };
    if (/^https?:\/\//i.test(v)) {
      try {
        const host = new URL(v).hostname;
        return RE.ipv4.test(host)
          ? { type: 'ip', value: host, from: 'url' }
          : { type: 'domain', value: host, from: 'url' };
      } catch { return null; }
    }
    if (RE.domain.test(v)) return { type: 'domain', value: v };
    return null;
  }

  // ── Fetch helpers (each returns null on failure — sources degrade independently) ──
  const jfetch = async (url, opts) => {
    try {
      const r = await fetch(url, opts);
      if (!r.ok) return r.status === 404 ? { __notFound: true } : null;
      return await r.json();
    } catch { return null; }
  };

  const enc = encodeURIComponent;
  const geo = (ip) => root.SentinelGeo(ip);   // shared cached ipwho.is helper (util.js)
  const internetdb = (ip) => jfetch(`https://internetdb.shodan.io/${enc(ip)}`);
  const asnInfo = (ip) => jfetch(`https://stat.ripe.net/data/network-info/data.json?resource=${enc(ip)}&sourceapp=sentinelx`);
  const torCheck = (ip) => jfetch(`https://onionoo.torproject.org/summary?limit=4&search=${enc(ip)}`);
  const dnsQ = (name, type) => jfetch(`https://dns.google/resolve?name=${enc(name)}&type=${type}`);

  async function reverseDNS(ip) {
    if (ip.includes(':')) return null; // v6 nibble PTR skipped
    const arpa = ip.split('.').reverse().join('.') + '.in-addr.arpa';
    const d = await dnsQ(arpa, 'PTR');
    return d?.Answer?.[0]?.data?.replace(/\.$/, '') || null;
  }

  // ── Verdict synthesis (exposure-based; every signal is shown as evidence) ──
  const RISKY_PORTS = new Set([23, 445, 3389, 5900, 21]);
  function verdictFrom(signals) {
    const score = signals.reduce((s, x) => s + x.w, 0);
    if (score >= 4) return { label: 'HIGH RISK', cls: 'danger', score };
    if (score >= 2) return { label: 'SUSPICIOUS', cls: 'warn', score };
    if (score >= 1) return { label: 'LOW SIGNALS', cls: 'info', score };
    return { label: 'NO ADVERSE FINDINGS', cls: 'success', score };
  }

  function ipSignals(idb, tor, rdns) {
    const s = [];
    const vulns = idb?.vulns?.length || 0;
    const ports = idb?.ports || [];
    if (vulns) s.push({ w: 3, text: `${vulns} known CVE${vulns > 1 ? 's' : ''} on host` });
    const risky = ports.filter(p => RISKY_PORTS.has(p));
    if (risky.length) s.push({ w: 2, text: `high-risk port${risky.length > 1 ? 's' : ''} exposed: ${risky.join(', ')}` });
    if (ports.length > 10) s.push({ w: 1, text: `${ports.length} open ports (broad exposure)` });
    (idb?.tags || []).forEach(t => {
      if (['proxy', 'vpn', 'tor'].includes(t)) s.push({ w: 1, text: `tagged "${t}" by InternetDB` });
      if (t === 'eol-product') s.push({ w: 1, text: 'runs end-of-life software' });
    });
    if (tor?.relays?.length) s.push({ w: 2, text: 'active Tor relay' });
    if (rdns === null && idb && !idb.__notFound) s.push({ w: 0, text: 'no reverse DNS' });
    return s;
  }

  // Pure: gathered IP evidence → { verdict, signals, meta }. Missing sources
  // (null) simply contribute no signals; bulk triage passes only g + idb.
  // Confidence reflects how complete the evidence is (which sources answered),
  // separate from the signal score (how adverse the findings are).
  function scoreFromEvidence({ g, idb, asn, tor, rdns }) {
    const signals = ipSignals(idb, tor, rdns);
    const ipCore = [!!g, idb !== null, !!asn, tor !== null].filter(Boolean).length;
    // idb === null means InternetDB failed; a 404 ({ __notFound }) is a valid "nothing known" answer.
    const confidence = idb === null ? { label: 'LOW CONFIDENCE', cls: 'warn' }
      : ipCore >= 3 ? { label: 'HIGH CONFIDENCE', cls: 'success' }
      : { label: 'MEDIUM CONFIDENCE', cls: 'info' };
    let verdict = verdictFrom(signals);
    // Missing evidence must never read as clean.
    if (verdict.cls === 'success' && confidence.cls === 'warn') verdict = { label: 'UNVERIFIED (sources unavailable)', cls: 'warn', score: verdict.score };
    return {
      verdict,
      signals,
      meta: {
        confidence,
        sources: [
          { name: 'ipwho.is', ok: !!(g && g.ok) },
          { name: 'InternetDB', ok: idb !== null },
          { name: 'RIPE', ok: !!asn },
          { name: 'Tor', ok: tor !== null },
        ],
      },
    };
  }

  async function gatherIP(ip) {
    const [g, idb, asn, tor, rdns] = await Promise.all([
      geo(ip), internetdb(ip), asnInfo(ip), torCheck(ip), reverseDNS(ip),
    ]);
    return { g, idb, asn, tor, rdns };
  }

  // The shared IP scorer: Promise<{ verdict:{label,cls,score}, signals:[{w,text}], meta:{sources,confidence} }>
  async function scoreIP(ip) {
    return scoreFromEvidence(await gatherIP(ip));
  }

  function domainSignals(ageDays, mx, txt, resolvedVulns) {
    const s = [];
    if (ageDays !== null) {
      if (ageDays < 30) s.push({ w: 3, text: `registered only ${ageDays} day${ageDays === 1 ? '' : 's'} ago` });
      else if (ageDays < 180) s.push({ w: 1, text: `young domain (${Math.round(ageDays / 30)} months old)` });
    }
    const spf = (txt || []).some(r => /v=spf1/i.test(r));
    if (mx !== null && !mx.length) s.push({ w: 1, text: 'no MX records (no real mail infra)' });
    if (txt !== null && !spf) s.push({ w: 1, text: 'no SPF record' });
    if (resolvedVulns) s.push({ w: 2, text: `resolves to host(s) with ${resolvedVulns} known CVEs` });
    return s;
  }

  const evidenceLines = (v, signals) => [
    `Exposure verdict: ${v.label} (signal score ${v.score})`,
    signals.filter(x => x.w > 0).length ? 'Signals:\n' + signals.filter(x => x.w > 0).map(x => '- ' + x.text).join('\n') : 'Signals: none',
  ];

  // ── Rendering ─────────────────────────────────────
  const CAVEAT = 'Exposure-based assessment from keyless sources — not a malware-feed verdict. Confirm via the pivots below.';

  const card = (title, body) => html`<div class="intel-card"><div class="intel-card-title">${title}</div>${body}</div>`;
  const kv = (k, v) => v ? html`<div class="intel-kv"><b>${k}</b><span>${v}</span></div>` : '';
  const noev = (t) => html`<div class="intel-noev">${t}</div>`;
  const spinner = (t) => html`<div class="loading-row"><div class="spinner"></div><span>${t}</span></div>`;

  function sourcesLine(meta) {
    if (!meta) return '';
    const list = meta.sources.map((s, i) => html`${i ? ' · ' : ''}<span class="intel-src ${s.ok === null ? 'na' : s.ok ? 'ok' : 'fail'}">${s.name} ${s.ok === null ? '—' : s.ok ? '✓' : '✕'}</span>`);
    return html`<div class="intel-sources">
      <span class="alert-badge ${meta.confidence.cls}">${meta.confidence.label}</span>
      <span class="intel-src-list">sources: ${list}</span></div>`;
  }

  function verdictBanner(v, signals, meta) {
    const ev = signals.filter(x => x.w > 0);
    return html`
      <div class="intel-verdict ${v.cls}">
        <div class="intel-verdict-head"><span class="alert-badge ${v.cls}">${v.label}</span><span class="intel-score">signal score ${v.score}</span><button class="panel-btn intel-explain-btn" id="intel-explain" title="AI plain-English explanation — needs a Claude API key (Settings → AI Assistant)">✦ Explain</button></div>
        ${sourcesLine(meta)}
        ${ev.length ? html`<ul class="intel-evidence">${ev.map(x => html`<li>${x.text}</li>`)}</ul>` : noev('No adverse signals in any queried source.')}
        <div class="intel-caveat">${CAVEAT}</div>
      </div>`;
  }

  const pivotBtn = (page, input, btn, value, label) =>
    html`<button class="ioc-pivot" data-pivot-page="${page}" data-pivot-input="${input}" data-pivot-btn="${btn}" data-pivot-val="${value}">${label}</button> `;

  function pivots(type, value) {
    const v = enc(value);
    const ext = {
      ip: [['VirusTotal', `https://www.virustotal.com/gui/ip-address/${v}`], ['AbuseIPDB', `https://www.abuseipdb.com/check/${v}`], ['Shodan', `https://www.shodan.io/host/${v}`]],
      domain: [['VirusTotal', `https://www.virustotal.com/gui/domain/${v}`], ['urlscan.io', `https://urlscan.io/search/#${v}`]],
      hash: [['VirusTotal', `https://www.virustotal.com/gui/file/${v}`], ['MalwareBazaar', `https://bazaar.abuse.ch/browse.php?search=hash%3A${v}`]],
    }[type] || [];
    const internal = type === 'ip'
      ? [pivotBtn('ips', 'ip-input', 'lookup-btn', value, 'IP Lookup'), pivotBtn('asn', 'asn-input', 'asn-lookup-btn', value, 'ASN'),
         html`<button class="ioc-pivot" data-block-ip="${value}">Block</button>`]
      : type === 'domain'
        ? [pivotBtn('dns', 'dns-input', 'dns-lookup-btn', value, 'DNS'), pivotBtn('whois', 'whois-input', 'whois-lookup-btn', value, 'WHOIS')]
        : [];
    return html`<div class="intel-pivots">${internal}
      ${ext.map(([n, u]) => html`<a class="ioc-pivot" href="${safeUrl(u)}" target="_blank" rel="noopener">${n} ↗</a>`)}
      <button class="ioc-copy" data-copy="${value}">Copy</button></div>`;
  }

  // ── Single-indicator enrichment ───────────────────
  async function enrichIP(ip, out) {
    const evd = await gatherIP(ip);
    const { g, idb, asn, tor, rdns } = evd;
    const { verdict: v, signals, meta } = scoreFromEvidence(evd);
    const ports = idb?.ports || [];
    const vulns = idb?.vulns || [];
    lastEvidence = { kind: 'ip', value: ip, text: [
      ...evidenceLines(v, signals),
      g?.ok ? `Geolocation: ${[g.city, g.country].filter(Boolean).join(', ') || '?'}; ISP ${g.isp || '?'}` : 'Geolocation: unavailable',
      asn?.data?.asns?.length ? `ASN: AS${asn.data.asns[0]}${asn.data.prefix ? ' (' + asn.data.prefix + ')' : ''}` : '',
      `Reverse DNS: ${rdns || 'none'}`,
      `Open ports: ${ports.length ? ports.join(', ') : 'none known'}`,
      `Known CVEs: ${vulns.length ? vulns.join(', ') : 'none known'}`,
      `InternetDB tags: ${(idb?.tags || []).join(', ') || 'none'}`,
      `Hostnames: ${(idb?.hostnames || []).slice(0, 5).join(', ') || 'none'}`,
      tor?.relays?.length ? 'Tor: active relay' : 'Tor: not a known relay',
    ].filter(Boolean).join('\n') };
    const network = [
      asn?.data?.asns?.length ? kv('ASN', 'AS' + asn.data.asns[0]) : '',
      kv('Prefix', asn?.data?.prefix || ''),
      kv('Reverse DNS', rdns || '—'),
    ].filter(Boolean);
    setHTML(out, html`
      ${verdictBanner(v, signals, meta)}
      ${pivots('ip', ip)}
      <div class="intel-grid">
        ${card('Geolocation', g?.ok
          ? [kv('Location', [g.city, g.country].filter(Boolean).join(', ')), kv('ISP', g.isp)]
          : noev('unavailable'))}
        ${card('Network', network.length ? network : noev('unavailable'))}
        ${card('Exposure (InternetDB)', idb && !idb.__notFound
          ? [
            kv('Open ports', ports.length ? ports.map(p => html`<span class="mono">${p}</span> `) : 'none known'),
            kv('CVEs', vulns.length
              ? html`${vulns.slice(0, 6).map(c => html`<a href="${safeUrl('https://nvd.nist.gov/vuln/detail/' + enc(c))}" target="_blank" rel="noopener">${c}</a> `)}${vulns.length > 6 ? ` +${vulns.length - 6} more` : ''}`
              : 'none known'),
            kv('Tags', (idb.tags || []).join(', ') || '—'),
            kv('Hostnames', (idb.hostnames || []).slice(0, 3).join(', ') || '—'),
          ]
          : noev('not in InternetDB (no known exposure)'))}
        ${card('Tor', tor?.relays?.length ? kv('Relay', 'yes — ' + (tor.relays[0].n || 'unnamed')) : noev('not a known Tor relay'))}
      </div>`);
  }

  async function enrichDomain(domain, out) {
    const [a, aaaa, ns, mxr, txtr, rd] = await Promise.all([
      dnsQ(domain, 'A'), dnsQ(domain, 'AAAA'), dnsQ(domain, 'NS'), dnsQ(domain, 'MX'), dnsQ(domain, 'TXT'), root.SentinelRDAP.domain(domain),
    ]);
    const ips = [...(a?.Answer || []), ...(aaaa?.Answer || [])].filter(r => r.type === 1 || r.type === 28).map(r => r.data);
    const mx = mxr === null ? null : (mxr?.Answer || []).map(r => r.data);
    const txt = txtr === null ? null : (txtr?.Answer || []).map(r => r.data);
    // registration date → age; a failed lookup carries an honest reason
    const rdapAnswered = rd.ok || (rd.reason === 'not-found' && rd.registrable !== false);
    let ageDays = null, regDate = null;
    const registered = rd.ok ? root.SentinelRDAP.summarize(rd.data).registered : null;
    const regMs = registered ? Date.parse(registered) : NaN;
    if (Number.isFinite(regMs)) { regDate = registered.slice(0, 10); ageDays = Math.floor((Date.now() - regMs) / 864e5); }
    const regNote = rd.ok ? 'The registry record has no registration date.' : root.SentinelRDAP.reason(rd);
    // pivot up to 3 resolved v4 IPs through InternetDB
    const pivotIPs = ips.filter(i => RE.ipv4.test(i)).slice(0, 3);
    const idbs = await Promise.all(pivotIPs.map(internetdb));
    const resolvedVulns = idbs.reduce((n, d) => n + (d?.vulns?.length || 0), 0);
    const signals = domainSignals(ageDays, mx, txt, resolvedVulns);
    let v = verdictFrom(signals);
    // dns.google Status 3 = NXDOMAIN: no records is not evidence of safety.
    if (a?.Status === 3) {
      signals.unshift({ w: 0, text: 'NXDOMAIN — the name does not exist in DNS' });
      v = { label: 'NXDOMAIN (does not resolve)', cls: 'warn', score: v.score };
    }
    const exposure = (i) => idbs[i] && !idbs[i].__notFound ? `${(idbs[i].ports || []).length} ports · ${(idbs[i].vulns || []).length} CVEs` : 'no known exposure';
    const nsList = (ns?.Answer || []).slice(0, 4);
    lastEvidence = { kind: 'domain', value: domain, text: [
      ...evidenceLines(v, signals),
      `Resolves to: ${ips.length ? ips.slice(0, 6).join(', ') : 'does not resolve'}`,
      regDate ? `Registered: ${regDate} (${ageDays} days ago)` : `Registration: ${regNote}`,
      `MX: ${mx === null ? 'unavailable' : (mx.length ? mx.join(', ') : 'none')}`,
      `SPF: ${txt === null ? 'unavailable' : ((txt || []).some(r => /v=spf1/i.test(r)) ? 'present' : 'missing')}`,
      pivotIPs.length ? 'Resolved-host exposure:\n' + pivotIPs.map((ip, i) => `- ${ip}: ${exposure(i).replace(' · ', ', ')}`).join('\n') : '',
      `Name servers: ${nsList.map(r => r.data).join(', ') || 'unavailable'}`,
    ].filter(Boolean).join('\n') };
    const dnsOk = [a, aaaa, ns, mxr, txtr].some(x => x !== null);
    const meta = {
      confidence: !dnsOk ? { label: 'LOW CONFIDENCE', cls: 'warn' }
        : rdapAnswered ? { label: 'HIGH CONFIDENCE', cls: 'success' }
        : { label: 'MEDIUM CONFIDENCE', cls: 'info' },
      sources: [
        { name: 'dns.google', ok: dnsOk },
        { name: 'RDAP', ok: rdapAnswered },
        { name: 'InternetDB', ok: pivotIPs.length ? idbs.some(d => d !== null) : null },
      ],
    };
    setHTML(out, html`
      ${verdictBanner(v, signals, meta)}
      ${pivots('domain', domain)}
      <div class="intel-grid">
        ${card('Resolution', ips.length ? ips.slice(0, 6).map(i => html`<div class="intel-kv"><b>IP</b><span class="mono">${i}</span></div>`) : noev('does not resolve'))}
        ${card('Registration', regDate ? [kv('Registered', regDate), kv('Age', `${ageDays} days`)] : noev(regNote))}
        ${card('Mail posture', (mx === null && txt === null) ? noev('unavailable')
          : [kv('MX', mx?.length ? mx[0] + (mx.length > 1 ? ` +${mx.length - 1}` : '') : 'none'),
             kv('SPF', (txt || []).some(r => /v=spf1/i.test(r)) ? 'present' : 'missing')])}
        ${card('Resolved-host exposure', pivotIPs.length ? pivotIPs.map((ip, i) => kv(ip, exposure(i))) : noev('no IPv4 to check'))}
        ${card('Name servers', nsList.length ? nsList.map(r => html`<div class="intel-kv"><b>NS</b><span>${r.data}</span></div>`) : noev('unavailable'))}
      </div>`);
  }

  function enrichHash(hash, out) {
    const kind = { 32: 'MD5', 40: 'SHA-1', 64: 'SHA-256' }[hash.length];
    setHTML(out, html`
      <div class="intel-verdict info">
        <div class="intel-verdict-head"><span class="alert-badge info">${kind} — NO KEYLESS SOURCE</span></div>
        <div class="intel-noev">Hash reputation feeds (VirusTotal, MalwareBazaar, CIRCL) all require API keys and block
        browser access — there is no honest way to check this client-side. Use the one-click pivots:</div>
      </div>
      ${pivots('hash', hash)}`);
  }

  // ── Bulk triage (multi-line IPs) ──────────────────
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  async function bulkTriage(ips, out) {
    setHTML(out, spinner(`Triaging ${ips.length} IPs…`));
    const rows = [];
    for (const ip of ips) {
      const [g, idb] = await Promise.all([geo(ip), internetdb(ip)]);
      // Same scorer as scoreIP, with only geo + InternetDB gathered (pacing).
      rows.push({ ip, g, idb, v: scoreFromEvidence({ g, idb, asn: null, tor: null, rdns: undefined }).verdict });
      await sleep(120); // gentle pacing
    }
    rows.sort((a, b) => b.v.score - a.v.score);
    setHTML(out, html`
      <div class="intel-bulk-head">${rows.length} IPs triaged — ranked by signal score. <span class="intel-caveat">${CAVEAT}</span></div>
      <table class="ip-table"><thead><tr><th>IP</th><th>Verdict</th><th>Country</th><th>Ports</th><th>CVEs</th><th>Tags</th><th></th></tr></thead><tbody>
      ${rows.map(r => html`<tr>
        <td class="mono">${r.ip}</td>
        <td><span class="alert-badge ${r.v.cls}">${r.v.label}</span></td>
        <td>${r.g?.country || '—'}</td>
        <td class="mono">${(r.idb?.ports || []).length || '—'}</td>
        <td class="mono">${(r.idb?.vulns || []).length || '—'}</td>
        <td class="intel-bulk-tags">${(r.idb?.tags || []).join(', ') || '—'}</td>
        <td><button class="ioc-pivot" data-block-ip="${r.ip}">Block</button></td>
      </tr>`)}</tbody></table>`);
  }

  // ── Lookup history (recent single-indicator lookups; localStorage) ──
  const HIST_KEY = 'sentinelx_intel_history';
  const loadHist = () => { try { return JSON.parse(localStorage.getItem(HIST_KEY)) || []; } catch { return []; } };
  function pushHist(type, value) {
    const h = [{ type, value, ts: Date.now() }, ...loadHist().filter(e => e.value !== value)].slice(0, 12);
    localStorage.setItem(HIST_KEY, JSON.stringify(h));
    renderHist();
  }
  function renderHist() {
    const el = document.getElementById('intel-history');
    if (!el) return;
    const h = loadHist();
    if (!h.length) { el.replaceChildren(); el.style.display = 'none'; return; }
    el.style.display = 'flex';
    setHTML(el, html`<span class="intel-hist-label">Recent:</span>${h.map(e => html`<button class="ioc-pivot" data-hist="${e.value}" title="${e.type} — click to re-run">${e.value.length > 28 ? e.value.slice(0, 26) + '…' : e.value}</button>`)}<button class="ioc-pivot intel-hist-clear" data-hist-clear="1" title="Clear history">Clear</button>`);
  }

  // ── Controller ────────────────────────────────────
  async function run() {
    const input = document.getElementById('intel-input');
    const out = document.getElementById('intel-results');
    if (!input || !out) return;
    const lines = input.value.split('\n').map(s => s.trim()).filter(Boolean);
    if (!lines.length) return;

    const parsed = lines.map(detect).filter(Boolean);
    if (!parsed.length) { setHTML(out, html`<div class="intel-noev intel-msg">No recognizable indicator (IP, domain, URL, or MD5/SHA-1/SHA-256 hash).</div>`); return; }

    const uniqIPs = [...new Set(parsed.filter(p => p.type === 'ip').map(p => p.value))];
    if (parsed.length > 1 && uniqIPs.length > 1) {
      return bulkTriage(uniqIPs.slice(0, 50), out); // ponytail: bulk = IPs only, cap 50
    }

    const { type, value } = parsed[0];
    pushHist(type, value);
    setHTML(out, spinner(`Enriching ${value} across all sources…`));
    const enrich = { ip: enrichIP, domain: enrichDomain, hash: enrichHash }[type];
    try { if (enrich) await enrich(value, out); }
    catch (e) { console.warn('Intel enrichment failed:', e); setHTML(out, noev(`Enrichment failed for ${value}. Try again.`)); }
  }

  // ── AI explanation of the current single-indicator evidence (shared window.AI) ──
  // Contract: AI.modal(title, SafeHTML) and AI.mdToHtml(md) → SafeHTML (ai.js).
  async function aiExplain() {
    const AI = root.AI;
    if (!AI || !lastEvidence) return;
    const title = `AI Explanation — ${lastEvidence.value}`;
    if (!AI.requireKey()) return;
    AI.modal(title, spinner('Explaining the evidence…'));
    try {
      const md = await AI.explainIntel(lastEvidence.kind, lastEvidence.value, lastEvidence.text);
      AI.modal(title, html`<div class="ai-md">${AI.mdToHtml(md)}</div>`);
    } catch (err) {
      AI.modal(title, html`<div class="intel-ai-err">${err.message}</div>`);
    }
  }

  function init() {
    document.getElementById('intel-run-btn')?.addEventListener('click', run);
    document.getElementById('intel-input')?.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) run();
    });
    document.getElementById('intel-results')?.addEventListener('click', (e) => {
      if (e.target.closest('#intel-explain')) aiExplain();
    });

    // Recent-lookups bar, inserted just above the results area.
    const results = document.getElementById('intel-results');
    if (results && !document.getElementById('intel-history')) {
      const bar = document.createElement('div');
      bar.id = 'intel-history';
      bar.className = 'intel-history';
      results.before(bar);
      bar.addEventListener('click', (e) => {
        if (e.target.closest('[data-hist-clear]')) { localStorage.removeItem(HIST_KEY); renderHist(); return; }
        const b = e.target.closest('[data-hist]');
        if (b) {
          const inp = document.getElementById('intel-input');
          if (inp) { inp.value = b.dataset.hist; run(); }
        }
      });
      renderHist();
    }
  }

  root.SentinelIntel = { scoreIP };
  if (typeof module !== 'undefined' && module.exports) module.exports = { scoreFromEvidence, verdictFrom };
  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
  }
})(typeof window !== 'undefined' ? window : globalThis);

// ── Self-check (Node only): `node js/intel.js` ──────────
if (typeof window === 'undefined' && typeof require !== 'undefined' && require.main === module) {
  const assert = require('assert');
  const { scoreFromEvidence } = module.exports;
  const clean = scoreFromEvidence({ g: { ok: true }, idb: { ports: [443], vulns: [], tags: [] }, asn: {}, tor: { relays: [] }, rdns: 'a.example' });
  assert.deepStrictEqual(clean.verdict, { label: 'NO ADVERSE FINDINGS', cls: 'success', score: 0 });
  assert.strictEqual(clean.meta.confidence.label, 'HIGH CONFIDENCE');
  const bad = scoreFromEvidence({ g: { ok: true }, idb: { ports: [3389, 22], vulns: ['CVE-1'], tags: ['vpn'] }, asn: null, tor: { relays: [{}] }, rdns: null });
  assert.strictEqual(bad.verdict.cls, 'danger');
  assert.strictEqual(bad.verdict.score, 3 + 2 + 1 + 2);
  assert.ok(bad.signals.every(s => typeof s.text === 'string' && typeof s.w === 'number'), 'signals are {w, text}');
  assert.ok(bad.signals.some(s => s.text === 'no reverse DNS' && s.w === 0));
  assert.strictEqual(scoreFromEvidence({ g: { ok: false }, idb: null, asn: null, tor: null }).meta.confidence.label, 'LOW CONFIDENCE');
  const unv = scoreFromEvidence({ g: { ok: true }, idb: null, asn: {}, tor: { relays: [] }, rdns: 'a.example' });
  assert.deepStrictEqual(unv.verdict, { label: 'UNVERIFIED (sources unavailable)', cls: 'warn', score: 0 }, 'failed InternetDB never reads clean');
  assert.strictEqual(scoreFromEvidence({ g: {}, idb: null, asn: null, tor: null }).verdict.cls, 'warn', 'bulk-triage shape too');
  const nf = scoreFromEvidence({ g: { ok: true }, idb: { __notFound: true }, asn: {}, tor: { relays: [] }, rdns: null });
  assert.strictEqual(nf.verdict.label, 'NO ADVERSE FINDINGS', 'InternetDB 404 is a valid answer');
  assert.strictEqual(scoreFromEvidence({ g: {}, idb: { tags: ['eol-product'] }, asn: null, tor: null }).verdict.label, 'LOW SIGNALS');
  assert.strictEqual(scoreFromEvidence({ g: {}, idb: { ports: [21] }, asn: null, tor: null }).verdict.label, 'SUSPICIOUS');
  console.log('intel.js self-check ok');
}
