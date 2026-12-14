// ═══════════════════════════════════════════════════
// SENTINELX — landing page
// Digital rain, parallax and scroll reveals.
// Launching redirects to app.html (the SPA).
// ═══════════════════════════════════════════════════

const REDUCED = matchMedia('(prefers-reduced-motion: reduce)').matches;
const APP_URL = 'app.html';

// ── Digital rain ───────────────────────────────────
// Classic column rain; characters near the pointer get
// highlighted in blue so the backdrop reacts to you.
const rain = (() => {
    const canvas = document.getElementById('rain');
    const ctx = canvas.getContext('2d');
    const GLYPHS = 'アイウエオカキクケコサシスセソタチツテト0123456789ABCDEF<>/\\{}[]$#@%&*+=';
    const FONT = 15;
    let cols = 0, drops = [], W = 0, H = 0;
    let mx = -9999, my = -9999;

    function resize() {
        W = canvas.width = innerWidth;
        H = canvas.height = innerHeight;
        cols = Math.floor(W / FONT);
        drops = Array.from({ length: cols }, () => Math.random() * -H / FONT);
    }

    function frame() {
        ctx.fillStyle = 'rgba(0, 0, 0, 0.08)';
        ctx.fillRect(0, 0, W, H);
        ctx.font = FONT + 'px monospace';
        for (let i = 0; i < cols; i++) {
            const x = i * FONT;
            const y = drops[i] * FONT;
            const ch = GLYPHS[(Math.random() * GLYPHS.length) | 0];
            const nearMouse = Math.abs(x - mx) < 70 && Math.abs(y - my) < 70;
            if (nearMouse) {
                ctx.fillStyle = '#37a6ff';
            } else if (Math.random() < 0.04) {
                ctx.fillStyle = '#9dffb8';           // occasional bright head
            } else {
                ctx.fillStyle = 'rgba(32, 194, 80, 0.55)';
            }
            ctx.fillText(ch, x, y);
            if (y > H && Math.random() > 0.975) drops[i] = 0;
            drops[i] += nearMouse ? 1.6 : 1;         // rain accelerates under the cursor
        }
    }

    let last = 0;
    function loop(t) {
        if (t - last > 50) { frame(); last = t; }
        requestAnimationFrame(loop);
    }

    return {
        start() {
            if (REDUCED) return;
            resize();
            addEventListener('resize', resize);
            requestAnimationFrame(loop);
        },
        pointer(x, y) { mx = x; my = y; },
    };
})();

// ── Parallax: scroll ───────────────────────────────
// Hero layers scroll away at different speeds, and each
// section's giant ghost type drifts relative to the viewport.
const heroTitle = document.querySelector('.glitch');
const heroTag = document.querySelector('.tagline');
const px = { sy: 0 };

addEventListener('pointermove', (e) => rain.pointer(e.clientX, e.clientY));

const parallaxBgs = () => document.querySelectorAll('.lsec-bg');
let scrollTick = false;
let lastSy = 0, vel = 0;
function parallaxFrame() {
    scrollTick = false;
    px.sy = scrollY;
    // Scroll velocity → the ghost type shears like a signal losing sync
    vel = vel * 0.6 + (px.sy - lastSy) * 0.4;
    lastSy = px.sy;
    const skew = Math.max(-9, Math.min(9, vel * 0.10));
    // Hero text scrolls away slower than the page → depth
    if (heroTitle) heroTitle.style.transform = `translateY(${(px.sy * 0.22).toFixed(1)}px)`;
    if (heroTag) heroTag.style.transform = `translateY(${(px.sy * 0.14).toFixed(1)}px)`;
    // Ghost type drifts against its section, keyed to viewport centre
    parallaxBgs().forEach((el) => {
        const r = el.parentElement.getBoundingClientRect();
        const mid = r.top + r.height / 2 - innerHeight / 2;
        el.style.transform =
            `translateY(${(mid * parseFloat(el.dataset.parallax || 0.2)).toFixed(1)}px)` +
            ` skewX(${skew.toFixed(2)}deg)`;
    });
    document.getElementById('scroll-cue')?.classList.toggle('hide', px.sy > 80);
    checkReveals();
    // Keep ticking until the shear settles back to rest
    if (Math.abs(vel) > 0.4 && !scrollTick) {
        scrollTick = true;
        requestAnimationFrame(parallaxFrame);
    }
}
if (!REDUCED) {
    addEventListener('scroll', () => {
        if (!scrollTick) { scrollTick = true; requestAnimationFrame(parallaxFrame); }
    }, { passive: true });
}

// ── Decode effect — text resolves out of random glyphs ──
const DECODE_GLYPHS = '!<>-_\\/[]{}—=+*^?#$%&';
function decode(el, dur = 600) {
    if (!el) return;
    const target = el.dataset.decodeTarget || el.textContent;
    el.dataset.decodeTarget = target;
    const t0 = performance.now();
    (function tick(t) {
        if (el.dataset.decodeTarget !== target) return;
        const p = Math.min(1, (t - t0) / dur);
        const shown = Math.floor(p * target.length);
        let s = target.slice(0, shown);
        for (let i = shown; i < target.length; i++) {
            s += target[i] === ' ' ? ' ' : DECODE_GLYPHS[(Math.random() * DECODE_GLYPHS.length) | 0];
        }
        el.textContent = s;
        if (p < 1) requestAnimationFrame(tick);
        else delete el.dataset.decodeTarget;
    })(t0);
}

// Reveal-on-scroll for section content — driven from the same scroll
// frame as the parallax (no IntersectionObserver: one less moving part)
let revealEls = [];
function watchReveals() {
    revealEls = [...document.querySelectorAll('.reveal:not(.in)')];
    if (REDUCED) {
        revealEls.forEach((el) => el.classList.add('in'));
        revealEls = [];
        return;
    }
    revealEls.forEach((el, i) => { el.style.animationDelay = (i % 4) * 80 + 'ms'; });
    checkReveals();
}
function checkReveals() {
    if (!revealEls.length) return;
    const limit = innerHeight * 0.92;
    revealEls = revealEls.filter((el) => {
        if (el.getBoundingClientRect().top < limit) {
            el.classList.add('in');
            // Text decrypts as the glitch settles
            const dec = el.querySelector?.('.dec, .ars-name') ||
                        (el.classList.contains('intel-chip') ? el : null);
            if (dec) {
                const delay = (parseFloat(el.style.animationDelay) || 0) + 150;
                setTimeout(() => decode(dec, 620), delay);
            }
            return false;
        }
        return true;
    });
}

// ── Launch ─────────────────────────────────────────
function launch(hash = '') {
    document.body.classList.add('warp');
    setTimeout(() => { location.href = APP_URL + hash; }, REDUCED ? 0 : 520);
}
document.getElementById('enter-btn').addEventListener('click', () => launch());
document.querySelectorAll('[data-launch]').forEach((el) => el.addEventListener('click', () => launch()));

// ── Modules ────────────────────────────────────────
const TOOLS = [
    ['intel',     'threat intel',      'any indicator \u2192 every keyless source + exposure verdict'],
    ['cases',     'investigation cases', 'group indicators & notes into one investigation'],
    ['logs',      'log analyzer',      'extract & geolocate attackers from raw logs'],
    ['ips',       'ip lookup',         'geo, isp and exposed ports for any address'],
    ['dns',       'dns lookup',        'live records via google dns-over-https'],
    ['blocklist', 'blocklist manager', 'track the indicators you have blocked'],
    ['hash',      'hash intel',        'hash files locally + one-click reputation pivots'],
    ['password',  'credential exposure', 'k-anonymous breach check via haveibeenpwned'],
    ['ssl',       'ssl inspector',     'certificate transparency + subdomain discovery'],
    ['email',     'email security',    'spf / dkim / dmarc / dnssec audit'],
    ['cve',       'cve feed',          'recent vulnerabilities from the nvd'],
    ['typosquat', 'typosquat scanner', 'find live look-alike phishing domains'],
    ['ioc',       'ioc extractor',     'pull indicators out of any report — refang, pivot'],
    ['whois',     'whois / rdap',      'domain age & registration intel, keyless'],
    ['asn',       'asn / netblock',    'who owns the range + the abuse contact to report to'],
];

// Arsenal grid on the scroll page — one card per module
function renderArsenal() {
    const grid = document.getElementById('arsenal-grid');
    if (!grid) return;
    setHTML(grid, html`${TOOLS.map(([hash, name, desc]) => html`
        <a class="ars-card reveal" href="${APP_URL}#${hash}">
            <span class="ars-hash">#${hash}</span>
            <div class="ars-name">${name}</div>
            <div class="ars-desc">${desc}</div>
        </a>`)}`);
    // Keep the section subtitle's module count truthful automatically
    const sub = document.getElementById('arsenal-sub');
    if (sub) sub.textContent = `${TOOLS.length} modules · keyless public sources · runs in your browser`;
}

// ── Init ───────────────────────────────────────────
rain.start();
renderArsenal();
watchReveals();
if (!REDUCED) parallaxFrame();