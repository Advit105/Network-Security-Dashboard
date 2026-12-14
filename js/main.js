const pageTitles = {
  dashboard:  { title: 'SOC Dashboard',      sub: 'SentinelX · Blocklist overview' },
  intel:      { title: 'Threat Intel',       sub: 'Unified enrichment / Exposure verdict' },
  logs:       { title: 'Log Analyzer',       sub: 'Raw parsing / Pattern matching' },
  ips:        { title: 'IP Lookup',          sub: 'Geo / ASN / Threat intel' },
  dns:        { title: 'DNS Lookup',         sub: 'Records / Domain intelligence' },
  blocklist:  { title: 'Blocklist Manager',  sub: 'Per-account IP blocklist' },
  cases:      { title: 'Investigation Cases', sub: 'Group indicators & notes · synced' },
  hash:       { title: 'Hash Intel',         sub: 'Local hashing / Reputation pivots' },
  password:   { title: 'Credential Exposure', sub: 'k-anonymous breach check (HIBP)' },
  cve:        { title: 'CVE Feed',           sub: 'NVD / Latest published vulnerabilities' },
  ssl:        { title: 'SSL / TLS Inspector',sub: 'crt.sh / Certificate Transparency' },
  email:      { title: 'Email Security',     sub: 'SPF / DMARC / DKIM / DNSSEC' },
  typosquat:  { title: 'Typosquat Scanner',  sub: 'Phishing / Look-alike domains' },
  ioc:        { title: 'IOC Extractor',      sub: 'Indicators / Refang / Pivot' },
  decoder:    { title: 'Cyber Decoder',      sub: 'Base64 / Hex / JWT / Magic' },
  headers:    { title: 'Email Header Analyzer', sub: 'Received chain / Auth alignment / Spoof flags' },
  whois:      { title: 'WHOIS / RDAP',       sub: 'Domain age / Registration intel' },
  asn:        { title: 'ASN / Netblock',     sub: 'RIPEstat / Abuse contact' },
  settings:   { title: 'Settings',           sub: 'Preferences / Data management' }
};

// ── Navigation (SPA) ───────────────────────────────
// Each view is a history entry, so Back/Forward, reloads and shared links
// (app.html#intel) all land on the right page.
const routeFromHash = () => {
  const id = location.hash.slice(1);
  return pageTitles[id] ? id : 'dashboard';
};

function navigateTo(pageId, { push = true } = {}) {
  if (!pageTitles[pageId]) pageId = 'dashboard';
  const info = pageTitles[pageId];

  // The visual swap (nav highlight, page show/hide, title) — wrapped in a
  // View Transition for a smooth cross-fade where the browser supports it.
  const apply = () => {
    document.querySelectorAll('.nav-item').forEach(el => {
      const on = el.dataset.page === pageId;
      el.classList.toggle('active', on);
      if (on) el.setAttribute('aria-current', 'page');
      else el.removeAttribute('aria-current');
    });
    document.querySelectorAll('.page').forEach(el => {
      el.classList.toggle('active', el.id === 'page-' + pageId);
    });
    document.getElementById('page-title').textContent = info.title;
    document.getElementById('page-sub').textContent = info.sub;
    // Lazy modules (blocklist, feeds…) render on this, once the page is active.
    document.dispatchEvent(new CustomEvent('sentinel:page', { detail: { page: pageId } }));
  };
  document.title = `${info.title} · SentinelX`;

  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  // A hidden tab renders no frames, so a transition would hold the swap back.
  if (document.startViewTransition && !reduce && !document.hidden) {
    // A newer navigation skips this one's animation (the swap still runs);
    // that rejection is expected, so keep it out of the console.
    document.startViewTransition(apply).ready.catch(() => {});
  }
  else apply();

  // Close mobile sidebar
  document.querySelector('.sidebar')?.classList.remove('sidebar-open');

  if (push && routeFromHash() !== pageId) {
    history.pushState(null, '', pageId === 'dashboard' ? location.pathname + location.search : '#' + pageId);
  }

  // Reveal any info tiles already in view on the freshly opened page
  requestAnimationFrame(() => window.checkTileReveals?.());
}

// Deep link on load, and Back/Forward or a hand-edited hash afterwards.
document.addEventListener('DOMContentLoaded', () => navigateTo(routeFromHash(), { push: false }));
window.addEventListener('popstate', () => navigateTo(routeFromHash(), { push: false }));

document.querySelectorAll('.nav-item').forEach(item => {
  item.addEventListener('click', e => {
    e.preventDefault();
    navigateTo(item.dataset.page);
  });
});

// ── Hamburger Menu ─────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  const hamburger = document.getElementById('hamburger');
  const sidebar   = document.querySelector('.sidebar');
  if (hamburger && sidebar) {
    hamburger.addEventListener('click', () => {
      sidebar.classList.toggle('sidebar-open');
    });
  }
});

// ── Rail tooltips: labels are hidden in the icon rail, so lift each
//    item's label text into data-tip for the CSS hover tooltip.
document.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('.sidebar .nav-item').forEach((el) => {
    const label = el.querySelector('.nav-label')?.textContent?.trim();
    if (label) el.setAttribute('data-tip', label);
  });
  document.getElementById('account-signin')?.setAttribute('data-tip', 'Sign in to sync');
});

// ── Theme Management ───────────────────────────────
const rootEl = document.documentElement;
const themeToggle = document.getElementById('theme-toggle');
const settingsTheme = document.getElementById('settings-theme');

// Icon shows the theme you'd switch to: sun while dark, moon while light.
const THEME_ICONS = {
  dark: html`<svg width="15" height="15" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.75"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32l1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/></svg>`,
  light: html`<svg width="15" height="15" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.75"><path d="M21 12.79A9 9 0 1111.21 3 7 7 0 0021 12.79z"/></svg>`,
};

function setTheme(theme) {
  rootEl.setAttribute('data-theme', theme);
  localStorage.setItem('nsd_theme', theme);
  if (themeToggle) setHTML(themeToggle, THEME_ICONS[theme] || THEME_ICONS.dark);
  if (settingsTheme) settingsTheme.checked = theme === 'light';
  window.GAuth?.savePref?.('theme', theme); // sync to signed-in user (no-op as guest)
}

// Toggling plays a transition first: CRT power-on flicker into dark,
// clean white wipe into light. The attribute swap happens while the
// overlay is fully opaque, so the restyle itself is never visible.
function switchTheme(theme) {
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) { setTheme(theme); return; }
  let fx = document.getElementById('theme-fx');
  if (!fx) {
    fx = document.createElement('div');
    fx.id = 'theme-fx';
    document.body.appendChild(fx);
  }
  fx.classList.remove('fx-dark', 'fx-light');
  void fx.offsetWidth; // restart the animation if spammed
  fx.classList.add(theme === 'dark' ? 'fx-dark' : 'fx-light');
  setTimeout(() => setTheme(theme), theme === 'dark' ? 300 : 180);
  fx.addEventListener('animationend', () => fx.classList.remove('fx-dark', 'fx-light'), { once: true });
}

document.addEventListener('DOMContentLoaded', () => {
  const saved = localStorage.getItem('nsd_theme') || 'dark';
  rootEl.setAttribute('data-theme', saved);
  if (themeToggle) setHTML(themeToggle, THEME_ICONS[saved] || THEME_ICONS.dark);
  if (settingsTheme) settingsTheme.checked = saved === 'light';

  themeToggle?.addEventListener('click', () => {
    const current = rootEl.getAttribute('data-theme');
    switchTheme(current === 'dark' ? 'light' : 'dark');
  });

  settingsTheme?.addEventListener('change', (e) => {
    switchTheme(e.target.checked ? 'light' : 'dark');
  });
});

// ── Live Clock ─────────────────────────────────────
function updateClock() {
  const clock = document.getElementById('clock');
  if (!clock) return;
  const now = new Date();
  const h = String(now.getHours()).padStart(2, '0');
  const m = String(now.getMinutes()).padStart(2, '0');
  const s = String(now.getSeconds()).padStart(2, '0');
  clock.textContent = `${h}:${m}:${s}`;
}
setInterval(updateClock, 1000);
document.addEventListener('DOMContentLoaded', updateClock);

// ── Keyboard Shortcuts ─────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  const modal = document.getElementById('shortcuts-modal');
  const close = document.getElementById('shortcuts-close');

  window.toggleShortcutsModal = () => {
    modal?.classList.toggle('modal-open');
  };

  close?.addEventListener('click', toggleShortcutsModal);
  modal?.addEventListener('click', e => {
    if (e.target === modal) toggleShortcutsModal();
  });

  document.addEventListener('keydown', (e) => {
    // Leave browser shortcuts (Cmd+1..9, Ctrl+T…) alone
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    // Ignore if user is typing in an input
    if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA' ||
        e.target.tagName === 'SELECT' || e.target.isContentEditable) {
      if (e.key === 'Escape') e.target.blur();
      return;
    }

    if (e.key === '?') { e.preventDefault(); toggleShortcutsModal(); }
    if (e.key.toLowerCase() === 't') { e.preventDefault(); themeToggle?.click(); }
    if (e.key === 'Escape' && modal?.classList.contains('modal-open')) toggleShortcutsModal();

    const keys = { '1': 'dashboard', '2': 'logs', '3': 'ips', '4': 'dns', '5': 'blocklist', '6': 'hash', '7': 'password', '8': 'cve', '9': 'ssl' };
    if (keys[e.key]) {
      e.preventDefault();
      navigateTo(keys[e.key]);
    }
  });
});

// ── Dashboard → Blocklist shortcut ─────────────────
document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('dash-view-blocklist')?.addEventListener('click', () => navigateTo('blocklist'));

  // Quick Launch tiles (and any element with data-goto) navigate like the sidebar
  document.querySelectorAll('[data-goto]').forEach(el => {
    el.addEventListener('click', () => navigateTo(el.dataset.goto));
  });
});

// ── Animated count-up for stat values ───────────────
window.animateNumber = function (el, to, ms = 500) {
  if (!el) return;
  const from = parseInt(String(el.textContent).replace(/[^\d-]/g, ''), 10) || 0;
  if (from === to) { el.textContent = to.toLocaleString(); return; }
  const start = performance.now();
  (function tick(t) {
    const p = Math.min(1, (t - start) / ms);
    const eased = 1 - Math.pow(1 - p, 3);
    el.textContent = Math.round(from + (to - from) * eased).toLocaleString();
    if (p < 1) requestAnimationFrame(tick);
  })(start);
};

// ── Pointer-tracked micro-interactions (dark mode only —
//    light mode is deliberately simple and static) ─────
//    * panels get a spotlight that follows the cursor
//    * stat cards tilt in 3D toward the cursor
//    * primary buttons are gently "magnetic"
if (!matchMedia('(prefers-reduced-motion: reduce)').matches) {
  let lastSpot = null;

  document.addEventListener('pointermove', (e) => {
    if (rootEl.getAttribute('data-theme') !== 'dark') return;

    // Spotlight: expose cursor position to CSS as --sx/--sy
    const spot = e.target.closest?.('.panel, .map-panel, .kpi-card, .info-tile');
    if (lastSpot && lastSpot !== spot) {
      lastSpot.style.removeProperty('--sx');
      lastSpot.style.removeProperty('--sy');
    }
    lastSpot = spot;
    if (spot) {
      const r = spot.getBoundingClientRect();
      spot.style.setProperty('--sx', (e.clientX - r.left).toFixed(0) + 'px');
      spot.style.setProperty('--sy', (e.clientY - r.top).toFixed(0) + 'px');
    }

    const card = e.target.closest?.('.kpi-card');
    if (card) {
      const r = card.getBoundingClientRect();
      const rx = ((e.clientY - r.top) / r.height - 0.5) * -5;
      const ry = ((e.clientX - r.left) / r.width - 0.5) * 6;
      card.style.transform = `perspective(600px) translateY(-3px) rotateX(${rx.toFixed(2)}deg) rotateY(${ry.toFixed(2)}deg)`;
      return;
    }
    const btn = e.target.closest?.('.analyze-btn');
    if (btn && !btn.disabled) {
      const r = btn.getBoundingClientRect();
      const dx = ((e.clientX - r.left) / r.width - 0.5) * 6;
      const dy = ((e.clientY - r.top) / r.height - 0.5) * 4;
      btn.style.transform = `translate(${dx.toFixed(1)}px, ${(dy - 1).toFixed(1)}px)`;
    }
  });
  document.addEventListener('pointerout', (e) => {
    const el = e.target.closest?.('.kpi-card, .analyze-btn');
    if (el && !el.contains(e.relatedTarget)) el.style.transform = '';
  });
}

// ── Scroll reveal ───────────────────────────────────
//    Info tiles below the fold reveal as they scroll into view
//    (position-checked, no IntersectionObserver — deterministic)
window.checkTileReveals = function () {
  document.querySelectorAll('.info-tile.reveal:not(.in)').forEach((el) => {
    const r = el.getBoundingClientRect();
    if (r.width && r.top < innerHeight * 0.95 && r.bottom > 0) el.classList.add('in');
  });
};

if (!matchMedia('(prefers-reduced-motion: reduce)').matches) {
  // .page elements scroll, and scroll doesn't bubble → capture phase
  document.addEventListener('scroll', (e) => {
    const page = e.target;
    if (!(page instanceof Element) || !page.classList?.contains('page')) return;
    checkTileReveals();
  }, { capture: true, passive: true });

  document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('.info-tile').forEach((el, i) => {
      el.classList.add('reveal');
      el.style.animationDelay = (i % 3) * 90 + 'ms';
    });
    checkTileReveals();
  });
}

// ── Settings Page Logic ────────────────────────────
localStorage.removeItem('sentinelx_abuseipdb_key');   // one-time cleanup: AbuseIPDB was removed
document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('settings-version')?.replaceChildren('2.1.0');

  // Route through clearBlocklist() so server-side entries are removed too when signed in.
  document.getElementById('settings-clear-blocklist')?.addEventListener('click', () => {
    if (typeof clearBlocklist === 'function') clearBlocklist();
  });

  document.getElementById('settings-clear-data')?.addEventListener('click', async () => {
    if (!confirm('Are you sure you want to delete all local data? This cannot be undone.')) return;
    try { await window.GAuth?.signOut?.(); } catch { /* signed out or Firebase unavailable */ }
    try { if (window.caches) await Promise.all((await caches.keys()).map((k) => caches.delete(k))); } catch {}
    // Firebase's auth persistence. A blocked delete fires neither success nor
    // error until other tabs close, so don't wait on it past a short beat.
    try {
      await new Promise((done) => {
        const req = indexedDB.deleteDatabase('firebaseLocalStorageDb');
        req.onsuccess = req.onerror = req.onblocked = done;
        setTimeout(done, 1500);
      });
    } catch {}
    localStorage.clear();
    sessionStorage.clear();   // includes the session-only Claude key
    location.reload();
  });
});

// ── PWA: service worker + install prompt ──────────
if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('sw.js').catch(err => console.warn('SW registration failed:', err));
  });
}

let deferredInstallPrompt = null;
window.addEventListener('beforeinstallprompt', (e) => {
  e.preventDefault();                       // suppress Chrome's default mini-infobar
  deferredInstallPrompt = e;
  const btn = document.getElementById('install-app');
  if (btn) btn.style.display = 'flex';
});
document.getElementById('install-app')?.addEventListener('click', async () => {
  if (!deferredInstallPrompt) return;
  deferredInstallPrompt.prompt();
  await deferredInstallPrompt.userChoice;
  deferredInstallPrompt = null;
  const btn = document.getElementById('install-app');
  if (btn) btn.style.display = 'none';
});
window.addEventListener('appinstalled', () => {
  const btn = document.getElementById('install-app');
  if (btn) btn.style.display = 'none';
});

// ── Delegated click actions — replaces inline onclick handlers (which a
//    strict CSP without 'unsafe-inline' blocks). Buttons carry data-* attrs. ──
document.addEventListener('click', (e) => {
  const el = e.target.closest('[data-copy],[data-copy-hash],[data-pivot-page],[data-block-ip],[data-action="toggle-cve"]');
  if (!el) return;
  if (el.hasAttribute('data-block-ip')) {
    window.addToBlocklist?.(el.dataset.blockIp, 'Blocked from Threat Intel', 'danger');
  } else if (el.hasAttribute('data-copy')) {
    navigator.clipboard.writeText(el.dataset.copy).then(() => window.showToast?.('Copied', 'success'));
  } else if (el.hasAttribute('data-copy-hash')) {
    window.copyHash?.(el.dataset.copyHash, el);
  } else if (el.hasAttribute('data-pivot-page')) {
    window.__iocPivot?.(el.dataset.pivotPage, el.dataset.pivotInput, el.dataset.pivotBtn || null, el.dataset.pivotVal);
  } else if (el.dataset.action === 'toggle-cve') {
    el.querySelector('.cve-details')?.classList.toggle('cve-open');
  }
});

// ── Modal accessibility: focus trap + focus restore (WCAG dialog pattern) ──
(() => {
  const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
  let lastFocused = null;

  document.querySelectorAll('.modal-overlay').forEach((modal) => {
    new MutationObserver(() => {
      if (modal.classList.contains('modal-open')) {
        lastFocused = document.activeElement;              // remember the trigger
        modal.querySelector(FOCUSABLE)?.focus();            // move focus into the dialog
      } else if (lastFocused) {
        lastFocused.focus?.();                              // restore on close
        lastFocused = null;
      }
    }).observe(modal, { attributes: true, attributeFilter: ['class'] });
  });

  // Keep Tab inside whichever dialog is open.
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Tab') return;
    const modal = document.querySelector('.modal-overlay.modal-open');
    if (!modal) return;
    const items = [...modal.querySelectorAll(FOCUSABLE)].filter(el => el.offsetParent !== null);
    if (!items.length) return;
    const first = items[0], last = items[items.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  });
})();