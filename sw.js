// ═══════════════════════════════════════════════════
//  sw.js — SentinelX service worker.
//  Makes the app installable and usable offline.
//
//  Caching policy (deliberately conservative — this is a live-data app):
//    * Cross-origin requests (ipwho.is, dns.google, Anthropic, fonts…) are
//      NEVER cached. Live data must stay live.
//    * Same-origin GETs (HTML, JS, CSS, images, future /data/*) are
//      network-first: a fresh copy whenever online, so a deploy or new data
//      is never hidden behind a stale cache. Only successful (2xx) responses
//      are stored. Offline, the last good copy is served; ?v= stamps are
//      ignored when matching so any cached version of a file can be used.
//  Bump CACHE to drop every previously cached file on the next activate.
// ═══════════════════════════════════════════════════
const CACHE = 'sentinelx-v4';
const SHELL = ['./app.html', './index.html', './css/style.css', './icons/icon.svg', './manifest.json'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  if (new URL(req.url).origin !== location.origin) return; // live/cross-origin goes straight to the network

  e.respondWith(
    fetch(req)
      .then(res => {
        if (res.ok) { const copy = res.clone(); caches.open(CACHE).then(c => c.put(req, copy)); }
        return res;
      })
      .catch(() => caches.match(req, { ignoreSearch: true })
        .then(hit => hit || (req.mode === 'navigate' ? caches.match('./app.html') : Response.error())))
  );
});
