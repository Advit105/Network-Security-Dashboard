# SentinelX

A local-first security analyst dashboard. Every lookup is a live call to a public API, with no simulations and no seeded demo content.

<!-- Portfolio tip: drop a screenshot or GIF of the console here, e.g.
![SentinelX console](docs/screenshot.png) -->

## Features

- **Threat Intel:** paste any indicator (IP, domain, URL or hash; defanged is fine) and every keyless source is queried at once.
  - You get an evidence-based exposure verdict with **source attribution and a confidence level** (which sources answered).
  - IP verdicts come from one shared scorer, also used by IP Lookup.
  - Recent lookups are kept for one-click re-runs, and multiple IPs become a ranked bulk-triage table.
- **AI Assistant** *(optional, bring your own Claude key):* an AI analyst layer over your own data.
  - An incident **summary** for any Investigation Case.
  - A plain-English **explanation** of a Threat Intel verdict.
  - Attack-chain **triage** of parsed logs.
  - It runs client-side against the Anthropic API. The free core needs no key.
- **Top Threat Origins:** geolocates every IP in your blocklist (via ipwho.is) and ranks the origin countries by count.
- **Log Analyzer:** paste raw logs. Suspicious patterns are parsed and tagged with MITRE ATT&CK techniques, and public IPs are extracted, geolocated and can be bulk-blocked.
- **IP Lookup:** geolocation, ISP and exposure data (Shodan InternetDB) for any address.
- **ASN / Abuse Contact:** who owns the netblock and where to report abuse, via RIPEstat.
- **DNS Lookup:** DNS records looked up live via Google DNS-over-HTTPS.
- **WHOIS / RDAP:** registration data and domain age via RDAP (see the coverage note below).
- **Blocklist Manager:** stored in localStorage and works fully offline. Export to **iptables / pf / Cisco ACL / CSV / STIX 2.1**.
- **Investigation Cases:** group the IPs, domains, hashes and notes from an investigation into named cases. Export a markdown incident report or an auto-generated Sigma detection rule.
- **IOC Extractor:** pulls indicators out of free text. (Validating domains against the bundled IANA TLD list in js/tlds.js lands in the next batch.)
- **Hash Intel / Credential Exposure:** hash files locally (they are never uploaded), with one-click reputation pivots. Password breach checks use HIBP's k-anonymous range API.
- **CVE Feed:** recent vulnerabilities from the NVD with FIRST EPSS scores.
  - Nothing loads until you open the page. It then refreshes every 5 minutes while the page is open.
- **SSL/TLS Inspector:** Certificate Transparency lookups via crt.sh.
- **Email Security Checker:** an SPF/DMARC/DKIM/MX/DNSSEC audit for any domain via DNS-over-HTTPS.
- **Typosquat Scanner:** generates look-alike domains and resolves them live to find registered impersonators.
- **Backup:** **Settings > Data Management > Export backup / Import backup** saves or restores a JSON file of your blocklist, cases, intel history and theme.

Every external service, with its terms and limits, is listed in [FEEDS.md](FEEDS.md).

### RDAP coverage

WHOIS and domain age use the IANA RDAP bootstrap file (`data.iana.org/rdap/dns.json`).

- The CSP allowlists only 10 registry RDAP hosts. These cover .com/.net, .org, Identity Digital, CentralNic, Radix, Google, Nominet, GMO, ZDNS and Verisign's TLD RDAP.
- For any other TLD, the app tells you why it can't look the domain up: either the registry isn't reachable under the CSP, or the TLD has no RDAP service.
- A server-side relay for full coverage is planned for a later phase.

## Layout

```
index.html         — landing page
app.html           — the single-page app shell
css/               — stylesheets (style.css for the app, landing.css for the landing page)
fonts/             — self-hosted IBM Plex Sans + Mono (SIL OFL 1.1)
icons/             — PWA icons
js/                — one script per feature, plus shared helpers
js/util.js         — shared helpers: escape-by-default html template, setHTML(), RDAP client
js/backup.js       — JSON backup export/import and the Google sign-in UI
js/gauth.js        — Google sign-in (Firebase Auth) + Firestore sync (being retired)
js/firebase-config.js — public Firebase web config
js/tlds.js         — generated IANA TLD list
firestore.rules    — per-user Firestore security rules
serve.py           — dev static server with correct cache headers
```

## Running

Use the bundled server. It disables HTML caching, so changes always show up:

```sh
python3 serve.py          # http://localhost:8741
```

The email/password + MFA backend that used to live in `backend/` has moved, unchanged, to the separate private repository `sentinelx-authd`. This repository is a static site with no backend.

## Google sign-in (being retired)

Signed-in users can still sync their blocklist and cases to their own Google account via Firebase Auth + Firestore. This is being retired:

- Signed-in users see a notice.
- **Settings > Data Management > Export backup** saves everything to a JSON file. When you are signed in, the backup includes the cloud copy.
- **Import backup** restores it.
- A later release removes Google sign-in, along with the Google/Firebase hosts in the CSP.

If you still run your own deployment with sync:

- Your Firebase web config lives in [js/firebase-config.js](js/firebase-config.js). It is public by design.
- [firestore.rules](firestore.rules) limits each user to their own data.
- Until a config is filled in, sign-in stays disabled and the app runs in guest mode.

### Deploy to GitHub Pages

The site is static, so Pages serves it directly:

1. Push the repo to GitHub.
2. Go to **Settings → Pages → Source: Deploy from branch → `main` / root**.
3. The app goes live at `https://<user>.github.io/<repo>/app.html`.

## AI Assistant (bring your own Claude key)

An optional AI layer adds analyst-grade summaries on top of your data, powered by your own [Anthropic Claude](https://console.anthropic.com) API key. It drives three surfaces:

- **Investigation Cases → ✦ AI Summary:** an incident report (severity, key indicators and recommended actions) from the case's indicators and notes.
- **Threat Intel → ✦ Explain:** a plain-English read of the exposure verdict.
- **Log Analyzer → ✦ AI Triage:** the likely attack chain over parsed, MITRE-tagged events.

To enable it, go to **Settings → AI Assistant**, paste an `sk-ant-…` key and click Save.

- The key is kept only for the current tab (`sessionStorage`, cleared when the tab closes).
- It is sent **directly to the Anthropic API**, never to a SentinelX server (there is none).
- Leave it unset and the AI buttons simply prompt for a key. Everything else works unchanged.

## Installable app, offline & hardening

- **PWA:** [manifest.json](manifest.json) and [sw.js](sw.js) make the app installable.
  - Chrome and Edge show an "Install app" button. On iOS, use Share → Add to Home Screen.
  - The service worker is network-first: online you always get the current files, and the last good copy is used only when offline.
  - It **never caches cross-origin/API responses**.
- **Safe HTML and CSP:** all dynamic markup goes through one escape-by-default `html` tagged template and a single `setHTML()` sink, both in `js/util.js`.
  - `setHTML()` uses one Trusted Types policy (`sentinelx-html`) that only accepts that template's output.
  - The meta CSP has no `unsafe-inline` for scripts or styles, uses an explicit `connect-src` allowlist, and limits `img-src` to `'self' data: blob:`.
  - Trusted Types enforcement will be switched on once Firebase is gone.
  - UI actions use delegated listeners and `data-*` attributes instead of inline `onclick`.
  - Details are in [SECURITY.md](SECURITY.md).
- **Self-hosted fonts:** IBM Plex Sans and Mono ship in `fonts/`, so the app makes no Google Fonts requests.
- **Accessibility:** dialogs use `role="dialog"` with focus trap and restore. `prefers-reduced-motion` disables animation and page cross-fades.
- **CI:** [.github/workflows/ci.yml](.github/workflows/ci.yml) does three things:
  - Syntax-checks every JS file.
  - Validates the manifest and the Firebase config.
  - Fails the build if an inline event handler sneaks back in.

## Stack

Vanilla HTML/CSS/JS single-page app (no build step) · self-hosted IBM Plex · Anthropic Claude API (optional AI layer) · Firebase Auth + Firestore (being retired).

## Licence

SentinelX is licensed under the Apache License 2.0 (see [LICENSE](LICENSE)).

- Third-party notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- Data sources and their terms are in [FEEDS.md](FEEDS.md).
