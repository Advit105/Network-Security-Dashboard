<!-- TODO(owner): enable private vulnerability reporting in repo settings. -->
# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately, using GitHub's private vulnerability reporting:
go to the repository's **Security** tab and choose **Report a vulnerability**.
Please don't open a public issue for a security problem.

## Scope

SentinelX is a static site (HTML/CSS/JS on GitHub Pages) with **no backend**. In scope:

- The code in this repository.
- What that code does in the browser: rendering, storage, the CSP, and the requests it makes.

Out of scope:

- The third-party APIs the app calls (see [FEEDS.md](FEEDS.md)). Report issues with those to their operators.
- The separate `sentinelx-authd` repository, which holds the retired FastAPI email/password + MFA backend.

## What the app stores, and where

Everything stays in your browser unless you sign in with Google.

| Where | Key | Contents |
|---|---|---|
| localStorage | `sentinelx_blocklist` | Blocklist entries |
| localStorage | `sentinelx_cases` | Investigation cases |
| localStorage | `sentinelx_intel_history` | Recent Threat Intel lookups (last 12) |
| localStorage | `sentinelx_geo_cache_v2` | Cached IP geolocation results |
| localStorage | `nsd_theme` | Theme preference |
| sessionStorage | `sentinelx_anthropic_key` | Your Anthropic API key, if set. It is cleared when the tab closes. |

The Google sync code also uses two small helper keys:

- `sentinelx_blocklist_guest`, the guest blocklist used while sync is active.
- `sentinelx_retire_dismissed`, which records that the retirement notice was dismissed.

**Firestore (only while Google sync remains):**

- When you are signed in, your blocklist and cases are stored under `users/{uid}/` in Firestore.
- [firestore.rules](firestore.rules) restricts each user to their own documents.
- Google sign-in is being retired. Use **Settings > Data Management > Export backup** to keep a JSON copy. When you are signed in, the backup includes the cloud copy.

**Settings > Clear All Data** does the following:

1. Signs you out.
2. Deletes the Cache Storage caches and the Firebase auth IndexedDB (`firebaseLocalStorageDb`).
3. Clears localStorage and sessionStorage.

## Safe rendering

- All dynamic markup is built with one escape-by-default `html` tagged template and written through one sink, `setHTML()`, both in `js/util.js`.
- `setHTML()` uses a single Trusted Types policy, `sentinelx-html`, which accepts only output of the `html` tag.
  There is no default policy and no passthrough policy.
- Trusted Types is **not enforced yet**. It will be enforced in the meta CSP once Firebase is gone and a Playwright run shows zero violations.

## Content Security Policy

`app.html` carries a strict CSP in a `<meta>` tag:

- `script-src 'self'` plus the Google/Firebase hosts. Those hosts are needed only until Google sync is retired. There is no `unsafe-inline`.
- `style-src 'self'` with no `'unsafe-inline'`. Inline styles were moved to classes.
- `font-src 'self'`: IBM Plex is self-hosted, so the app makes no Google Fonts requests.
- `img-src 'self' data: blob:`.
- `connect-src` is an explicit list of the hosts in [FEEDS.md](FEEDS.md).
  - For RDAP, only 10 registry hosts are allowed.
  - For other TLDs the app explains why it cannot look the domain up, rather than failing silently.
- `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`.

UI actions use delegated listeners and `data-*` attributes, never inline event handlers.

## Automated checks

Every GitHub Action is pinned to a full commit SHA (the release tag is in a trailing comment), and every workflow starts from `permissions: contents: read`. A job gets a wider grant only where it needs one. [Dependabot](.github/dependabot.yml) proposes updates for the pinned actions and the npm dev dependencies every week.

[ci.yml](.github/workflows/ci.yml) runs on every push and pull request to `main`. It has two jobs.

The `check` job runs [`python3 scripts/check.py`](scripts/check.py) (also `npm run check`), then confirms that `manifest.json` parses as JSON. The script fails if any of these hold:

- An element id used from JS (`getElementById`, `querySelector('#…')`, `$('…')`, `data-pivot-*`) does not exist in `app.html` or a JS template.
- An HTML sink (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `createContextualFragment`, `srcdoc`) appears outside `js/util.js`.
- An inline style appears (`style="…"`, `setAttribute('style')`, a created `<style>` element), or an inline event handler (`on…="`) appears in `app.html`, `index.html` or a JS template. Node self-check blocks are exempt because they hold hostile fixtures on purpose.
- A removed name is still present: Kali, the old backend API, `rdap.org`, Google Fonts, or AbuseIPDB outside its two known references.
- A `<script>` tag points at a missing file, a JS file is not loaded exactly once, or the load order is wrong (`util.js` before `toast.js`, `tlds.js` before `ioc_extractor.js`, `cases.js` before `backup.js`).
- The RDAP hosts in `RDAP_HOSTS` (`js/util.js`) and the RDAP hosts in `app.html`'s `connect-src` differ.
- `node --check` fails on any `js/*.js` file. ES modules are checked as `.mjs` copies in a temporary directory.
- A Node self-check fails. A self-check is any JS file containing `require.main === module`.

The `e2e` job runs the Playwright suite in `tests/` on the current Node LTS with Playwright's bundled Chromium (`npm ci`, `npx playwright install --with-deps chromium`, `npx playwright test`). It uploads the HTML report as an artifact when the job fails. Locally, `npm test` uses the installed Google Chrome. The suite is hermetic. A shared fixture answers ipwho.is, InternetDB, dns.google, crt.sh, RIPEstat, Onionoo, NVD, EPSS, the IANA RDAP bootstrap and `rdap.verisign.com` from small JSON fixtures, and aborts every other non-localhost request, including Firebase and Google sign-in. Any page error or console error fails a test, except noise from those blocked hosts. The specs are:

- **smoke:** every page loads by deep link (active page, heading, `document.title`, `aria-current`). A fast Back/Forward walk keeps the page, heading and hash in sync. `index.html` loads cleanly and its enter button opens the console.
- **pivot:** an IP found by IOC extraction pivots into IP Lookup with the input filled.
- **xss:** hostile strings in stored blocklist reasons, case titles and notes, and intel history, and in fetched NVD descriptions and references, DNS TXT records and RDAP registrar names, render as inert text. No `window.__xss`, no `on*` attributes and no `javascript:` links appear.
- **trusted-types:** `app.html` is served with `require-trusted-types-for 'script'; trusted-types sentinelx-html` added to its CSP. Every page and every main render (IP lookup, Threat Intel, IOC extraction, header analysis, log analysis, CVE feed, WHOIS, blocklist add) must produce zero violations, and a raw `innerHTML` write must throw.
- **backup:** `SentinelBackup.exportAll()` produces the documented v1 format and leaves out the AI key. Importing a hostile file (invalid IPs, script payloads, `__proto__`/`constructor` keys, 100 KB strings) leaves storage sanitised, `Object.prototype` clean and no script run.
- **a11y:** axe-core runs on every page in the dark and light themes and fails on critical or serious violations. Known app issues are listed in a commented allowlist in `tests/a11y.spec.js`.
- **service-worker:** the worker registers and controls the page, serves a changed `app.html` network-first, and serves a reload from cache when offline.

[codeql.yml](.github/workflows/codeql.yml) runs CodeQL (`javascript-typescript`) on pushes and pull requests to `main`, and weekly. Only this job gets `security-events: write`.

[security.yml](.github/workflows/security.yml) runs on pushes and pull requests to `main`, and weekly. It has two jobs:

- **OSV-Scanner:** Google's reusable workflow checks `package-lock.json` against OSV.dev and uploads its results to Code scanning. This needs `security-events: write` and `actions: read`.
- **gitleaks:** scans the full git history (`fetch-depth: 0`) for committed secrets. PR comments are turned off, so it needs no write permission.
