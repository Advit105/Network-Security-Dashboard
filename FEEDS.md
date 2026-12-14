# External data feeds

This register lists every external service SentinelX calls. All calls go directly from your browser.
The app has no backend and no relay. Each host below is allowlisted in the `connect-src` (or `script-src`) directive of the CSP in `app.html`.

- "checked 2026-12-14" marks a claim we verified against the provider's own page on that date.
- "not verified" marks a claim we could not confirm. Check it before relying on it.

| Service | Used for | Auth |
|---|---|---|
| ipwho.is | IP geolocation (IP Lookup, Threat Intel, Threat Origins, Log Analyzer) | keyless |
| dns.google | DNS-over-HTTPS JSON (DNS Lookup, Email Security, Typosquat, Threat Intel) | keyless |
| internetdb.shodan.io | Open ports, CPEs and known vulns for an IP (IP Lookup, Threat Intel) | keyless |
| crt.sh | Certificate Transparency search (SSL/TLS Inspector) | keyless |
| api.pwnedpasswords.com | k-anonymous password breach check (Credential Exposure) | keyless |
| api.ipify.org | "My IP" button only | keyless |
| services.nvd.nist.gov | CVE feed (NVD CVE API 2.0) | keyless |
| api.first.org | EPSS scores for the CVE feed | keyless |
| onionoo.torproject.org | Tor relay lookup (Threat Intel) | keyless |
| stat.ripe.net | ASN, prefix and abuse contact (RIPEstat Data API) | keyless |
| data.iana.org + 10 RDAP registries | WHOIS (RDAP) and domain age | keyless |
| api.anthropic.com | Optional AI Assistant | the user's own key |
| Firebase (while it remains) | Google sign-in + Firestore sync | Google account |

## ipwho.is

- **Purpose:** IP geolocation, ISP and ASN. Results are cached locally in `sentinelx_geo_cache_v2`.
- **Terms:** <https://ipwhois.io/terms> (linked from the pricing page). The terms themselves are not verified.
- **Free tier:** 1,000 requests per day. Commercial use is allowed on the free plan, and uptime is not guaranteed.
  Source: <https://ipwhois.io/pricing> (checked 2026-12-14).
- **Attribution:** none stated on the pricing page (checked 2026-12-14).

## dns.google (Google Public DNS, JSON API)

- **Purpose:** DNS record lookups over HTTPS, including SPF/DMARC/DKIM/MX/DNSSEC checks and typosquat resolution.
- **Terms:** <https://developers.google.com/speed/public-dns/terms> (not verified).
- **Rate limits / attribution:** not verified.

## internetdb.shodan.io (Shodan InternetDB)

- **Purpose:** a passive exposure snapshot for an IP: open ports, hostnames, CPEs, tags and CVEs.
- **Terms:** "free for non-commercial use". Commercial use needs an enterprise licence. No account or API key is needed.
  Source: <https://internetdb.shodan.io/> (checked 2026-12-14).
- **Rate limits:** none stated on that page (checked 2026-12-14).
- **Attribution:** none stated on that page (checked 2026-12-14).
- **Note:** if you deploy SentinelX commercially, InternetDB requires a Shodan enterprise licence.

## crt.sh

- **Purpose:** Certificate Transparency log search for a domain.
- **Terms / rate limits / attribution:** not verified. crt.sh is a free community service run by Sectigo, and it can be slow or rate-limited under load.

## api.pwnedpasswords.com (Have I Been Pwned, Pwned Passwords)

- **Purpose:** checks whether a password appears in known breaches.
  - Only the first 5 hex characters of the password's SHA-1 hash are sent (the k-anonymity range API).
  - Requests send `Add-Padding: true`, so the response size does not reveal the prefix.
- **Auth:** none. The service is freely accessible without a subscription or API key (checked 2026-12-14).
- **Rate limits:** none on the Pwned Passwords API (checked 2026-12-14).
- **Licence / attribution:** the Pwned Passwords API has no licensing or attribution requirements, though attribution is welcome.
  The CC BY 4.0 licence applies to HIBP's breach and paste APIs, which SentinelX does not use.
  Source: <https://haveibeenpwned.com/API/v3> (checked 2026-12-14).
- The app does not currently show a credit. This is optional.

## api.ipify.org

- **Purpose:** returns the user's own public IP. It is only called when the "My IP" button is clicked.
- **Terms / limits:** <https://www.ipify.org/> (not verified).

## services.nvd.nist.gov (NVD CVE API 2.0)

- **Purpose:** the CVE feed. It loads only when the CVE page is opened, then refreshes every 5 minutes while the page stays open and the tab is visible. Nothing is fetched on page load.
- **Auth:** keyless. SentinelX does not send an NVD API key.
- **Terms:** <https://nvd.nist.gov/developers/terms-of-use> and <https://nvd.nist.gov/developers/start-here>.
  - Not verified: both pages returned only a JavaScript shell to automated fetches on 2026-12-14.
- **Required notice:** NVD asks API users to display "This product uses the NVD API but is not endorsed or certified by the NVD."
  This wording is NVD's documented guidance. It was not re-verified, for the reason above.
  The app does not display this notice yet. It should be added to the CVE page.
- **Rate limits:** NVD publishes lower limits for keyless clients than for keyed ones, measured per rolling 30-second window.
  The exact figures are not verified. The 5-minute refresh is well inside any published keyless limit.

## api.first.org (FIRST EPSS)

- **Purpose:** Exploit Prediction Scoring System probabilities for the CVEs in the feed. Fetched together with the NVD data.
- **Terms / attribution / rate limits:** not verified. The EPSS pages tried (`/epss/api`, `/epss/api.html`) returned 404.
  FIRST's EPSS usage terms are at <https://www.first.org/epss/> (not verified).

## onionoo.torproject.org (Tor Onionoo)

- **Purpose:** checks whether an IP is a Tor relay or exit.
- **Licence:** the data is "freely available under a CC0 no copyright declaration". "Tor" and the Onion Logo are trademarks of The Tor Project, Inc.
  Source: <https://metrics.torproject.org/onionoo.html> (checked 2026-12-14).
- **Usage guidance:** (checked 2026-12-14)
  - Use `If-Modified-Since` / `Last-Modified` caching and `Accept-Encoding: gzip`.
  - Use the `limit` parameter while developing.
  - No formal rate limit is stated.
- **Attribution:** none required for CC0 data.

## stat.ripe.net (RIPEstat Data API)

- **Purpose:** network-info, AS overview and abuse contact for an IP (`js/asn_lookup.js`).
- **Identification:** every request carries `sourceapp=sentinelx`.
  - RIPE asks users to identify their project with an alphanumeric `sourceapp` value.
  - You can register an identifier by emailing stat@ripe.net.
  - Source: <https://stat.ripe.net/docs/data_api> (checked 2026-12-14). The `sentinelx` identifier is not registered yet.
- **Rate limits:** no limit on request volume. Register if you regularly make more than 1,000 requests per day.
  The cap is 8 concurrent requests per IP address (checked 2026-12-14).
- **Terms:** RIPEstat Service Terms and Conditions, <https://www.ripe.net/about-us/legal/ripestat-service-terms-and-conditions> (linked, checked 2026-12-14). Its contents are not verified.

## data.iana.org and RDAP registries

- **Purpose:** WHOIS (RDAP) and domain age.
  - The app reads the IANA RDAP bootstrap file <https://data.iana.org/rdap/dns.json> to find the registry for a TLD.
  - It then queries that registry, but only if the registry is one of these 10 hosts allowlisted in the CSP:
    `rdap.verisign.com`, `rdap.publicinterestregistry.org`, `rdap.identitydigital.services`, `rdap.centralnic.com`, `rdap.radix.host`, `pubapi.registry.google`, `rdap.nominet.uk`, `rdap.gmoregistry.net`, `rdap.zdnsgtld.com`, `tld-rdap.verisign.com`.
  - For any other TLD, the app explains why: either the registry is not reachable under the CSP, or the TLD has no RDAP service.
- **Terms:** IANA data is published for public use. Each registry's RDAP terms are returned in its responses (`notices`). Not verified per registry.
- The IANA TLD list used by `js/tlds.js` is a build-time input, not a runtime fetch.

## api.anthropic.com (optional)

- **Purpose:** the AI Assistant (case summaries, verdict explanations, log triage).
- **Auth:** the user's own Anthropic API key.
  - The key is kept in `sessionStorage` (`sentinelx_anthropic_key`) only.
  - It is sent directly to Anthropic with the `anthropic-dangerous-direct-browser-access` header.
- **Terms:** Anthropic's commercial or consumer terms apply to the key holder: <https://www.anthropic.com/legal> (not verified).
  Usage limits depend on the user's own account.

## Firebase (while Google sync remains)

- **Hosts:** `www.gstatic.com` (SDK 10.12.2), `*.googleapis.com`, `*.firebaseapp.com`, and `www.google.com` (reCAPTCHA v3 for App Check).
- **Purpose:** Google sign-in and per-user Firestore sync of the blocklist and cases.
  - This is being retired. Use Settings > Data Management > Export backup.
- **Terms:** Firebase terms <https://firebase.google.com/terms> (not verified). reCAPTCHA is subject to Google's Privacy Policy and Terms (not verified).
- **SDK licence:** Apache-2.0, see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Outbound links (no requests made)

Some results offer pivot links that open in a new tab: VirusTotal, AbuseIPDB, Shodan, urlscan.io and MalwareBazaar.
SentinelX makes no requests to these sites. Their pages are subject to their own terms.
