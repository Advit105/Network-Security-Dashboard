# Third-party notices

SentinelX itself is licensed under the Apache License 2.0 (see [LICENSE](LICENSE)).
This file lists the third-party material that the repository ships or loads at runtime.
Data services the app queries are listed separately in [FEEDS.md](FEEDS.md).

## Fonts: IBM Plex Sans and IBM Plex Mono

- Files: `fonts/ibm-plex-sans-latin-wght.woff2` and `fonts/ibm-plex-mono-latin-{400,500,600,700}.woff2`
- Source: the Fontsource packages `@fontsource-variable/ibm-plex-sans` 5.3.1 and `@fontsource/ibm-plex-mono` 5.3.2
- Copyright: © IBM Corp., with Reserved Font Name "Plex"
- Licence: SIL Open Font License 1.1. The full texts ship next to the fonts in
  [fonts/OFL-IBMPlexSans.txt](fonts/OFL-IBMPlexSans.txt) and [fonts/OFL-IBMPlexMono.txt](fonts/OFL-IBMPlexMono.txt).

The fonts are self-hosted and served from the same origin. The app makes no Google Fonts requests.

## IANA TLD list

- File: `js/tlds.js`, which the IOC extractor uses
- Generated from <https://data.iana.org/TLD/tlds-alpha-by-domain.txt>, version 2026121200
- This is a factual list published by IANA. No licence text comes with the file.

## Firebase JS SDK (loaded at runtime while Google sync remains)

- Modules: `firebase-app`, `firebase-auth`, `firebase-firestore` and `firebase-app-check`, version 10.12.2.
  They are loaded from `https://www.gstatic.com/firebasejs/` by `js/gauth.js`.
- Copyright: Google LLC
- Licence: Apache License 2.0 (<https://github.com/firebase/firebase-js-sdk/blob/main/LICENSE>)
- The SDK is not vendored into this repository. It will be removed when Google sign-in is retired.

## Inline SVG icons in `app.html`

These were compared against the upstream sources on 2026-12-14:

- **Feather Icons** (MIT, © 2013-2023 Cole Bemis, <https://github.com/feathericons/feather/blob/main/LICENSE>)
  - `alert-triangle` and `shield` match the upstream path data exactly. The only difference is the compacted arc-flag notation.
  - `settings`, `log-in` and `log-out` are clearly derived from Feather. Their paths are compacted or merged into a single `<path>`.
- **Lucide** (ISC, © Lucide Icons and Contributors, <https://github.com/lucide-icons/lucide/blob/main/LICENSE>)
  - The mail "envelope flap" path `m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7` matches an earlier Lucide `mail` icon.
    Current upstream uses slightly different numbers.
- **Other icons:** we could not establish an upstream match, so their origin is unknown or they are hand-drawn.
  One document icon resembles Heroicons v1 `document-text` (MIT), but this was not verified.

Feather (MIT) notice:

> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions: The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

Lucide (ISC) notice:

> Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice and this permission notice appear in all copies.
