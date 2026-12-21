# SPAMKILLER

Fast, local, native C++20 spam forensics, attribution, and abuse-reporting workbench built on [Nuski](https://github.com/cyberfracture/nuski) and [Whodis](https://github.com/masterhej/whodis).

SPAMKILLER parses raw email sources locally with zero cloud delay, walks the trusted `Received:` boundary, verifies SPF/DKIM/DMARC/ARC, attributes originating networks, hosting providers, registrars, ESPs, and SaaS drop-boxes through Whodis (RDAP/WHOIS/RWhois) and a curated directory of 158+ verified operators, enforces a 10-point safety policy against false reports, generates role-scoped RFC 5965 ARF complaints and webform dossiers, and dispatches single or batch reports directly through your own SMTP server.

## Key Capabilities

- **Instant Local Ingestion & Clustering:** Paste raw email source (`Ctrl+Shift+V`), drag-and-drop `.eml`/`.mbox` files, watch a local folder, or pull from IMAP. Campaign clustering groups related waves automatically.
- **Forensic Header & Auth Verification:** Calibrated trusted-mailhost boundary (`INJECTION_BOUNDARY`), FCrDNS, SPF, DKIM (including TCP fallback), ARC, DMARC organizational-domain suffix walking, and backscatter/NDR isolation.
- **Accurate Attribution via Whodis:** Resolves originating IP networks, hosting providers, registrars, ESP tenants, and scam drop-box accounts via `whodis-gui-engine` with `/24` CIDR caching, registrar-parking IP filtering, and zero-ASN CDN detection.
- **10-Point Safety Gate Engine:** Blocks joe-job/spoofed victims, self-hosted listwash desks, stale evidence, unauthenticated hops, and accidental self-reports. Suspicious targets are automatically marked `HELD`.
- **Role-Scoped RFC 5965 ARF & Webform Dossiers:** Tailors report headers and evidence to each desk's responsibility (`Origin Network`, `Hosting Provider`, `Registrar`, `ESP`, `SaaS Drop-box`). Operators that reject emailed complaints route cleanly as `PORTAL` webform dossiers with 1-click **Copy Dossier** and **Open Portal**.
- **Privacy Controls:** Switch between `DKIM-Safe` (preserves cryptographic validity while scrubbing unsigned PII) and `Strict Privacy` (redacts recipient PII everywhere).
- **Direct SMTP Dispatch & Rate-Limit Recovery:** Built-in **Test Connection** (`SMTP OK` / TLS verification), live per-item send progress (`UNSENT` -> `SENDING` -> `SENT` / `ALL SENT`), single-message and batch **Report All**, rate-preset throttling, clean quota stop/resume, and 1-click **Ignore / OK**, **Whitelist**, and **Delete** with Undo.
- **Dual Binary Delivery:** Full desktop GUI + CLI (`spamkiller`) and pure headless CLI (`spamkiller-cli`) with zero GUI dependencies.

## Building from Source

### Dependencies

- C++20 compiler (GCC 13+ or Clang 17+), CMake 3.24+, Ninja, `pkg-config`
- System libraries: `sqlite3`, `libcares`, `libcurl`, `openssl`, `libidn2`, `zlib`
- [Nuski](https://github.com/cyberfracture/nuski) source checkout (`NUSKI_DIR`)
- Optional (recommended): Go 1.22+ and [Whodis](https://github.com/masterhej/whodis) v2 checkout (`WHODIS_DIR`) to build `whodis-gui-engine` alongside SPAMKILLER

### Configure, Build, and Test

```bash
export NUSKI_DIR=/path/to/nuski
export WHODIS_DIR=/path/to/whodis   # optional; builds build/release/bin/whodis-gui-engine

cmake --preset release
cmake --build --preset release -j
ctest --preset release --output-on-failure
```

## Usage

### Desktop GUI

```bash
./build/release/bin/spamkiller
```

### Headless CLI

```bash
# Analyze a single message or directory of .eml files
./build/release/bin/spamkiller-cli --help
```

Environment overrides for portable installations:

- `SPAMKILLER_DATA_DIR` — override directory containing `abuse_routing.json`, `esp_signatures.json`, `saas_patterns.json`, `benign_domains.txt`, and `public_suffix_list.dat`
- `SPAMKILLER_WHODIS_ENGINE` — override path to `whodis-gui-engine`
- `SPAMKILLER_STATE_DIR` — override local SQLite state/cache directory (defaults to `$XDG_DATA_HOME/spamkiller`)

## License

Copyright (C) 2026 Master Hej (`masterhej`)

This program is free software: you can redistribute it and/or modify it under the terms of the **GNU Affero General Public License** as published by the Free Software Foundation, **version 3** of the License (`AGPL-3.0-only`).

See [LICENSE](LICENSE) for the full license text.
