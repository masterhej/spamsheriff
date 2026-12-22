<div align="center">

<img src="docs/assets/spamsheriff-icon.png" alt="SpamSheriff" width="136" height="136" />

# SpamSheriff

**Stop spam at the source.** A native C++20 desktop app and command-line tool for **Windows, Linux, and macOS** that traces raw spam emails back to the real sending server and reports them directly to the network operators responsible.

[![Release](https://img.shields.io/github/v/release/masterhej/spamsheriff?style=for-the-badge&logo=github&label=Release&color=f59e0b&labelColor=0f172a)](https://github.com/masterhej/spamsheriff/releases/latest)
[![Website](https://img.shields.io/badge/Website-cyberfracture.com-22d3ee?style=for-the-badge&labelColor=0f172a)](https://cyberfracture.com/software/spamsheriff)
[![Platforms](https://img.shields.io/badge/Platforms-Windows_%7C_Linux_%7C_macOS-38bdf8?style=for-the-badge&labelColor=0f172a)](#build-and-test)
[![C++20](https://img.shields.io/badge/Native-C%2B%2B20_%2B_Nuski-10b981?style=for-the-badge&logo=cplusplus&logoColor=white&labelColor=0f172a)](#build-and-test)
[![Whodis](https://img.shields.io/badge/Lookups-Whodis_RDAP_%26_WHOIS-38bdf8?style=for-the-badge&labelColor=0f172a)](#what-spamsheriff-does)
[![ARF RFC 5965](https://img.shields.io/badge/Reports-RFC_5965_ARF-f59e0b?style=for-the-badge&labelColor=0f172a)](#what-spamsheriff-does)
[![Verified Operators](https://img.shields.io/badge/Abuse_Directory-164_Operators-34d399?style=for-the-badge&labelColor=0f172a)](data/abuse_routing.json)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0--only-22d3ee?style=for-the-badge&labelColor=0f172a)](LICENSE)

<br/>

[Website](https://cyberfracture.com/software/spamsheriff) &bull;
[Demo Video](#demo-video) &bull;
[How It Works](#how-it-works) &bull;
[Screenshots](#desktop-screenshots) &bull;
[Capabilities](#what-spamsheriff-does) &bull;
[Download](#prebuilt-releases) &bull;
[Quickstart](#getting-started) &bull;
[Build & Test](#build-and-test) &bull;
[Configuration](#configuration-and-upgrades)

<br/>

<img src="docs/assets/spamsheriff-banner.png" alt="SpamSheriff — Stop Spam at the Source" width="100%" />

</div>

---

## Why SpamSheriff?

Spam filters only hide the mess. Deleting 50 junk messages for every real email changes nothing for the people sending them.

Most spam does not come from legitimate mail servers — it comes from **compromised hosts and abused infrastructure** whose owners often have no idea a machine on their network is spewing spam. When a network admin receives clear, verifiable technical proof pointing to an infected host on their allocation, they clean it up and pull the plug.

**SpamSheriff runs 100% locally on your machine.** Give it a raw email message and it traces the delivery path past spoofed `From` headers, looks up the actual network operator, checks 10 built-in safety rules to prevent false blame, redacts your personal address, and sends standard RFC 5965 abuse reports straight through your own SMTP account (or builds a ready-made dossier for web abuse portals).

---

## Demo Video

See SpamSheriff in action — pasting a raw spam email, automatically finding the real sending host and abuse desks, and delivering RFC 5965 reports over STARTTLS:

| Format | Resolution & Frame Rate | Download / Watch |
| --- | --- | --- |
| **Widescreen Showcase (16:9)** | `1920x1080 @ 60 fps` *(65s)* | [SpamSheriff-v0.1.1-Showcase-1080p60.mp4](https://github.com/masterhej/spamsheriff/releases/download/v0.1.1/SpamSheriff-v0.1.1-Showcase-1080p60.mp4) |
| **Vertical Short (9:16)** | `1080x1920 @ 60 fps` *(38s)* | [SpamSheriff-v0.1.1-Showcase-9x16-1080x1920-60fps.mp4](https://github.com/masterhej/spamsheriff/releases/download/v0.1.1/SpamSheriff-v0.1.1-Showcase-9x16-1080x1920-60fps.mp4) |

---

## How It Works

![SpamSheriff 3-Step Workflow: Paste Spam, Notify the Real Host, Stop the Spammer](docs/assets/spamsheriff-explainer.png)

1. **Put your spam in** — Click **Paste Clipboard**, paste raw RFC 5322 email source, drop `.eml` / `.mbox` files, watch a directory, or pull directly from a spam folder over IMAP.
2. **Hit Send to notify the real host** — SpamSheriff walks your trusted `Received` chain past forged headers, resolves the real connecting IP and infrastructure via DNS and [Whodis](https://github.com/masterhej/whodis), runs 10 anti-false-blame policy checks, redacts your address, and dispatches RFC 5965 ARF reports (or copies a ready dossier for web-only portals).
3. **The host shuts the spam machine down** — Once the server operator gets verifiable proof of an infected or abused machine on their network, they terminate the spammer's access.

---

## Desktop Screenshots

Native desktop interface built with C++20 and [Nuski](https://github.com/cyberfracture/nuski) for Windows, Linux, and macOS, supporting **Midnight** (dark) and **Daylight** (light) themes.

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/screenshot-01-cockpit-report.png" alt="SpamSheriff Report Cockpit (Midnight Theme)" width="100%" /><br/>
      <b>Report Cockpit (Midnight)</b> — Queue, campaign clusters, verified abuse desks, privacy toggle, and live ARF preview.
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/screenshot-10-cockpit-daylight.png" alt="SpamSheriff Report Cockpit (Daylight Theme)" width="100%" /><br/>
      <b>Report Cockpit (Daylight)</b> — Instant light/dark theme toggle from the View menu.
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/screenshot-02-hops-auth.png" alt="Received Hops and Authentication Inspector" width="100%" /><br/>
      <b>Hops &amp; Auth Inspector</b> — Trusted ingress boundary, SPF / DKIM / DMARC / ARC verdicts, and forged hop anomaly detection.
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/screenshot-05-transcript.png" alt="Redacted SMTP Delivery Transcript" width="100%" /><br/>
      <b>SMTP Delivery Transcript</b> — Full redacted TLS 1.3 STARTTLS dispatch log and RFC 3463 server responses.
    </td>
  </tr>
</table>

<details>
<summary><b>Browse all 6 additional views (Campaigns, Raw Source, Paste Drawer, and Settings)</b></summary>

<br/>

<table>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/screenshot-03-campaign.png" alt="Campaign Clustering View" width="100%" /><br/>
      <b>Campaign Clustering</b> — Groups repeat spam waves by landing domain and content similarity for fast batch reporting.
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/screenshot-04-raw-source.png" alt="Sanitized Raw RFC 5322 Source" width="100%" /><br/>
      <b>Raw Source</b> — Safe ASCII inspection of the immutable original message stored in local compressed blobs.
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/screenshot-06-paste-drawer.png" alt="Paste Raw Email Source Drawer" width="100%" /><br/>
      <b>Paste Drawer</b> — Multi-message raw RFC 5322 paste intake alongside one-click clipboard ingestion.
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/screenshot-07-settings-profiles.png" alt="Settings: SMTP and IMAP Profiles" width="100%" /><br/>
      <b>Settings: SMTP &amp; IMAP</b> — Configure STARTTLS / implicit TLS profiles, test connections, and store secrets in the local vault.
    </td>
  </tr>
  <tr>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/screenshot-08-settings-automation.png" alt="Settings: Automation and OpSec" width="100%" /><br/>
      <b>Settings: Automation &amp; OpSec</b> — Watch folders, OpSec lookup mode, and explicit Auto-Send eligibility controls.
    </td>
    <td width="50%" align="center">
      <img src="docs/assets/screenshots/screenshot-09-settings-whitelist.png" alt="Settings: Whitelist and Suppressions" width="100%" /><br/>
      <b>Settings: Whitelist &amp; Suppressions</b> — Protect trusted senders and honor operator opt-outs permanently.
    </td>
  </tr>
</table>

</details>

---

## What SpamSheriff Does

| Area | Capabilities |
| --- | --- |
| **Flexible Intake** | One-click **Paste Clipboard**, raw paste drawer, `.eml` and `.mbox` drag-and-drop / file open, directory watcher, and IMAP spam-folder pulling. |
| **Header & Auth Forensics** | Walks your calibrated trusted `Received` ingress boundary, flags forged lower hops and timestamp inversions, and verifies **SPF**, **DKIM**, **DMARC**, **ARC**, and reverse DNS. |
| **Abuse Routing & Whodis** | Runs local DNS and [Whodis](https://github.com/masterhej/whodis) RDAP / ASN / WHOIS lookups matched against the audited [164-operator abuse directory](data/abuse_routing.json) — covering origin networks, ESPs, hosting providers, registrars, and compromised hosts while filtering parking CIDRs, CDNs, and privacy proxies. |
| **10 Safety Policy Checks** | Prevents false blame by flagging spoofed victims (anti-Joe-Job), stale evidence, unverified relays, whitelisted addresses, and suppressed desks before sending. |
| **Privacy Redaction** | Choose **DKIM-Safe** (preserves cryptographically signed headers so operators can verify proof) or **Strict Privacy** (redacts your configured identities more aggressively even where signatures cover them). |
| **RFC 5965 ARF & Portals** | Dispatches compliant `multipart/report` (`feedback-report`) messages over TLS 1.2/1.3 SMTP with connection pooling, rate limits, and one-click resume after quota pauses — or uses **Copy Dossier** + **Open Portal** for web-only desks. |
| **Campaign Grouping** | Automatically clusters related spam waves together so you can inspect and report an entire run at once. |
| **100% Local & Private** | Native C++20 desktop app + headless CLI (`spamsheriff-cli`) for Windows, Linux, and macOS with local SQLite state and cache, immutable compressed message blobs, and an encrypted local credential vault — zero cloud backend or telemetry. |

---

## Prebuilt Releases

Download packages and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/masterhej/spamsheriff/releases/latest):

| Platform | Package | Notes |
| --- | --- | --- |
| **Windows (x64)** | [spamsheriff-0.2.0-windows-amd64-setup.exe](https://github.com/masterhej/spamsheriff/releases/download/v0.2.0/spamsheriff-0.2.0-windows-amd64-setup.exe) | Per-user NSIS installer (`%LOCALAPPDATA%\Programs\SpamSheriff`) |
| **Windows (x64 Portable)** | [spamsheriff-0.2.0-windows-amd64-portable.zip](https://github.com/masterhej/spamsheriff/releases/download/v0.2.0/spamsheriff-0.2.0-windows-amd64-portable.zip) | Self-contained folder (`spamsheriff.exe`, `spamsheriff-cli.exe`, `whodis-gui-engine.exe`, `data/`, DLLs) |
| **macOS (Apple Silicon)** | [spamsheriff-0.2.0-macos-arm64.dmg](https://github.com/masterhej/spamsheriff/releases/download/v0.2.0/spamsheriff-0.2.0-macos-arm64.dmg) | Universal-ready `SpamSheriff.app` bundle (arm64, bundled Frameworks, ad-hoc signed) |
| **Linux (x86-64 AppImage)** | [spamsheriff-0.2.0-x86_64.AppImage](https://github.com/masterhej/spamsheriff/releases/download/v0.2.0/spamsheriff-0.2.0-x86_64.AppImage) (+ `.zsync`) | Portable AppImage built on Ubuntu 24.04 (`glibc 2.39`), X11 & Wayland |
| **Arch / Artix Linux (x86-64)** | [spamsheriff-0.2.0-1-x86_64.pkg.tar.zst](https://github.com/masterhej/spamsheriff/releases/download/v0.2.0/spamsheriff-0.2.0-1-x86_64.pkg.tar.zst) | Install with `sudo pacman -U spamsheriff-0.2.0-1-x86_64.pkg.tar.zst` |
| **Linux (x86-64 Tarball)** | [spamsheriff-0.2.0-linux-x86_64.tar.gz](https://github.com/masterhej/spamsheriff/releases/download/v0.2.0/spamsheriff-0.2.0-linux-x86_64.tar.gz) | Portable archive (`spamsheriff`, `spamsheriff-cli`, `whodis-gui-engine`, `data/`) |
| **Checksums** | [SHA256SUMS.txt](https://github.com/masterhej/spamsheriff/releases/download/v0.2.0/SHA256SUMS.txt) | Verify downloads before running (`sha256sum --check --ignore-missing SHA256SUMS.txt`) |

> **Unsigned desktop builds:** Desktop binaries are intentionally unsigned (macOS `.app` uses ad-hoc signing). On macOS, open via Right-Click → **Open** (or remove quarantine with `xattr -dr com.apple.quarantine /Applications/SpamSheriff.app`); on Windows, click **More info → Run anyway** if SmartScreen prompts.

---

## Getting Started

### Desktop App

```bash
./build/release/bin/spamsheriff
```

1. Open **Settings** and add your email addresses and inbound mail servers under **Mailhosts & IDs** for accurate boundary detection and redaction.
2. Add and verify your SMTP profile under **SMTP / IMAP**.
3. Click **Paste Clipboard**, press **Ctrl+Shift+V** to paste raw email source, or press **Ctrl+O** to open `.eml` / `.mbox` files.
4. Review the selected abuse desks and ARF draft in the **Report** tab, then click **Send Reports** (or **Copy Dossier** / **Open Portal** for web-only operators).

### Headless Command Line (`spamsheriff-cli`)

Analyze a message and export eligible RFC 5965 ARF drafts without sending email. This example uses an isolated state directory so existing messages stay separate:

```bash
workdir=$(mktemp -d)
./build/release/bin/spamsheriff-cli --data-dir "$workdir/state" \
  --analyze ./message.eml --dry-run --json --arf-out "$workdir/drafts"
```

You can pass a single `.eml`, an `.mbox`, or a directory to `--analyze`. A dry run still performs lookups and saves results. Run `spamsheriff-cli --help` for the full option set, including `--calibrate-mailhosts`, `--watch`, `--imap-pull`, `--send`, and `--resume`.

---

## Build and Test

SpamSheriff is a standard CMake + C++20 project using the cross-platform [Nuski](https://github.com/cyberfracture/nuski) UI framework, with native presets and packaging scripts for **Windows, Linux, and macOS**.

### Prerequisites

- **C++20 compiler:** GCC 13+ / Clang 17+ (Linux), Apple Clang / Xcode 15+ (macOS 14+), or MSVC 2022 17.10+ (Windows)
- **CMake 3.24+** and **Ninja**
- **Libraries:** `sqlite3`, `c-ares` (>= 1.34, or automatic `SPAMSHERIFF_FETCH_CARES=ON` static fallback), `libcurl`, `openssl` 3+, `libidn2`, `zlib`, and `iconv` (auto-managed via `vcpkg.json` on Windows, Homebrew on macOS, or system packages on Linux)
- **Python 3.9+** (test mocks and NSIS manifest generation)
- **[Nuski](https://github.com/cyberfracture/nuski)** (`v0.2.2` fetched automatically via CMake `FetchContent`, or point `NUSKI_DIR` to a local checkout)
- **Optional:** **[Whodis](https://github.com/masterhej/whodis)** checkout (`WHODIS_DIR`, containing `v2/go.mod`) + Go toolchain (or `-DSPAMSHERIFF_PREBUILT_WHODIS_ENGINE=...`) to bundle `whodis-gui-engine`

The `v0.2.0` packages are built against [Nuski `v0.2.2` (`464c14f`)](https://github.com/cyberfracture/nuski/tree/464c14f364ba2ee731b2aba1abafa8856de6d8ae) and [Whodis `v2.7.0` (`41ac4a2`)](https://github.com/masterhej/whodis/tree/41ac4a27ce92e942e77542b1644ea315a92b9861).

### Compile & Run Tests

```bash
# Linux / macOS (uses FetchContent for Nuski v0.2.2 automatically if NUSKI_DIR is unset)
cmake --preset release
cmake --build --preset release --parallel
ctest --preset release --output-on-failure
```

On Windows (x64 MSVC developer shell with `VCPKG_ROOT` set):

```powershell
.\scripts\package-windows.ps1 -Version 0.2.0 -Arch amd64 -OutputDir dist -CacheDir "$env:LOCALAPPDATA\spamsheriff-cache" -TestInstaller
```

This builds `spamsheriff` (desktop + CLI) and `spamsheriff-cli` (headless CLI without GUI dependencies). Packaging scripts are provided under `scripts/`: `package-linux.sh` (AppImage + `.zsync` + portable `.tar.gz`), `package-arch.sh` (`.pkg.tar.zst`), `package-macos.sh` (`.app` + `.dmg`), and `package-windows.ps1` (`_setup.exe` + `_portable.zip`).

---

## Configuration and Upgrades

Default per-user state directories (storing SQLite databases, compressed message blobs, and encrypted vault keys):

- **Linux:** `$XDG_DATA_HOME/spamsheriff` (defaults to `~/.local/share/spamsheriff`)
- **macOS:** `~/Library/Application Support/SpamSheriff`
- **Windows:** `%LOCALAPPDATA%\SpamSheriff`

Passing `--data-dir` overrides both `SPAMSHERIFF_STATE_DIR` and the platform default.

| Environment Variable | Purpose |
| --- | --- |
| `SPAMSHERIFF_STATE_DIR` | Override the directory used for persistent state, blobs, and cache files. |
| `SPAMSHERIFF_DATA_DIR` | Search here first for static tables in [data/](data/), including the public suffix list and [abuse_routing.json](data/abuse_routing.json). |
| `SPAMSHERIFF_WHODIS_ENGINE` | Point to a specific `whodis-gui-engine` executable (detected beside the binary by default). |
| `SPAMSHERIFF_DNS_SERVERS` | Override the system resolver with a comma-separated list of DNS servers. |

**Upgrading from v0.1.0:** Close the previous app and back up its entire state directory. To carry over profiles and history, point `SPAMSHERIFF_STATE_DIR` at that directory or move it intact to `~/.local/share/spamsheriff` before first launch. Keep `vault.key` alongside `state.db` — SpamSheriff reads v1 credentials automatically and writes newly saved secrets in vault v2. Update any scripts or launchers to use `spamsheriff`, `spamsheriff-cli`, and `SPAMSHERIFF_*` environment variables.

---

## License

Copyright (C) 2026 Master Hej (`masterhej`)

SpamSheriff is free software licensed under the [GNU Affero General Public License, version 3](LICENSE) (`AGPL-3.0-only`).
