# SpamSheriff

SpamSheriff is a native C++20 desktop app and command-line tool for investigating spam and reporting it to the operators responsible. Give it a raw email message to trace the delivery path, check sender authentication, and review the evidence for each proposed abuse report.

Messages are parsed and stored locally. Analysis can make DNS and [Whodis](https://github.com/masterhej/whodis) lookups for domains and IP addresses. Reports go through your own SMTP account or the operator's web portal.

## What you can do

- **Collect messages.** Paste raw email, open or drop `.eml` and `.mbox` files, watch a directory, or pull from IMAP. SpamSheriff groups related messages into campaigns.
- **Trace a message.** Walk the trusted `Received` chain and inspect SPF, DKIM, DMARC, ARC, and reverse DNS results.
- **Review recipients.** Match networks, hosts, registrars, email services, and SaaS providers against the [abuse directory](data/abuse_routing.json). Ten policy checks flag cases such as spoofed senders and stale evidence for review.
- **Redact and report.** Preview an RFC 5965 Abuse Reporting Format (ARF) draft for each recipient. DKIM-Safe preserves signed content, which can include personal information. Strict Privacy redacts configured identities more broadly and can invalidate signatures.
- **Manage the queue.** Send approved reports individually or in batches, resume after a quota limit, ignore messages, or whitelist senders. For web-only desks, use **Copy Dossier** and **Open Portal**.

## Linux x86-64 release

Download the archive and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/masterhej/spamsheriff/releases/latest). Run these commands in the download directory.

```bash
sha256sum --check SHA256SUMS.txt
tar -xzf spamsheriff-0.1.1-linux-x86_64.tar.gz
cd spamsheriff-0.1.1-linux-x86_64
./bin/spamsheriff-cli --version
./bin/spamsheriff
```

Keep `bin/` and `share/` together. The bundle includes the Whodis helper and lookup tables. It uses system libraries, including OpenSSL 4. If your distribution uses different library versions, build from source.

## Build and test on Linux

Install a C++20 compiler (GCC 13+ or Clang 17+), CMake 3.24+, Ninja, `pkg-config`, and development packages for `sqlite3`, `libcares`, `libcurl`, `openssl`, `libidn2`, and `zlib`. The tests use Python 3 for the mock Whodis engine.

Set `NUSKI_DIR` to the root of a [Nuski](https://github.com/cyberfracture/nuski) checkout. To build `whodis-gui-engine` alongside SpamSheriff, also set `WHODIS_DIR` to the checkout containing `v2/go.mod` and install the Go version specified in that file. You can omit `WHODIS_DIR` and supply a prebuilt helper at runtime.

The v0.1.1 Linux package uses [Nuski at 64dff75](https://github.com/cyberfracture/nuski/tree/64dff750aa1cbb823f0f6cfb69da914afec91b78) and [Whodis at d9363da](https://github.com/masterhej/whodis/tree/d9363da3190a6fc4bec437f89bb0eb677b774377).

```bash
export NUSKI_DIR=/path/to/nuski
export WHODIS_DIR=/path/to/whodis  # optional

cmake --preset release
cmake --build --preset release --parallel
ctest --preset release --output-on-failure
```

The build produces `build/release/bin/spamsheriff` (desktop and CLI) and `build/release/bin/spamsheriff-cli` (headless, without GUI dependencies). Both accept the same CLI options. The `debug` and `sanitize` presets are also available.

To stage a relocatable installation without embedding paths to the build machine, use a separate build directory.

```bash
cmake --preset release -B build/package -DSPAMSHERIFF_DEV_PATHS=OFF -DBUILD_TESTING=OFF
cmake --build build/package --parallel
cmake --install build/package --prefix "$PWD/dist/spamsheriff"
```

## Getting started

### Desktop

```bash
./build/release/bin/spamsheriff
```

Press **Ctrl+Shift+V** to paste a raw message or **Ctrl+O** to open files. In **Settings**, add your addresses under **Mailhosts & IDs** for redaction. Configure and test an SMTP profile under **SMTP / IMAP** before sending. Review the selected desks and evidence in the **Report** tab.

### Command line

Analyze a message and export eligible drafts without sending email. This example uses a separate state directory so existing messages stay out of the results.

```bash
workdir=$(mktemp -d)
./build/release/bin/spamsheriff-cli --data-dir "$workdir/state" \
  --analyze ./message.eml --dry-run --json --arf-out "$workdir/drafts"
```

You can pass a directory or an `.mbox` file to `--analyze`. A dry run still performs lookups and saves results. Use `--help` for the full list of options, including `--calibrate-mailhosts`, `--watch`, `--imap-pull`, `--send`, and `--resume`.

## Configuration and upgrades

SpamSheriff stores its databases, message blobs, and credential key in `$XDG_DATA_HOME/spamsheriff` or, by default, `~/.local/share/spamsheriff`. The `--data-dir` option takes precedence over the state directory environment variable.

| Environment variable | Purpose |
| --- | --- |
| `SPAMSHERIFF_STATE_DIR` | Use a specific directory for persistent state and cache files. |
| `SPAMSHERIFF_DATA_DIR` | Look here first for the static files in [data/](data/), including the public suffix list and abuse directory. |
| `SPAMSHERIFF_WHODIS_ENGINE` | Select a `whodis-gui-engine` executable. The default build places it beside the app when enabled. |
| `SPAMSHERIFF_DNS_SERVERS` | Override the system resolver with a comma-separated list of DNS servers. |

**Upgrading an existing installation.** Close the previous app and back up its entire state directory. To reuse your profiles and history, point `SPAMSHERIFF_STATE_DIR` at that directory or move it intact to the new default location before first launch. Keep `vault.key` with `state.db`. SpamSheriff can read the previous credential format and writes new credentials in version 2. Update launchers and scripts to use the new executable names and `SPAMSHERIFF_*` variables.

## License

Copyright (C) 2026 Master Hej (`masterhej`)

SpamSheriff is free software under the [GNU Affero General Public License, version 3](LICENSE) (`AGPL-3.0-only`).
