# SpamSheriff Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans, superpowers:subagent-driven-development, or superpowers:agent-teams-development to implement this plan. Ask the user which approach they prefer.

**Goal:** Build SpamSheriff, a blazing-fast native C++20 desktop application and same-binary CLI performing deep local email forensics, multi-layer spam infrastructure attribution (`c-ares` + Whodis v2), RFC 5965 ARF composition with DKIM-safe / MIME-aware strict privacy munging, cross-batch campaign clustering, and multi-process crash-safe batched SMTP/IMAP execution inside a GPU-accelerated Nuski UI.

**Architecture:** Two C++20 executables (`spamsheriff` and the headless `spamsheriff-cli` target) structured as an **acyclic DAG** of modular CMake fragments (`core -> store -> {parser, net} -> forensics -> dispatch -> cli -> ui`) across four strict ownership planes: Plane 1 Nuski GPU UI (`<= 30 Hz` lightweight row snapshots, zero blocking I/O), Plane 2 dedicated `poll()`/`epoll` NetIO Reactor driving non-blocking Phase B async DNS (`c-ares`), persistent `whodis-gui-engine` JSON-RPC v5 pipes, opt-in SSRF-pinned `libcurl` `CURLM`, non-blocking OpenSSL SMTP/IMAP, and Linux `inotify` `DirectoryWatcher`, Plane 3A pure-CPU bounded `nuski::ThreadPool` running Phase A (parse/extract/pre-hash) & Phase C (OpenSSL EVP verify/policy/cluster/ARF) without ever blocking on network I/O, and Plane 3B split SQLite WAL lanes (`cache.db` `NORMAL` + `state.db` `FULL` + `dispatch.lock` `flock`).

**Tech Stack:** C++20, CMake 3.24 + Ninja, Nuski (`Nuski::core`, `gfx`, `window`, `gpu`, `ui`, `agent`), Whodis v2 (`whodis-gui-engine` optional Go build + non-blocking `whodis` CLI fallback), `c-ares`, `OpenSSL` (`libssl`, `libcrypto`), `libcurl`, `SQLite3` (`>= 3.35.0`, `>= 3.51.3` recommended), `libidn2`, `zlib`, CTest, ASan/UBSan + libFuzzer harnesses.

**Companion Design Spec:** See [2026-12-18-spamsheriff-design.md](2026-12-18-spamsheriff-design.md) for all invariants, protocol rules, and budgets.

---

## Acyclic Build DAG & Parallel Slice Schedule

```text
  S0 (core + store + data schemas + stub main.cpp)
        /                               \
       v  [PARALLEL]                     v  [PARALLEL]
  S1 (parser + clusterer)          S3 (NetReactor + c-ares + CIDR trie + Whodis RPC v5)
        \                               /
         \------> S2 (forensics) <-----/
                       |
                       v
                  S4 (dispatch: ARF + dual munger + pooled SMTP/IMAP + SSRF unroller)
                       |
                       v
                  S5 (cli: EngineFacade + DirectoryWatcher + CLI + 500-storm benchmark)
                       |
                       v
                  S6 (ui: Nuski 3-pane cockpit + settings/canary + nuski_agent audits)
```

---

### Task 1 (Slice S0): Build Skeleton, Shared Core Interfaces/DTOs, PSL, Vault, Atomic BlobStore & Split SQLite WAL Store

**Files:**
- Create: `CMakeLists.txt`, `CMakePresets.json`, `.gitignore`, `src/main.cpp` (minimal compiling stub)
- Create: `data/esp_signatures.json`, `data/saas_patterns.json`, `data/abuse_routing.json`, `data/benign_domains.txt`, `data/public_suffix_list.dat`
- Create: `src/core/core.cmake`, `src/core/types.h`, `src/core/interfaces.h`, `src/core/paths.h`, `src/core/paths.cpp`, `src/core/sanitize.h`, `src/core/sanitize.cpp`, `src/core/psl.h`, `src/core/psl.cpp`, `src/core/vault.h`, `src/core/vault.cpp`
- Create: `src/store/store.cmake`, `src/store/schema.h`, `src/store/db.h`, `src/store/db.cpp`, `src/store/blob_store.h`, `src/store/blob_store.cpp`
- Test: `tests/test_store.cpp`

**Step 1: Write `CMakeLists.txt`, `CMakePresets.json`, `data/*`, and minimal `src/main.cpp`**

- Accept `-DNUSKI_DIR` and `-DWHODIS_DIR` CMake cache variables (never hardcoding personal home paths in tracked files).
- Include Nuski via `add_subdirectory("${NUSKI_DIR}" "${CMAKE_BINARY_DIR}/nuski" EXCLUDE_FROM_ALL)` with `NUSKI_BUILD_TESTS=OFF` and `NUSKI_BUILD_GALLERY=OFF`.
- Locate `sqlite3`, `libcares`, `libcurl`, `openssl`, `libidn2`, `zlib` via `PkgConfig`.
- Optionally build `whodis-gui-engine` into `${CMAKE_BINARY_DIR}/bin/whodis-gui-engine` when `WHODIS_DIR` is set and `go` is found (gracefully skipped when Go is absent for mock-only CI).
- Define `spamsheriff_core` (zero UI deps), `spamsheriff` (GUI + CLI single binary; stub `src/main.cpp` compiles immediately in S0), and `spamsheriff-cli` linking only `spamsheriff_core`.
- Verify Nuski symbol/API compatibility (`ThreadPool`, `SerialLane`, `EventLoop`, `JsonValue`, `TableView`, `TreeView`, `TextEdit`, `Widget::onFileDrop`) and Whodis protocol v5 field contracts during S0 configure/compile.

**Step 2: Write failing unit tests in `tests/test_store.cpp`**

Cover:
- `sanitizeUtf8()` replaces invalid Latin-1 / truncated UTF-8 with `U+FFFD` so `nuski::core::JsonValue::serialize()` never throws.
- `canonicalizeDomain()` converts Unicode domains to ASCII Punycode (`libidn2`) and flags mixed-script homoglyphs; `PslLookup` resolves exact `eTLD+1` (`a.b.example.co.uk` -> `example.co.uk`) and composite canary detector catches numeric IDs (`1234567890.evil.tld`), hex/base32 runs `>= 8` chars, UUIDs, high-entropy labels (`len >= 12, H > 3.3`), multi-label split tokens, and `user_identities` hashes.
- `SecretVault` encrypts/decrypts credentials with OpenSSL AES-256-GCM + AAD `(profile_id, field_name)` + `EVP_PBE_scrypt` (passphrase mode) or `0600` keyfile, rejects tampered AAD/tag, and wipes buffers with `OPENSSL_cleanse`.
- `BlobStore` enforces `0700` dir / `0600` file permissions, performs atomic temp+`fsync`+`rename` writes, zlib-compresses content-addressed blobs, and bounds RAM LRU to 16 MiB.
- `Store` opens **`cache.db`** (`WAL`, `synchronous=NORMAL`) and **`state.db`** (`WAL`, `synchronous=FULL`, `foreign_keys=ON`) separately with zero runtime PRAGMA toggling; enforces `cidr_cache` `PRIMARY KEY(prefix_bytes, prefix_len)` + `CHECK(length(prefix_bytes) IN (4, 16))`; enforces `imap_cursors(profile_id, folder_name)`; enforces `outbox_dispatches` partial unique index on `dedup_key` across concurrent `BEGIN IMMEDIATE` claims; acquires `dispatch.lock` `flock` and transitions orphaned `SENDING` rows to `DELIVERY_UNKNOWN` on startup recovery.
- `resolveAssetPath()` resolves `SPAMSHERIFF_DATA_DIR` -> `<exe_dir>` -> `<exe_dir>/../share/spamsheriff` -> dev fallback cleanly.

**Step 3: Run test to verify failure**

Run: `cmake --preset sanitize -DNUSKI_DIR=<nuski-path> -DWHODIS_DIR=<whodis-path> && cmake --build --preset sanitize --target test_store && ctest --preset sanitize -R test_store --output-on-failure`
Expected: FAIL.

**Step 4: Implement `src/core/*`, `src/store/*`, and `src/main.cpp` stub**

- Lift ALL shared DTOs & abstract interfaces (`IDnsResolver`, `IWhodisClient`, `IPslLookup`, `IEvidenceEnricher`, `IAbuseChannel`, `ISmtpAuth`, `ParsedMessage`, `HeaderSpan`, `DnsRecord`, `DnsblStatus`, `WhodisResult`, `CampaignSummary`) into `src/core/` so downstream modules form a strict DAG.
- Install process-wide `SIG_IGN` for `SIGPIPE` in a shared runtime init helper.

**Step 5: Run tests under ASan + UBSan and commit**

Run: `cmake --build --preset sanitize --target test_store spamsheriff && ctest --preset sanitize -R test_store --output-on-failure`
Expected: PASS (0 leaks, 0 sanitizer errors).

```bash
git add CMakeLists.txt CMakePresets.json .gitignore data/ src/core src/store src/main.cpp tests/test_store.cpp
git commit -m "feat(core,store): add acyclic CMake build, core DTOs/interfaces, PSL, AES-GCM vault, atomic BlobStore, and split WAL store"
```

---

### Task 2 (Slice S1 — Parallelizable with S3): Hardened RFC 5322/MIME/HTML/PDF Parser, URL De-Obfuscator, ESP/SaaS Rules & Campaign Clusterer

**Files:**
- Create: `src/parser/parser.cmake`, `src/parser/ingest_splitter.h`, `src/parser/ingest_splitter.cpp`, `src/parser/mime_parser.h`, `src/parser/mime_parser.cpp`, `src/parser/url_extract.h`, `src/parser/url_extract.cpp`, `src/parser/pdf_links.h`, `src/parser/pdf_links.cpp`, `src/parser/esp_rules.h`, `src/parser/esp_rules.cpp`, `src/parser/cluster.h`, `src/parser/cluster.cpp`
- Test: `tests/test_parser_adversarial.cpp`, `tests/fixtures/adversarial/`

**Step 1: Write failing adversarial & functional tests in `tests/test_parser_adversarial.cpp`**

Cover:
- Streaming `.mbox` splitter splits strictly on RFC 4155 `^From <addr> <ctime>` without destructive `>From ` unescaping prior to DKIM and without loading full `.mbox` into RAM; multi-paste splitter separates concatenated messages.
- Zero-copy `MimeParser` preserves raw header byte spans, folding, duplicates, CRLF, and decodes QP/base64/RFC 2047 into a per-message `std::pmr::monotonic_buffer_resource`; flags duplicate/multi-mailbox `From:` headers.
- Hard caps enforced cleanly: 25 MiB raw, 256 KiB header block, 1,000 headers, 100 `Received`, MIME depth 16, 256 parts, 16 MiB decoded cap (20:1 ratio), malformed boundaries, NUL bytes, invalid UTF-8.
- URL & payload extractor unmasks: HTML entities, zero-width/control chars, `<base href>`, `<meta refresh>`, `<form action>`, recursive static `data:text/html;base64,` HTML smuggling (depth <= 3, <= 256 KiB), `text/calendar` (`.ics`), `image/svg+xml`, HTML attachments (`Content-Disposition: attachment`), `List-Unsubscribe`, `https://paypal.com@evil.tld/`, integer/hex/octal IPs, static open-redirectors (`safelinks`, `urldefense`, `google.com/url?q=`), IDN Punycode, and `data/benign_domains.txt` exclusions.
- `PdfLinkExtractor` extracts `/URI (...)`, `/URI <hex>`, and FlateDecode + `/ObjStm` compressed streams while cleanly rejecting a 1000:1 compression bomb.
- `EspRuleEngine` parses `data/esp_signatures.json` & `data/saas_patterns.json` to extract SendGrid, SES, Mailgun, M365, Workspace, PHP compromise markers, and SaaS bucket/form/shortlink IDs.
- `CampaignClusterer` computes 64-bit Charikar SimHash (`4 x 16-bit` LSH bands) + HTML DOM tag-skeleton hash + Union-Find over strong & corroborated weak keys, maintains `canonical_cluster_id` merge-forwarding pointers, and refuses to merge unrelated mail merely sharing SendGrid, Cloudflare, or a `/24`.

**Step 2: Run test to verify failure**

Run: `cmake --build --preset sanitize --target test_parser_adversarial && ctest --preset sanitize -R test_parser_adversarial --output-on-failure`
Expected: FAIL.

**Step 3: Implement `src/parser/*`**

- Linear-time handwritten scanners (zero catastrophic-backtracking regexes on untrusted payloads).
- Optional libFuzzer harness (`tests/fuzz_parsers.cpp`) gated by `-DSPAMSHERIFF_BUILD_FUZZERS=ON`.

**Step 4: Run tests under ASan + UBSan and commit**

Run: `cmake --build --preset sanitize --target test_parser_adversarial && ctest --preset sanitize -R test_parser_adversarial --output-on-failure`
Expected: PASS.

```bash
git add src/parser tests/test_parser_adversarial.cpp tests/fixtures/adversarial
git commit -m "feat(parser): add hardened MIME/HTML/PDF/ICS/SVG parser, URL de-obfuscator, ESP/SaaS rules, and campaign clusterer"
```

---

### Task 3 (Slice S3 — Parallelizable with S1): Plane 2 NetIO Reactor, `c-ares` Async DNS, RIR LPM CIDR Trie & Non-Blocking Whodis RPC v5 Client

**Files:**
- Create: `src/net/net.cmake`, `src/net/reactor.h`, `src/net/reactor.cpp`, `src/net/dns_ares.h`, `src/net/dns_ares.cpp`, `src/net/cidr_trie.h`, `src/net/cidr_trie.cpp`, `src/net/whodis_client.h`, `src/net/whodis_client.cpp`
- Create: `tests/mocks/mock_whodis_engine.py`
- Test: `tests/test_net_whodis.cpp`

**Step 1: Write failing tests in `tests/test_net_whodis.cpp`**

Cover:
- `NetReactor` runs its own dedicated `poll()` thread (zero watches on Nuski's `EventLoop`), opens wakeup/pipes with `O_CLOEXEC`, safely handles deferred/re-entrant watch mutations during callbacks, and shuts down with zero leaked FDs or orphaned threads.
- `CidrTrie` performs IPv4 & IPv6 Longest-Prefix-Match with zero-masked host bits; caches exact CIDR for `ASSIGNED` RIR blocks and clamps parent `ALLOCATED`/LIR/RWhois-referred aggregates to max `/24` IPv4 / `/48` IPv6 so snowshoe bursts coalesce without cross-customer SWIP misattribution (Team Cymru BGP prefixes are NEVER inserted into `CidrTrie`).
- `DnsAresClient` configures `ARES_FLAG_EDNS` (`>= 1232`/4096 + TCP fallback) and `ARES_FLAG_NOSEARCH` (`ndots=0`); decodes Spamhaus `127.255.255.x` and URIBL `127.0.0.1` strictly as `DnsblStatus::RefusedError` (NEVER `Listed`); parses Team Cymru BGP ASN TXT; detects RFC 7505 Null MX (`0 .`); suppresses composite canary subdomains in `Passive` mode.
- `WhodisClient` against `mock_whodis_engine.py`:
  - Completes protocol v5 `hello` within 15 s; handles `POLLOUT` backpressure on stdin, 1-byte fragmented NDJSON frames up to `>= 16 MiB`, out-of-order response IDs, oversized frame rejection, and separate `stderr` draining.
  - Chunks 200 targets into `<= 64`-target micro-batches and caps background concurrent runs at `4`.
  - Rejects `diagnose`/`investigate` unless `OpSecMode == Active`.
  - Cancels in-flight runs via JSON-RPC `cancel` with generation checks; survives mid-request child crash (auto-restarts once, reaps via `SIGTERM`/`SIGKILL`/`waitpid`, then falls back to **non-blocking** `posix_spawn` pipe `whodis` CLI rejecting leading-`-` targets and passing `--`).
  - Extracts abuse contacts from structured `entities` (`roles` containing `"abuse"`) and `raw_sources` regex fallback.

**Step 2: Run test to verify failure**

Run: `cmake --build --preset sanitize --target test_net_whodis && ctest --preset sanitize -R test_net_whodis --output-on-failure`
Expected: FAIL.

**Step 3: Implement `src/net/*`**

- Implement `NetReactor`, `CidrTrie`, `DnsAresClient` (implementing `core::IDnsResolver` with non-blocking callback state machines for multi-step SPF/DMARC/FCrDNS), and `WhodisClient` (implementing `core::IWhodisClient`).

**Step 4: Run tests under ASan + UBSan and commit**

Run: `cmake --build --preset sanitize --target test_net_whodis && ctest --preset sanitize -R test_net_whodis --output-on-failure`
Expected: PASS.

```bash
git add src/net tests/mocks/mock_whodis_engine.py tests/test_net_whodis.cpp
git commit -m "feat(net): add NetIO reactor, c-ares async DNS, RIR LPM CIDR trie, and non-blocking Whodis JSON-RPC v5 client"
```

---

### Task 4 (Slice S2): 3-Phase Crypto Auth Verifier (DKIM/ARC/SPF/DMARC), Trust-Boundary Solver & 10-Point Anti-Joe-Job Safety Gate

**Files:**
- Create: `src/forensics/forensics.cmake`, `src/forensics/received_chain.h`, `src/forensics/received_chain.cpp`, `src/forensics/dkim_arc.h`, `src/forensics/dkim_arc.cpp`, `src/forensics/spf_dmarc.h`, `src/forensics/spf_dmarc.cpp`, `src/forensics/target_policy.h`, `src/forensics/target_policy.cpp`
- Create: `tests/mocks/mock_dns.h`, `tests/fixtures/corpus/` (40+ annotated ground-truth email fixtures)
- Test: `tests/test_forensics_corpus.cpp`

**Step 1: Write failing 40-case ground-truth & property tests in `tests/test_forensics_corpus.cpp`**

Cover using deterministic async `MockDnsResolver`:
- **Trust-boundary walk (top-down):**
  - Gmail (including `by <ipv6>` without `from`), Fastmail, Postfix, Exim, M365, and internal `10/8` AV-scanner hop fixtures extract exact Injection IP + Queue-ID + UTC `Arrival-Date`.
  - **Property test:** injecting arbitrary forged `Received:` and fake `Authentication-Results:` below the trusted ingress NEVER alters Injection IP or generates targets from forged hops.
  - Non-ARC forwarders (`SRS0=`/`SRS1=`, `X-Forwarded-To`, `Resent-*`, `List-Id`) emit `FORWARDER_DETECTED_HOLD`.
  - Auto-Calibrate helper derives `TrustedMailhosts` from `>= 5` sample good emails at `>= 95%` consensus.
- **Full RFC Crypto Auth (Phase A pre-hash -> Phase B async DNS -> Phase C EVP verify):**
  - RSA-2048-SHA256 & Ed25519-SHA256 DKIM pass (`simple` empty body `\r\n`, `relaxed` empty body `""`, bottom-up duplicate `h=` selection); 1-byte tamper fails; `x=` validated against trusted ingress `Arrival-Date`; `from` required in `h=` for DMARC; `l=` truncation flags `DKIM_BODY_LENGTH_TAMPERED`; `rsa-sha1`, revoked empty `p=`, `t=y`, and `> 4096`-bit RSA keys rejected from Class B.
  - Full RFC 8617 §5 ARC verification: validates contiguous `1..N` sets, `cv=none` at `i=1`, `cv=pass` for `i>1`, rejects `AS` with `h=`, verifies `AMS(i=N)` body+header signature, and elevates ARC ONLY when sealing `d=` is in `mailhosts(kind='trusted_forwarder')` (attacker-minted valid `i=1` ARC chain is rejected!).
  - SPF enforces 10-lookup, 2-void-lookup, 10-`mx`/`ptr`-sub-lookup, null-`Return-Path` HELO eval, multi-`v=spf1` `PERMERROR`, AND in `Passive` mode refuses `exists:`, `exp=`, and `%{l}`/`%{s}` macros (`spf=skipped_canary_risk`).
  - DMARC implements RFC 9989 DNS Tree Walk (8-step / 7-label truncation, `psd=y`/`psd=n` stopping rules, skipping canary leaves in `Passive` mode, rejecting duplicate/multi-mailbox `From:`).
- **10-Point Eligibility Gate (Release Invariant: 0 false positives across 40+ cases):**
  - Gate 6 exempts curated ESP/ISP/SaaS/Registrar entities (`abuse@sendgrid.com`, `abuse@google.com`) from self-cluster blocking while holding self-hosted listwash desks (`LISTWASH_SELF_HOSTED_HOLD`).
  - Gate 7 blocks spoofed `From: paypal.com` (`SPOOFED_VICTIM`) while STILL allowing SPF-verified `Return-Path: b@evil-mailer.xyz`!
  - Gate 2 holds messages with `Arrival-Date > 48 h` (`STALE_EVIDENCE_HOLD`); Gate 1 holds uncurated IMAP `Junk`/`Spam` pulls; Gate 4 routes `COMPROMISED_HOST` to host/ESP remediation (never registrar suspension).
  - Auto-Send stays hard-locked OFF when `mailhosts` is empty or `canary_verified_at == 0`.

**Step 2: Run test to verify failure**

Run: `cmake --build --preset sanitize --target test_forensics_corpus && ctest --preset sanitize -R test_forensics_corpus --output-on-failure`
Expected: FAIL.

**Step 3: Implement `src/forensics/*`**

- Implement Phase A/B/C split (`PreHashAuth`, `AsyncAuthStateMachine`, `VerifyAuthCrypto`), `ReceivedChainWalker`, and `TargetPolicyEngine`.

**Step 4: Run tests under ASan + UBSan and commit**

Run: `cmake --build --preset sanitize --target test_forensics_corpus && ctest --preset sanitize -R test_forensics_corpus --output-on-failure`
Expected: PASS (40+/40+ corpus cases, 0 false positives).

```bash
git add src/forensics tests/mocks/mock_dns.h tests/fixtures/corpus tests/test_forensics_corpus.cpp
git commit -m "feat(forensics): add 3-phase OpenSSL DKIM/ARC/SPF/DMARC verifier, trust-boundary walker, and 10-point safety gate"
```

---

### Task 5 (Slice S4): RFC 5965 ARF Builder, MIME-Aware Dual Munger, Pooled OpenSSL SMTP/IMAP & Global-Unicast SSRF Unroller

**Files:**
- Create: `src/dispatch/dispatch.cmake`, `src/dispatch/unroller.h`, `src/dispatch/unroller.cpp`, `src/dispatch/imap_client.h`, `src/dispatch/imap_client.cpp`, `src/dispatch/arf_builder.h`, `src/dispatch/arf_builder.cpp`, `src/dispatch/smtp_pool.h`, `src/dispatch/smtp_pool.cpp`
- Create: `tests/mocks/loopback_servers.h`, `tests/mocks/loopback_servers.cpp` (TLS 1.2+/1.3 & STARTTLS loopback SMTP, IMAP, and HTTP redirect test servers)
- Test: `tests/test_dispatch_loopback.cpp`

**Step 1: Write failing loopback integration & golden tests in `tests/test_dispatch_loopback.cpp`**

Cover:
- **RFC 5965 ARF Builder & Dual-Mode Munger:**
  - Produces valid `multipart/report; report-type=feedback-report` with `Auto-Submitted: auto-generated`, non-colliding random boundary, bare LF/CR normalized to CRLF, zero NUL bytes, and RFC 5321 dot-stuffing blocking `\r\n.\r\n` SMTP smuggling.
  - `DKIM-Safe Munge`: computes union of `h=` across all valid DKIM/ARC signatures, scrubs ALL unsigned PII-bearing headers (`Delivered-To`, `X-Original-To`, `Envelope-To`, `X-Forwarded-To`, `Received ... for`, unsigned `To:`/`Cc:`/`List-Unsubscribe:`/`Authentication-Results:`) + ARF `Original-Rcpt-To`, keeps Part 3 byte-exact so `DkimVerifier` still PASSES, and auto-falls back to `text/rfc822-headers` (never silently folding!) if Part 3 has `> 998`-char lines, NULs, or 8-bit octets on a 7-bit-only relay.
  - `Strict Privacy Munge`: auto-selected when no valid DKIM exists; decodes `base64` and `quoted-printable` `text/*`/`text/html` MIME parts, scrubs raw + URL-encoded + HTML-entity + base64 + MD5/SHA1/SHA256 forms of `user_identities`/VERP/tracking tokens (0 seeded canary leaks across all 3 parts!), preserves ESP account/queue IDs, re-encodes cleanly, and adds RFC 6590 `X-SpamSheriff-Redacted`.
  - Cooldown & Digest coalescer: emits up to `K = 3` individual ARFs + 1 valid single-Part-3 Campaign Digest (`Incidents: N`) per `(contact, campaign)`/24h, enforces 72h unchanged `(contact, resource)` dedup, and hard-caps `<= 5`/24h globally per `contact`.
- **Pooled OpenSSL SMTP Client (loopback TLS 1.2+/1.3 & STARTTLS):**
  - Reuses 1 TLS connection across 10 reports (`RSET`), verifies `SSL_VERIFY_PEER` + `SSL_set1_host` + `X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS`, sends valid `EHLO`, reissues `EHLO` after `STARTTLS`, discards pre-STARTTLS buffered plaintext, negotiates `BODY=8BITMIME`, uses `>= 60 s` post-DATA timeout, parses multi-line replies + RFC 3463 enhanced status codes (`5.1.x` suppresses recipient while keeping profile alive; `5.7.x`/`550 content rejected` pauses profile & offers `text/rfc822-headers`; `421/451` halves rate), and redacts BOTH `AUTH PLAIN` and `AUTH LOGIN` from live transcripts.
  - Disconnect immediately after `\r\n.\r\n` transitions outbox row to `DELIVERY_UNKNOWN` (survives restart, never auto-retried).
  - Canary Gate test sends 1 benign synthetic ARF with random challenge code (never GTUBE) and unlocks Auto-Send only upon challenge confirmation.
- **OpenSSL IMAP Client (loopback IMAPS & STARTTLS):**
  - Per-folder `imap_cursors(profile_id, folder_name)`; resets `last_uid = 0` on `UIDVALIDITY` change; two-phase fetch (`UID FETCH <last+1>:* (UID RFC822.SIZE)` -> filter `uid > last_uid && size <= 25 MiB` -> `UID FETCH <set> (UID BODY.PEEK[])`) verifying zero re-fetch of `last_uid` and skipping >25 MiB messages without dropping TLS; probes `MOVE`/`UIDPLUS` before cleanup (refuses cleanly if absent; never bare `EXPUNGE`); discards pre-STARTTLS plaintext and redacts `LOGIN`/`AUTHENTICATE`.
- **Opt-In Redirect Unroller (loopback HTTP):**
  - Refuses to run in `Passive` mode.
  - Enforces strict global-unicast SSRF allowlist (tests rejection of `0.0.0.0`, `127.0.0.1`, `169.254.169.254`, `::`, `fe80::1`, `64:ff9b::7f00:1`, `2002:7f00:1::`, `[::ffff:127.0.0.1]`, non-80/443 ports), fresh `CURL*` per hop, 64 KiB body / 32 KiB header caps inside write/header callbacks (tests chunked-encoding bomb rejection!), extracts HTTP `Location:` AND `<meta refresh>`, neutral `User-Agent`, scrubs canary query AND path encodings, and fails closed when `socks5h://` proxy fails.

**Step 2: Run test to verify failure**

Run: `cmake --build --preset sanitize --target test_dispatch_loopback && ctest --preset sanitize -R test_dispatch_loopback --output-on-failure`
Expected: FAIL.

**Step 3: Implement `src/dispatch/*`**

- Implement `ArfBuilder`, `PrivacyMunger`, `WebformDossierExporter` (strict curated `https://` `posix_spawn` `xdg-open`), `SmtpPool`, `ImapClient`, and `RedirectUnroller` (`CURLM` non-reentrant reactor callbacks).

**Step 4: Run tests under ASan + UBSan and commit**

Run: `cmake --build --preset sanitize --target test_dispatch_loopback && ctest --preset sanitize -R test_dispatch_loopback --output-on-failure`
Expected: PASS.

```bash
git add src/dispatch tests/mocks/loopback_servers.* tests/test_dispatch_loopback.cpp
git commit -m "feat(dispatch): add RFC 5965 ARF builder, MIME-aware dual munger, pooled SMTP/IMAP, and global-unicast SSRF unroller"
```

---

### Task 6 (Slice S5): `EngineFacade`, `DirectoryWatcher`, Same-Binary Headless CLI & 500-Email Adversarial Storm Benchmark

**Files:**
- Create: `src/cli/cli.cmake`, `src/cli/engine_facade.h`, `src/cli/engine_facade.cpp`, `src/cli/dir_watcher.h`, `src/cli/dir_watcher.cpp`, `src/cli/cli_runner.h`, `src/cli/cli_runner.cpp`
- Modify: `src/main.cpp`
- Test: `tests/test_cli_e2e.cpp`, `tests/bench_500_storm.cpp`

**Step 1: Write failing CLI E2E & 500-email storm benchmark tests**

Cover in `tests/test_cli_e2e.cpp`:
- Run `spamsheriff --analyze <fixture-dir> --dry-run --json --arf-out <out-dir>` with `DISPLAY=` and `WAYLAND_DISPLAY=` explicitly unset -> exits 0, outputs deterministic JSON attribution and `.eml` ARF files with zero GUI initialization.
- `spamsheriff --calibrate-mailhosts <good-mail-dir>` persists calibrated trusted mailhosts into `state.db`.
- Two concurrent `spamsheriff --send` processes racing on the same `state.db` + `dispatch.lock` produce **exactly 1** SMTP delivery on the loopback server.
- `DirectoryWatcher` ingests newly written `.eml` files after 250 ms file-size stability, handles `IN_Q_OVERFLOW` rescan, opens via `openat(..., O_NOFOLLOW)` (skipping symlink traps), and handles filename collisions when moving to `processed/`.

Cover in `tests/bench_500_storm.cpp`:
- Replays 500 adversarial synthetic `.eml` messages (50 snowshoe campaigns across RIR `/24`s, forged `Received`, spoofed `From: paypal.com`, `l=` DKIM stuffing, 15-hop SPF cycle, 1000:1 PDF bomb, invalid UTF-8, `\r\n.\r\n` payload) through `EngineFacade` against `MockDns` + `mock_whodis_engine.py`.
- Always asserts: **0 false-positive targets**, **>= 5x Whodis call reduction via RIR CIDR coalescing**, **0 ASan/UBSan/LSan errors**.
- Under `Release` (`#ifdef NDEBUG` and no sanitizer enabled): asserts parse+crypto+cluster `<= 1.5 s` and peak RSS `<= 180 MiB` (guarded so ASan instrumentation overhead never causes flaky failures in `sanitize`).

**Step 2: Run tests to verify failure**

Run: `cmake --build --preset sanitize --target test_cli_e2e bench_500_storm && ctest --preset sanitize -R "test_cli_e2e|bench_500_storm" --output-on-failure`
Expected: FAIL.

**Step 3: Implement `src/cli/*` and wire CLI dispatch in `src/main.cpp`**

- Implement `EngineFacade` orchestrating Phase A (Plane 3A bounded credit feeder on `ThreadPool(queueCap=4096)`), Phase B (Plane 2 `NetReactor`), Phase C (Plane 3A), and Plane 3B (`cache_lane` + `state_lane`), emitting split lightweight `RowSummary` snapshots and on-demand `MessageDetail` queries.
- Implement `DirectoryWatcher` (`inotify` + `IN_Q_OVERFLOW` + `O_NOFOLLOW` + 250 ms stability debounce).
- Wire `CliRunner` in `src/main.cpp` ahead of any Nuski window/GPU setup.

**Step 4: Run tests under Sanitize + Release storm benchmark and commit**

Run:
```bash
cmake --build --preset sanitize --target test_cli_e2e bench_500_storm && ctest --preset sanitize -R "test_cli_e2e|bench_500_storm" --output-on-failure
cmake --preset release -DNUSKI_DIR=<nuski-path> -DWHODIS_DIR=<whodis-path> && cmake --build --preset release --target bench_500_storm && ctest --preset release -R bench_500_storm --output-on-failure
```
Expected: PASS (0 leaks in `sanitize`; `<= 1.5 s` & `<= 180 MiB` RSS in `release`).

```bash
git add src/cli src/main.cpp tests/test_cli_e2e.cpp tests/bench_500_storm.cpp
git commit -m "feat(cli): add 3-phase EngineFacade, hardened DirectoryWatcher, headless CLI, and 500-email storm benchmark"
```

---

### Task 7 (Slice S6): Native Nuski GPU Power-User Cockpit UI & `nuski_agent` Audits

**Files:**
- Create: `src/ui/ui.cmake`, `src/ui/app_shell.h`, `src/ui/app_shell.cpp`, `src/ui/triage_view.h`, `src/ui/triage_view.cpp`, `src/ui/inspector_tabs.h`, `src/ui/inspector_tabs.cpp`, `src/ui/paste_drawer.h`, `src/ui/paste_drawer.cpp`, `src/ui/settings_dialog.h`, `src/ui/settings_dialog.cpp`
- Modify: `src/main.cpp` (wire GUI branch to `AppShell`)
- Test: `tests/test_ui_agent.cpp`

**Step 1: Write failing headless UI & `nuski_agent` audit tests in `tests/test_ui_agent.cpp`**

Cover using `nuski::HeadlessEventLoop` (`VirtualClock`), `Window::createHeadless`, and `nuski::agent`:
- Synthetic `FileDropEvent` ingests `.eml` paths into `TableView::setVirtualModel`; Paste Drawer ingests raw multi-message paste.
- 500-row (and 5,000-row) progressive `RowSummary` updates coalesced at 30 Hz render with **p99 frame time < 8 ms** and main-thread delta apply `<= 4 ms`.
- Bare shortcuts (`A`, `H`, `S`, `Space`) fire ONLY when the Queue has focus (typing `ahs ` inside `TextEdit`/`LineEdit`/`CommandPalette` inserts text normally without triggering actions!); `S` opens confirmation / Undo toast before committing permanent suppression.
- `Ctrl+K` opens `CommandPalette`; `Ctrl+Shift+V` opens Paste Drawer; `Ctrl+Enter` triggers `sendApprovedBatch`.
- Inspector 5-tab `TabBar` switches cleanly (`Hops/Infra TreeView`, `Targets/ARF TextEdit` + Munge toggle + Webform copy/curated portal button, `Campaign`, `Raw Source`, `Redacted Transcript`).
- Settings dialog uses `LineEdit::passwordMode` for SMTP/IMAP credentials (verifying secrets NEVER appear in accessibility text/semantic tree), configures `user_identities`, `mailhosts` + Auto-Calibrate wizard, Canary Gate verification code flow, Watch Folder, and OpSec/Proxy settings.
- Passes all **6 `nuski_agent` visual/layout/WCAG/scroll-ownership audits** at 1280×800 and 1920×1080.

**Step 2: Run test to verify failure**

Run: `cmake --build --preset sanitize --target test_ui_agent && ctest --preset sanitize -R test_ui_agent --output-on-failure`
Expected: FAIL.

**Step 3: Implement `src/ui/*` and connect `src/main.cpp`**

- Implement `AppShell`, `TriageView`, `InspectorTabs`, `PasteDrawer`, and `SettingsDialog` consuming strictly `EventLoop::Poster::post()` coalesced `RowSummary` snapshots and on-demand selected `MessageDetail`.

**Step 4: Run full Sanitize + Release verification suites and commit**

Run:
```bash
cmake --build --preset sanitize --parallel 6 && ctest --preset sanitize --output-on-failure
cmake --build --preset release --parallel 6 && ctest --preset release --output-on-failure
```
Expected: 100% PASS across all unit, adversarial, 40-case corpus, Whodis mock, loopback SMTP/IMAP/SSRF, headless CLI, 500-email storm benchmark, and `nuski_agent` UI audit tests.

```bash
git add src/ui src/main.cpp tests/test_ui_agent.cpp
git commit -m "feat(ui): add native Nuski GPU 3-pane forensic cockpit, focus-scoped shortcuts, settings/canary flows, and nuski_agent audits"
```

---

## Execution Handoff

Once this plan is approved and saved, pick an execution approach:
1. **Subagent-Driven (this session)** — Dispatch fresh subagents per slice (`S0 -> parallel S1 & S3 -> S2 -> S4 -> S5 -> S6`), with code review and verification gates between slices.
2. **Parallel Session (separate worktree)** — Open a dedicated session running `executing-plans` slice-by-slice with checkpoints.
3. **Agent Teams (parallel sessions)** — Domain-specialist teammates execute independent slices concurrently in isolated worktrees.
