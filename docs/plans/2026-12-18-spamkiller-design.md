# SPAMKILLER Architecture & System Design

**Status:** Hardened Design Specification (v1.1)
**Target:** Native C++20 Desktop Application & Same-Binary CLI (`spamkiller`)

## 1. Mission & Product Scope

SPAMKILLER is a local, high-speed, zero-delay replacement for SpamCop.net engineered for power users who want complete forensic attribution of spam campaigns and maximally actionable abuse reporting directly from their own machine.

Instead of stopping at basic `Received:` parsing and naive WHOIS lookups, SPAMKILLER:
- Reconstructs the cryptographically verified trust boundary of every email (rejecting attacker-forged headers, holding ambiguous forwarders, and protecting innocent spoofed `From:` victims).
- Exposes **every responsible upstream operator** behind a campaign: originating IP/netblock/ASN (with RIR-accurate CIDR coalescing and ASN-level snowshoe correlation), abused ESP tenant/sub-account IDs, compromised web/mail hosts, domain registrars (bypassing WHOIS privacy proxies), authoritative DNS operators, hosting providers, CDN reverse proxies, URL shorteners, and SaaS/form/storage backends.
- Clusters snowshoe and polymorphic campaigns across batches and over a 30-day rolling SQLite index so fragmented attacks collapse into decisive, corroborated evidence packages.
- Generates standards-compliant **RFC 5965 / RFC 6650 ARF** machine-readable reports alongside concise one-screen human operator briefs, with DKIM-preserving selective redaction or full MIME-decoding strict privacy munging.
- Dispatches batched reports directly over pooled TLS 1.2+/1.3 SMTP connections with full live redacted wire transcripts, persistent rate-limiting, multi-tier cooldown suppression, and multi-process crash-safe at-most-once delivery.

## 2. Technology Stack & Dependency Integration

SPAMKILLER compiles as a single native C++20 executable (`spamkiller`, with an optional pure-core `spamkiller-cli` companion target if headless packaging without GUI libraries is needed) plus one optionally staged helper process (`whodis-gui-engine`), with zero browser runtime or web stack:

| Dependency | Role | Integration Mechanism |
|---|---|---|
| **Nuski** (`Nuski::core`, `gfx`, `window`, `gpu`, `ui`, `agent`) | Native GPU-first C++20 UI, drag-and-drop (`Widget::onFileDrop`), virtualized `TableView`, `TreeView`, `TextEdit`, `CommandPalette`, `ThreadPool`, `SerialLane`, `EventLoop`, headless `nuski_agent` audits | CMake `add_subdirectory` via configurable `-DNUSKI_DIR=...` (`NUSKI_BUILD_TESTS=OFF`, `NUSKI_BUILD_GALLERY=OFF`) |
| **Whodis v2** (`whodis-gui-engine`, protocol v5) | Authoritative IANA RDAP routing + automatic WHOIS & RWhois referral fallback for domains, IPv4/IPv6, CIDRs, ASNs; normalized entities/roles/abuse contacts + raw sources | Optional CMake custom target building `whodis-gui-engine` from `-DWHODIS_DIR=.../v2` when Go is available; persistent non-blocking pipe NDJSON-RPC 2.0 client (`>= 16 MiB` line framing) with non-blocking pipe fallback to `whodis` CLI on `PATH` |
| **c-ares** (`libcares`) | Non-blocking parallel async DNS (A, AAAA, PTR, FCrDNS, TXT for SPF/DKIM/DMARC/Team Cymru BGP ASN, MX, NS, SOA, DNSBL/URIBL) with `ARES_FLAG_EDNS` (`>= 1232`/4096 + TCP fallback) and `ARES_FLAG_NOSEARCH` (`ndots=0`) | System `pkg-config` (`libcares`), driven strictly on the dedicated NetIO reactor via `ARES_OPT_SOCK_STATE_CB` + `ares_timeout` |
| **OpenSSL** (`libssl`, `libcrypto`) | Real DKIM/ARC cryptographic verification (RSA-SHA256, Ed25519-SHA256 via EVP), non-blocking TLS 1.2+ (preferring TLS 1.3) SMTP/SMTPS/STARTTLS & IMAP/IMAPS/STARTTLS (`SSL_VERIFY_PEER`, `SSL_set1_host`, `X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS`), AES-256-GCM + `EVP_PBE_scrypt` credential vault | System `pkg-config` (`openssl`) |
| **libcurl** (`libcurl`, `CURLM`) | Opt-in HTTP redirect unrolling (manual hop loop, global-unicast SSRF allowlist + `CURLOPT_RESOLVE`, `SOCKS5h`/HTTP proxy support) & future REST abuse-feed hooks | System `pkg-config` (`libcurl`), driven strictly on the NetIO reactor via `CURLMOPT_SOCKETFUNCTION` / `CURLMOPT_TIMERFUNCTION` (never re-entrant) |
| **SQLite3** (WAL mode, `>= 3.35.0`, `>= 3.51.3` recommended) | Split into **`cache.db`** (`synchronous=NORMAL` permanently) and **`state.db`** (`synchronous=FULL` permanently) with zero runtime PRAGMA toggling | System `pkg-config` (`sqlite3`) |
| **libidn2** & **zlib** | IDNA2008 / Punycode domain canonicalization (`libidn2`); atomic compressed `BlobStore` & bounded PDF FlateDecode `/URI` + `/ObjStm` scanning (`zlib`) | System `pkg-config` (`libidn2`, `zlib`) |

### Critical Verified Integration Invariants

1. **Dedicated NetIO Reactor (Never UI `EventLoop`):** Nuski's `EventLoop::waitForWork` skips `pollWatches` whenever a native window backend installs a `WaitHook`. Zero network sockets, pipes, or `inotify` FDs are ever registered on the UI `EventLoop`. All async I/O runs on a dedicated `poll()`/`epoll` reactor thread communicating with the UI strictly through `EventLoop::Poster::post()`. `NetReactor` defers watch mutations cleanly so `ARES_OPT_SOCK_STATE_CB` and `CURLMOPT_SOCKETFUNCTION`/`TIMERFUNCTION` never re-enter or invalidate iteration state.
2. **Process-Wide Signal & FD Discipline:** At process startup, install `SIG_IGN` for `SIGPIPE` (and pass `MSG_NOSIGNAL` on socket sends) and open every socket, pipe, file, and `inotify` descriptor with `O_CLOEXEC` / `SOCK_CLOEXEC` so child processes (`whodis-gui-engine`, `xdg-open`) never inherit DB or TLS FDs.
3. **Bounded `ThreadPool` Backpressure:** Nuski's `ThreadPool` defaults `queueCapacity = 256` and throws `std::length_error` when full. SPAMKILLER sizes its compute pool to `queueCapacity = 4096` and feeds work via an explicit in-flight credit counter (`<= 2 * workers`) so 5,000-message drops never overflow.
4. **Ingress UTF-8 Sanitization:** Nuski's `JsonValue::serialize()` throws `std::invalid_argument` on invalid UTF-8. Every untrusted string crossing parser ingress is sanitized to valid UTF-8 (`U+FFFD` replacement) while raw bytes remain immutable for DKIM and SHA-256 chain of custody.
5. **Non-Blocking Persistent Bidirectional Whodis Pipe Transport:** Nuski's `Process` class provides only blocking `exec` / one-shot launch. SPAMKILLER implements a non-blocking `posix_spawn` + pipe `WhodisRpcTransport` on `NetReactor` with: `POLLOUT` ring-buffer stdin writes, `>= 16 MiB` incremental NDJSON stdout framing, separate non-blocking `stderr` drain, 15 s `hello` protocol-v5 handshake, generation numbers discarding stale replies across restarts, `<= 64`-target micro-batches, max 4 concurrent background runs (respecting Whodis `maximumActiveRuns = 8` and `64 MiB` retention cap while reserving 4 slots for interactive lookups), clean `SIGTERM`/`SIGKILL`/`waitpid` reaping, max 1 auto-restart, and **non-blocking** `posix_spawn` pipe fallback to `whodis` CLI (validating targets strictly to reject leading `-` and always passing `--`).
6. **Dedicated `DirectoryWatcher`:** Nuski's `FileWatcher` monitors a single filename rather than arbitrary newly created files in a directory. Watch Folder uses Linux `inotify` (`IN_CLOSE_WRITE | IN_MOVED_TO | IN_ONLYDIR`, handling `IN_Q_OVERFLOW` via full directory rescan, opening files with `openat(..., O_NOFOLLOW)`, and suffixing filename collisions on move-to-`processed/`) with a 250 ms file-size stability debounce (portable poll fallback on non-Linux).
7. **Deterministic Asset & Binary Discovery:** Locate `data/*` and `whodis-gui-engine` deterministically via `SPAMKILLER_DATA_DIR` / `SPAMKILLER_WHODIS_ENGINE` env overrides -> `<exe_dir>` (resolved via `/proc/self/exe`) -> `<exe_dir>/../share/spamkiller` -> compile-time dev build path fallback.

## 3. Process, Threading & Data Architecture

### Acyclic Module Dependency DAG

```text
core (shared DTOs, interfaces, PSL, sanitizer, vault, data schemas)
  └── store (cache.db, state.db, atomic BlobStore, dispatch.lock)
        ├── parser (streaming ingest, zero-copy MIME/HTML/PDF, URL, ESP/SaaS, cluster)
        └── net (NetReactor, c-ares async DNS, LPM CIDR trie, Whodis RPC v5)
              └── forensics (trust-boundary walk, OpenSSL DKIM/ARC, SPF/DMARC, policy gate)
                    └── dispatch (opt-in unroller, IMAP, RFC 5965 ARF, dual munger, pooled SMTP)
                          └── cli (EngineFacade, DirectoryWatcher, CLI runner)
                                └── ui (Nuski GPU 3-pane cockpit, settings, nuski_agent audits)
```

No circular dependencies exist anywhere in the graph: `parser` (Slice S1) and `net` (Slice S3) compile and test independently in parallel immediately after `core` + `store` (Slice S0).

### Four Strict Ownership Domains & Non-Blocking 3-Phase Pipeline

```text
+-------------------------------------------------------------------------+
| PLANE 1: UI Thread (GUI mode only) — Nuski EventLoop + GPU Presenter    |
|  - Owns widgets, lightweight RowSummary snapshots & on-demand detail    |
|  - Coalesced updates <= 30 Hz via EventLoop::Poster::post()             |
|  - Budget: <= 4 ms main-thread delta apply/frame, p99 frame < 16 ms     |
|  - NEVER performs disk I/O, SQLite writes, DNS, HTTP, SMTP, or IMAP     |
+------------------------------------+------------------------------------+
                                     ^ 30 Hz lightweight deltas
                                     | user actions / ingest commands
+------------------------------------+------------------------------------+
| PLANE 2: NetIO Reactor Thread — Dedicated poll()/epoll loop             |
|  - Drives Phase B non-blocking async I/O state machines (0 blocked CPUs)|
|  - c-ares async DNS (64-128 in-flight, 2s timeout, 2 tries, EDNS+TCP)   |
|  - WhodisRpcTransport + non-blocking Whodis CLI fallback                |
|  - libcurl CURLM (opt-in SSRF-pinned redirect unroller + SOCKS5h proxy) |
|  - Non-blocking OpenSSL pooled SMTP (per-profile) & IMAP state machines |
|  - DirectoryWatcher (inotify + 250 ms stability debounce)               |
+------------------+-------------------------------------+----------------+
                   | Phase A/B/C messages                | async writes
                   v                                     v
+------------------------------------+  +---------------------------------+
| PLANE 3A: Compute Pool (Pure CPU)  |  | PLANE 3B: Storage Lanes         |
| nuski::ThreadPool                  |  | 1) cache_lane (SerialLane 4096) |
| workers = clamp(cores - 2, 2, 6)   |  |    cache.db (synchronous=NORMAL)|
| - Phase A: MIME/HTML/PDF/URL/ESP,  |  |    batched every 50 ms/100 rows |
|   trust-boundary walk, DKIM/ARC    |  | 2) state_lane (SerialLane 4096) |
|   body+header hash precompute      |  |    state.db (synchronous=FULL)  |
| - Phase C: OpenSSL EVP verify on   |  |    immediate ACID outbox/quota  |
|   fetched keys, TargetPolicyEngine |  |    + advisory dispatch.lock     |
|   SimHash/DOM cluster, ARF compose |  |    + 0700/0600 atomic BlobStore |
+------------------------------------+  +---------------------------------+
```

**Why 3-Phase Non-Blocking Analysis (Zero ThreadPool Starvation):**
- **Phase A (Plane 3A — Pure CPU):** Parses MIME/HTML/PDF/ICS/SVG, extracts static URLs/ESP/SaaS tokens, walks local `Received:` headers, precomputes DKIM/ARC canonical body & header hashes, computes SimHash/DOM hashes, and emits an explicit list of required DNS/Whodis lookup descriptors. Returns immediately without ever blocking on I/O.
- **Phase B (Plane 2 — Async Reactor State Machine):** Executes all multi-step DNS lookups (SPF 10-hop chain, RFC 9989 DMARC 8-step Tree Walk, DKIM/ARC public keys, FCrDNS, Team Cymru BGP ASN, DNSBL/URIBL, abuse-contact MX) and micro-batched Whodis `registration` lookups concurrently at 64–128 in-flight without holding a single Plane 3A worker thread.
- **Phase C (Plane 3A — Pure CPU):** Runs OpenSSL EVP verification against the fetched DKIM/ARC keys, evaluates SPF/DMARC verdicts, runs the 9-point `TargetPolicyEngine`, updates multi-view campaign clustering, and composes ARF drafts.

CLI mode (`--analyze`, `--send`, `--dry-run`, `--imap-pull`, `--watch`, `--calibrate-mailhosts`, `--json`, `--arf-out`) dispatches inside `main.cpp` before initializing Nuski windowing or GPU resources (verified with `DISPLAY=` and `WAYLAND_DISPLAY=` unset).

### Immutable Storage & Split SQLite Schema (`0700` `<data_dir>`, `0600` files)

- **Atomic Content-Addressed `BlobStore`:** Every ingested message (from `.eml`, `.mbox`, paste, Watch Folder, or IMAP) is SHA-256 hashed and copied atomically (temp file + `fsync` + `rename`, mode `0600`) as a zlib-compressed blob under `<data_dir>/blobs/<h[0:2]>/<sha256>`. External `.eml`/`.mbox` files are NEVER referenced by fragile `(path, offset, length)` pointers that break on compaction or Watch Folder moves. RAM keeps a **16 MiB LRU raw cache**.
- **Zero-Copy Parser Arena:** Headers use `{name_id, ByteSpan raw, ByteSpan value}` and MIME parts use flat `{parent, first_child, next_sibling, depth, header_span, body_span, boundary_span}`. Decoded transfer payloads allocate out of a per-message `std::pmr::monotonic_buffer_resource` freed after Phase A.
- **`cache.db` (WAL, `synchronous=NORMAL`, `busy_timeout=5000`):**
  1. `intel_cache` (`cache_key PK`, `source`, `payload_json`, `raw_zblob`, `fetched_at`, `ttl_s`) — unified TTL cache for DNS + Whodis.
  2. `cidr_cache` (`prefix_bytes`, `prefix_len`, `asn`, `rir`, `block_type`, `org_name`, `abuse_emails_json`, `fetched_at`, `ttl_s`, `PRIMARY KEY (prefix_bytes, prefix_len)`, `CHECK(length(prefix_bytes) IN (4, 16))` with zero-masked host bits) — populated strictly from authoritative Whodis RIR/RDAP/RWhois responses (exact CIDR for `ASSIGNED` end-user blocks; parent `ALLOCATED`/LIR/RWhois-referred aggregates clamped to max `/24` IPv4 / `/48` IPv6 so snowshoe bursts coalesce without cross-customer SWIP misattribution).
- **`state.db` (WAL, `synchronous=FULL`, `foreign_keys=ON`, `busy_timeout=5000`):**
  1. `messages` (`id`, `sha256 UNIQUE`, `blob_sha256`, `ingest_source`, `ingest_origin_trust`, `state`, `cluster_id`, `arrived_at`, `subject_utf8`, `injection_ip`, `auth_json`, `evidence_hash`)
  2. `received_hops` (`msg_id`, `hop_index`, `from_ip`, `helo`, `rdns`, `by_host`, `timestamp_utc`, `queue_id`, `trust_class`, `anomaly_flags`)
  3. `artifacts` (`id`, `msg_id`, `kind`, `canonical_value`, `raw_value`, `provenance_class`, `provenance_detail`)
  4. `campaigns` (`cluster_id PK`, `canonical_cluster_id` [merge forwarding pointer], `simhash64`, `dom_hash64`, `primary_key`, `first_seen`, `last_seen`, `msg_count`), `campaign_members`, `campaign_lsh_bands` (`band_idx`, `band_val`, `cluster_id`), `campaign_keys` (`key_kind`, `key_val`, `cluster_id`)
  5. `targets` (`id`, `msg_id`, `cluster_id`, `role`, `operator_name`, `abuse_contact`, `contact_kind`, `evidence_class`, `confidence`, `eligibility_flags`, `reasons_json`, `decision_state`, `frozen_evidence_sha256`)
  6. `outbox_dispatches` (`id`, `target_id`, `profile_id`, `arf_message_id UNIQUE`, `dedup_key`, `state`, `attempts`, `last_smtp_code`, `redacted_transcript`, `created_at`, `sent_at`) + partial unique index `CREATE UNIQUE INDEX idx_outbox_active_dedup ON outbox_dispatches(dedup_key) WHERE state IN ('QUEUED','SENDING','ACCEPTED','DELIVERY_UNKNOWN')`
  7. `suppressions` (`contact_or_domain PK`, `kind`, `reason`, `created_at`)
  8. `smtp_quota` (`profile_id`, `window_kind`, `bucket_start`, `count`, `PRIMARY KEY(profile_id, window_kind, bucket_start)`)
  9. `mailhosts` (`id`, `kind` [`direct_ingress` | `trusted_forwarder`], `label`, `trusted_domains_json`, `trusted_cidrs_json`, `trusted_asns_json`, `authserv_ids_json`, `calibrated_at`)
  10. `user_identities` (`id`, `email_lower UNIQUE`, `aliases_json`, `display_name`) — drives PII munging & canary scrubbing
  11. `profiles` (`id`, `kind` [`smtp` | `imap`], `label`, `host`, `port`, `tls_mode`, `username`, `secret_ref`, `rate_preset`, `canary_verified_at`)
  12. `imap_cursors` (`profile_id`, `folder_name`, `uidvalidity`, `last_uid`, `manual_curated_flag`, `PRIMARY KEY(profile_id, folder_name)`)

### Hostile-Input Hardening Ceilings & Performance Budgets

| Parameter | Hard Limit / Budget | Rationale |
|---|---|---|
| Raw message size | 25 MiB (`.mbox` streamed via RFC 4155 `^From <addr> <ctime>`; never materialized whole; no destructive `>From ` unescaping before DKIM) | Prevents OOM & preserves DKIM byte-exactness |
| Header block / count | 256 KiB / 1,000 headers / 100 `Received` lines | Blocks header-flood DoS |
| MIME structure | Depth 16 / 256 parts / 16 MiB decoded total (20:1 ratio cap) | Blocks MIME nesting & expansion bombs |
| PDF `/URI` & `/ObjStm` FlateDecode | 1 MiB inflated / 100:1 expansion ratio cap | Blocks PDF zip bombs |
| Extracted URLs | 1,024 per message | Caps downstream DNS/Whodis fan-out |
| DKIM / ARC verification | Max 5 DKIM sigs/msg, max 50 ARC sets; RSA 1024..4096 bits; disallow `rsa-sha1`, empty `p=`, `t=y` from Class B | Prevents giant-modulus CPU DoS & weak-crypto spoofing |
| SPF evaluation | Max 10 DNS-querying mechanisms, max 2 void lookups, max 10 sub-lookups per `mx`/`ptr`, multi-`v=spf1` -> `PERMERROR` (RFC 7208) | Prevents SPF DNS amplification loops |
| 500-email batch parse (Release) | `<= 1.5 s` wall time (4–6 cores), peak RSS `<= 180 MiB` (verified in Release; ASan verifies correctness & 0 leaks) | Instant local triage before network finishes |
| UI frame latency | `p99 < 8 ms` (60–120 FPS budget `< 16 ms`; `<= 4 ms` main-thread delta apply @ 30 Hz) | Smooth zero-lag cockpit under 500–5,000 rows |

## 4. Five-Source Ingestion Pipeline

1. **Drag-and-Drop (`Widget::onFileDrop`):** Drop `.eml`, `.mbox`, or directories anywhere on the window; directories recurse safely (`O_NOFOLLOW`, skipping symlinks/loops) and copy messages atomically into `BlobStore`.
2. **Paste Raw Source (`Ctrl+Shift+V` or Paste Scratchpad):** Single RFC 5322 messages or multi-message pastes (split on RFC 4155 `From ` lines or explicit separator heuristics).
3. **Native Async File/Folder Picker:** `openFileDialogAsync` / `selectFolderDialogAsync`.
4. **Watch Folder (`DirectoryWatcher`):** Linux `inotify` (`IN_CLOSE_WRITE | IN_MOVED_TO | IN_ONLYDIR`, `IN_Q_OVERFLOW` full rescan, `openat(..., O_NOFOLLOW)`) with 250 ms file-size stability debounce + optional move-to-`processed/` (with collision suffixing) after dispatch.
5. **Direct IMAP Pull:** OpenSSL IMAPS (993) or STARTTLS (143) client (TLS 1.2+, `SSL_VERIFY_PEER`, `SSL_set1_host`, pre-STARTTLS plaintext buffer discard, redacted `LOGIN`/`AUTHENTICATE` transcript) using `imap_cursors(profile_id, folder_name)`:
   - Resets `last_uid = 0` on `UIDVALIDITY` change (SHA-256 dedup prevents re-ingestion).
   - Two-phase fetch: `UID FETCH <last_uid+1>:* (UID RFC822.SIZE)` -> filter strictly `uid > last_uid && size <= 25 MiB` (eliminates RFC 3501/9051 `1:*` highest-UID re-fetch loop and avoids tearing down TLS on >25 MiB messages!) -> `UID FETCH <set> (UID BODY.PEEK[])` (retaining 25 MiB `{n}` literal cap).
   - Post-report cleanup is opt-in, probes `MOVE` (RFC 6851) / `UIDPLUS` (RFC 4315) capabilities first, and refuses cleanup cleanly if neither is advertised (never issues bare `EXPUNGE`).

## 5. Forensic Investigation Engine (Beyond SpamCop)

### Stage 1: RFC 5322 & Recursive MIME Extraction (Phase A)
- Preserves raw bytes immutably for DKIM/ARC verification and SHA-256 chain of custody.
- Rejects duplicate `From:` or multi-mailbox `From:` headers from passing DMARC.
- Decodes RFC 2047 headers, `quoted-printable`, `base64`, and UTF-8/Latin-1/CP1252 text into a per-message `std::pmr` arena, recursively inspecting `multipart/*`, attached `message/rfc822`, HTML attachments (`Content-Disposition: attachment`), `text/calendar` (`.ics`), `image/svg+xml`, and `List-Unsubscribe`.

### Stage 2: Top-Down Trust-Boundary `Received:` Walk (Phase A)
- Walks `Received:` headers **top-down** (index 0 = user's receiving MTA, descending toward sender) via handwritten dialect scanners (Postfix, Exim, Sendmail, Exchange/M365, Gmail, SES, IPv6 literals).
- Advances the **trust frontier** while `by` host/IP matches configured/calibrated `mailhosts(kind='direct_ingress')`, relaxing hop-continuity and private-IP checks *inside* trusted mailhost boundaries (allowing Gmail `by <ipv6>` without `from` and internal `10/8` AV/spam scanner hops without aborting early!).
- The **first external IP handed to a trusted ingress MTA** is the **Injection IP** (Class A evidence). Every `Received:` header below that boundary is labeled `UNTRUSTED_BELOW_BOUNDARY` (attacker-forged text) and NEVER becomes a report target.
- Only `Authentication-Results` whose `authserv-id` belongs to a trusted ingress mailhost are treated as trusted observations (RFC 8601), preserved alongside live SPF evaluation to defend against post-delivery SPF record rotation.
- Detects non-ARC forwarder markers (`SRS0=`/`SRS1=`, `X-Forwarded-To:`, `Resent-*`, `List-Id:`) -> emits `FORWARDER_DETECTED_HOLD` so the user's forwarding service is never blamed.

### Stage 3: Full Cryptographic Auth Verification (Phase A -> Phase B -> Phase C)
- **SPF (RFC 7208):** Evaluates Injection IP + `Return-Path` (falling back to HELO on null reverse-path `Return-Path: <>` per RFC 7208 §2.4) via Phase B `c-ares` TXT queries, enforcing 10 DNS-mechanism limit, 2 void-lookup limit, 10 sub-lookup cap per `mx`/`ptr`, and `PERMERROR` on multiple `v=spf1` records. In `PASSIVE` mode, refuses `exists:`, `exp=`, and `%{l}`/`%{s}` macro expansion (`spf=skipped_canary_risk`) so recipient VERP/local-parts never leak to attacker DNS!
- **DKIM (RFC 6376 / 8463 / 8301):** Precomputes body & canonical header hashes in Phase A (`simple` empty body = `\r\n`, `relaxed` empty body = `""`, bottom-up duplicate `h=` selection), fetches `<selector>._domainkey.<d>` in Phase B (suppressing canary selectors/`d=` subdomains in `PASSIVE` mode), and verifies via OpenSSL EVP (`rsa-sha256`, `ed25519-sha256`) in Phase C. Validates `x=` expiration against trusted ingress `Arrival-Date` (not wall-clock `now()`), enforces `from` in `h=` for DMARC alignment, flags `l=` shorter than canonical body as `DKIM_BODY_LENGTH_TAMPERED`, rejects `a=rsa-sha1`, revoked empty `p=`, and `t=y` test keys from Class B attribution, and computes the exact union of signed `h=` headers for DKIM-Safe munging.
- **ARC (RFC 8617 §5):** Full verification of contiguous instance sets `1..N` (`N <= 50`, exactly one `AAR`/`AMS`/`AS` per instance, `cv=none` at `i=1`, `cv=pass` for `i>1`, fail immediately on `cv=fail`, verify every `AS(1..N)` rejecting any `AS` containing `h=`, AND cryptographically verify `ARC-Message-Signature(i=N)` including body hash `bh=`). Elevates ARC observations ONLY when the sealing domain `d=` belongs to configured `mailhosts(kind='trusted_forwarder')`.
- **DMARC (RFC 7489 / RFC 9989):** Evaluates identifier alignment against `RFC5322.From` using RFC 9989 DNS Tree Walk (8-step / 7-label truncation and `psd=y`/`psd=n` stopping rules), skipping canary leaf labels in `PASSIVE` mode.

### Stage 4: Passive DNS, Canary Leak Protection, DNSBL/URIBL & Whodis Attribution (Phase B)
- **Composite Passive DNS Canary Detector:** Blocks verbatim subdomain DNS resolution whenever ANY single label OR concatenated subdomain string below `eTLD+1` matches: (a) length `>= 12` & Shannon entropy `> 3.3`, OR (b) decimal/hex/base32 token runs `>= 8` chars (catches numeric recipient IDs where `log2(10) = 3.32 < 3.5`), OR (c) UUID/hash patterns, OR (d) substring/base64/MD5/SHA1/SHA256 match against `user_identities`. In `PASSIVE` mode, only `eTLD+1` (via bundled PSL trie), its NS/MX/SOA, and handoff PTR are resolved.
- **Team Cymru BGP ASN & Authoritative RIR CIDR Coalescing:** `c-ares` queries `<rev>.origin.asn.cymru.com` / `origin6.asn.cymru.com` strictly for **ASN-level snowshoe grouping/summary**. Authoritative abuse-contact caching in the in-memory IPv4/IPv6 LPM Radix Trie + `cidr_cache` is populated **exclusively** from Whodis RIR/RDAP/RWhois responses (exact returned CIDR for `ASSIGNED` blocks; parent `ALLOCATED`/LIR/RWhois-referred aggregates clamped to max `/24` IPv4 / `/48` IPv6 to eliminate cross-customer SWIP misattribution).
- **DNSBL & URIBL Provider-Specific Return-Code Decoding:** Explicitly detects and ignores refusal/error codes (`127.255.255.x` on Spamhaus, `127.0.0.1` on URIBL) as `DnsblStatus::RefusedError` — NEVER scored as listings!
- **Whodis Protocol v5 Contract:** In `PASSIVE` mode, invokes ONLY `operation: "registration"` (and optionally `"dns_inventory"`). Active operations (`"diagnose"`, `"investigate"`) are strictly forbidden in `PASSIVE` mode and require an explicit user-triggered Active action. Micro-batches `<= 64` targets, `workers: 8`, max 4 concurrent background runs, `fallback: "any-error"`. Cache TTLs: Positive DNS = authoritative TTL capped at 1 h; Negative DNS = 15 m; Domain RDAP = 24 h; IP/CIDR/ASN = 7 d (revalidated at 24 h prior to send); transient failures = 60 s.

### Stage 5: Deep Infrastructure, ESP, SaaS, Payload De-Obfuscation & Opt-In Unrolling
- **Declarative ESP & Compromised-Host Signatures (`data/esp_signatures.json`):** Extracts exact tenant/sub-account/campaign IDs for SendGrid, AWS SES, Mailgun, M365, Google Workspace, Postmark, SparkPost, Brevo, Mailchimp/Mandrill, Klaviyo, HubSpot, Constant Contact; tags PHP/CMS/authenticated-relay compromises (`X-PHP-Originating-Script`, `X-Source-Args`, `with ESMTPSA`) as `COMPROMISED_HOST` (routed to host/ESP for breach remediation, never registrar suspension).
- **Static Hostile Payload & URL De-Obfuscation:** Lenient HTML tokenizer (`href`, `src`, `srcset`, `action`, `<base href>`, `<meta refresh>`, CSS `url()`), recursive static `data:text/html;base64,` HTML-smuggling decode (depth <= 3, <= 256 KiB), `.ics` / `image/svg+xml` / HTML-attachment / `List-Unsubscribe` scanning, HTML entities, percent-decoding (<= 3 rounds), zero-width/control char stripping, credential decoy stripping (`paypal.com@evil.tld`), dword/octal/hex IP normalization, static open-redirector unwrapping (`safelinks`, `urldefense`, `google.com/url?q=`), IDNA2008 Punycode (`libidn2`), bounded PDF `/URI (...)`, `/URI <hex>`, and FlateDecode + `/ObjStm` extraction (`zlib` 1 MiB / 100:1 guard), and `data/benign_domains.txt` exclusions.
- **SaaS / Form / Storage / Shortener Attribution (`data/saas_patterns.json`):** Extracts exact bucket/form/project/shortlink IDs and maps directly to Trust & Safety contacts or copyable Webform Dossiers (opening curated `https://` portals ONLY from `data/*.json` via `posix_spawn` argv `xdg-open`, never spam URLs or shell strings).
- **CDN Cloaking & WHOIS Privacy Proxy Bypass:** Known CDN ASNs (`data/abuse_routing.json`) are flagged `CDN_CLOAKED` -> routed to CDN abuse desk + Registrar RDAP `abuse` contact + NS operator; passive apex MX/SPF/SOA records are surfaced strictly as `passive_hint` (never auto-reported). WHOIS privacy proxies are automatically bypassed in favor of the Registrar's ICANN RAA 3.18 RDAP `abuse` entity.
- **Opt-In Active Redirect Unrolling (`libcurl` `CURLM`):** Strictly OFF by default. When enabled: `CURLOPT_FOLLOWLOCATION = 0`, max 5 hops, 10 s total, 64 KiB body cap + 32 KiB header cap enforced inside `CURLOPT_WRITEFUNCTION`/`HEADERFUNCTION` (blocks chunked-encoding bypasses), `CURLOPT_PROTOCOLS_STR="http,https"`, ports restricted strictly to `80`/`443`, parsed via `curl_url()`, fresh `CURL*` handle per hop, **strict globally-routable unicast SSRF allowlist** (blocks `0.0.0.0/8`, `::/128`, `fe80::/10`, multicast, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`, Teredo, RFC 1918/6598/loopback/link-local/CGNAT/IPv4-mapped-IPv6) pinned via `CURLOPT_RESOLVE` (with `[ipv6]` bracket syntax), extracts both HTTP `Location:` and `<meta refresh>`, neutral browser `User-Agent`, zero cookies/`Referer`, **canary query AND path-segment scrubbing** (strips tracking params and warns/aborts if `user_identities` encodings appear in URL path), and **fail-closed `CURLPROXY_SOCKS5_HOSTNAME` (`socks5h://`) / HTTP proxy** (never falls back to direct; displays warning that remote proxy exit IPs bypass local unicast checks).

### Stage 6: Cross-Batch Multi-View Campaign Clustering (Phase C)
- Union-Find clustering across current batch and 30-day rolling `state.db` (`campaign_lsh_bands`, `campaign_keys`, and `canonical_cluster_id` merge-forwarding pointers so cluster merges never reset cooldown counters):
  - **Strong keys:** `ESP_Tenant_ID`, verified `DKIM_d`, `Feedback-ID`, landing `eTLD+1`, normalized URL path template.
  - **Weak keys (require `>= 1` corroborating key):** 64-bit Charikar SimHash (`4 x 16-bit` LSH bands, zero false negatives for Hamming `<= 3` by Pigeonhole Principle), HTML DOM tag-skeleton hash, shared NS set.
  - **Anti-poisoning guard:** Common ESPs, CDNs, popular shorteners, and raw `/24` membership never merge clusters alone; new members must match cluster centroid. Multi-`/24` bursts under one Origin ASN emit an ASN-level snowshoe escalation summary.

## 6. Reporting Engine, Dual-Mode Munging, Safety Rails & Durable Batch SMTP

### Three-Class Evidence & 10-Point Hard Eligibility Gate

Every candidate target is tagged with evidence provenance (`Class A` trusted ingress, `Class B` crypto/authoritative infra, `Class C` unauthenticated assertion) and must pass **all 10 hard invariants**:
1. **Confirmed Spam Basis:** Explicit user ingest (drag/drop, paste, Watch Folder, CLI, or manually curated IMAP spam folder; automated IMAP `Junk`/`Spam`/`Bulk` pulls default to `REVIEW_HOLD` unless explicitly configured as curated).
2. **Evidence Freshness:** Trusted ingress `Arrival-Date <= 48 hours` old (older messages land in `STALE_EVIDENCE_HOLD` with manual override allowed for still-live phishing infrastructure).
3. **Convergent `Class A + Class B` Evidence:** Resource-specific responsibility proven; no `FORWARDER_DETECTED_HOLD`.
4. **Independently Verified Operator:** Not a shared victim/CDN misattributed as origin; `COMPROMISED_HOST` targets route for host/ESP breach remediation, never registrar suspension.
5. **Validated Abuse Contact:** Priority cascade: user overrides -> Whodis RDAP/WHOIS/RWhois `abuse` role -> curated `data/abuse_routing.json` -> optional `abuse.net`, validated via `c-ares` MX (rejects NXDOMAIN, RFC 7505 Null MX `0 .`, `noreply@`, WHOIS privacy proxies).
6. **Anti-Listwash / Self-Hosted Guard:** Verified ESP/ISP/SaaS/Registrar entities (`data/abuse_routing.json` or RDAP registrar/RIR roles) are exempted from cluster-self-blocking; any unverified abuse desk whose domain matches the spammer's domain OR whose MX IP sits inside the Injection IP `/24` is held as `LISTWASH_SELF_HOSTED_HOLD`.
7. **Split Anti-Joe-Job Proof Rules:** `From:`/`Reply-To:` domains require **DMARC-aligned SPF or DKIM PASS** (excluding freemail); `Return-Path:` domains require **direct Injection-IP SPF PASS**; `DKIM d=` requires **valid non-weak cryptographic DKIM PASS**.
8. **Anti-Self-Report Guard:** Never targets configured `mailhosts`, non-global-unicast IPs, or `data/benign_domains.txt` XML/CSS namespaces.
9. **ICANN DNS-Abuse & Privacy Policy:** Registrar takedown complaints auto-qualify for phishing/fraud/malware indicators (plain bulk spam prioritizes IP/ASN, ESP, and hosting); privacy munging policy satisfied (Auto-Send defaults to `Strict Privacy Munge` when no valid DKIM exists or forces `REVIEW_HOLD`/strict munge if user PII appears inside DKIM-signed headers/body).
10. **Suppression, Cooldown & Snapshot Integrity:** Not in `suppressions`, within all 3 cooldown windows, and `frozen_evidence_sha256` matches current evidence.

**Explicit Cooldown & Quota Policy (Consistent Across All Layers):**
- **Per-`(abuse_contact, campaign)`:** Up to `K = 3` individual RFC 5965 ARFs per 24 h (highest-evidence distinct samples), then incidents `#4..N` roll into **1 valid single-Part-3 Campaign Digest** (`Incidents: N` + summary table in Part 1 + best sample in Part 3).
- **Per-`(abuse_contact, resource)`:** 72 h suppression for unchanged re-reports of the identical IP/domain/URL.
- **Global per-`abuse_contact`:** Hard ceiling `<= 5` emails per 24 h across all campaigns.
- **Auto-Send Fail-Closed Lock:** Auto-Send starts **OFF** and cannot be enabled until `>= 1` `direct_ingress` Trusted Mailhost is configured/calibrated AND the active SMTP profile has passed the **Canary Gate** (sending **1** benign synthetic ARF containing a random verification challenge code — never GTUBE — to the user's own test mailbox and confirming unfiltered delivery via IMAP check or pasted challenge code).

### RFC 5965 / 6650 ARF Composition & True MIME-Aware Munging

Outgoing reports use strict `multipart/report; report-type=feedback-report` with `Auto-Submitted: auto-generated`, verified non-colliding random MIME boundary, bare LF/CR normalized to CRLF, zero raw NUL bytes, and `BODY=8BITMIME` negotiated when advertised:
1. **Part 1 (`text/plain; charset=utf-8`):** Crisp 1-screen operator brief (Responsibility claim, UTC Arrival Time, Injection IP/ASN, Queue-ID, ESP Tenant/Feedback-ID, Auth summary, Defanged URLs `hxxps://...`, Original SHA-256 chain of custody, Incident count, Case ID, Action Requested).
2. **Part 2 (`message/feedback-report`):** Strict RFC 5965/6650 fields (`Feedback-Type`, `Version: 1`, `User-Agent: SPAMKILLER/1.0`, `Source-IP`, `Arrival-Date`, `Original-Mail-From`, redacted `Original-Rcpt-To`, `Reporting-MTA`, `Authentication-Results`, `Reported-Domain`, repeated `Reported-Uri`, `Incidents`, optional `X-ESP-Account-Ref`). Never fabricates absent fields.
3. **Part 3 (`message/rfc822` or `text/rfc822-headers`):** Never silently folds lines inside `message/rfc822` (which would break DKIM!). If Part 3 contains `> 998`-char lines, NULs, or 8-bit octets on a 7-bit-only relay — or if a consumer smarthost rejects raw spam HTML with `550/554` — automatically falls back to `text/rfc822-headers` (or disclosed `Strict Privacy Munge` with re-encoded 7-bit MIME parts).

**Dual-Mode Privacy Munging:**
- **`DKIM-Safe Munge` (Used only when `>= 1` valid DKIM/ARC signature exists and user PII is outside signed regions):** Computes the **union of `h=`** across all valid DKIM/ARC signatures and redacts `user_identities` from **all unsigned PII-bearing headers** (`Delivered-To`, `X-Original-To`, `Envelope-To`, `X-Forwarded-To`, `Received ... for`, unsigned `To:`, `Cc:`, `List-Unsubscribe:`, `Authentication-Results:`) plus ARF `Original-Rcpt-To`, preserving DKIM `b=`/`bh=` and ESP tenant/Feedback-ID tokens byte-exact.
- **`Strict Privacy Munge` (Default whenever no valid DKIM exists, or toggled globally/per-target):** Decodes every `text/*` and `text/html` MIME part (`base64` / `quoted-printable`), scrubs raw + URL-encoded + HTML-entity + base64 + MD5/SHA1/SHA256 forms of `user_identities`/VERP/tracking tokens, preserves ESP account/queue IDs, re-encodes cleanly to 7-bit safe MIME, and appends `X-Spamkiller-Redacted: pii-scrubbed (DKIM invalidated)` per RFC 6590.

### Multi-Process Durable Batch SMTP Transport & Reputation Protection

- **State Machine:** `DRAFT -> {REVIEW_HOLD | APPROVED} -> QUEUED -> SENDING -> {ACCEPTED | DEFERRED | REJECTED | DELIVERY_UNKNOWN}`.
- **Multi-Process At-Most-Once Guarantee:** Dispatcher acquires advisory `flock` on `<data_dir>/dispatch.lock` (on startup while holding the lock, transitions any crash-orphaned `SENDING` rows to `DELIVERY_UNKNOWN`). Rows are claimed atomically via `BEGIN IMMEDIATE` in `state.db` (`synchronous=FULL`) guarded by the partial unique index on `dedup_key` BEFORE transmitting `DATA`. Read timeout after `\r\n.\r\n` is `>= 60 s`; disconnect/timeout after `\r\n.\r\n` transitions strictly to `DELIVERY_UNKNOWN` (never auto-retried).
- **Wire & TLS Hardening:** Strict RFC 5321 dot-stuffing, CRLF-stripped RFC 2047 outer headers, valid `EHLO <domain-or-[literal]>`, TLS 1.2+ minimum (preferring TLS 1.3), `SSL_VERIFY_PEER` + `SSL_set1_host` + `X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS`, reissue `EHLO` after `STARTTLS`, discard pre-STARTTLS buffered plaintext, full multi-line SMTP reply + RFC 3463 enhanced status code parsing, connection reuse up to 20 messages via `RSET`, and redaction of BOTH `AUTH PLAIN` and `AUTH LOGIN` payloads before transcript events enter logs/UI.
- **Adaptive Rate Limiting & Bounce Classification:** Persistent `smtp_quota` token bucket (default consumer preset: `6/min, 30/hr, 150/day`, user-tunable for dedicated relays); `421/451` halves send rate; `5.1.x` hard recipient bounce suppresses that contact while keeping the profile running; `5.7.x` policy or `550 content rejected` immediately pauses the profile and offers `text/rfc822-headers` fallback.
- **Credential Security:** Passwords NEVER touch SQLite plaintext or logs — encrypted via OpenSSL AES-256-GCM with `EVP_PBE_scrypt` (passphrase mode) or `0600` random keyfile, AAD bound to `(profile_id, field_name)`, and zeroed in RAM with `OPENSSL_cleanse` (or session-memory-only mode).

## 7. Native Nuski Power-User Cockpit UI

- **3-Pane High-Density Layout:** `MenuBar` + compact `ToolBar` (`[Open/Drop]`, `[Paste]`, `[IMAP Pull]`, `[Watch Folder]`, persistent `PASSIVE`/`ACTIVE` pill, `Review`/`Auto-Send` toggle, SMTP profile `ComboBox`, primary `Send Approved (N)` CTA) + global `Widget::onFileDrop` + 3-pane `Splitter`:
  - **Left:** Campaigns & Filter `TreeView`.
  - **Center:** Virtualized Triage Queue `TableView::setVirtualModel` backed by lightweight `RowSummary` snapshots (`<= 4 ms`/frame even at 5,000 rows), fetching detailed inspector payloads on-demand only for the selected message.
  - **Right:** 5-tab Inspector `TabBar` (`Hops & Infra TreeView` | `Targets & ARF Preview TextEdit` + Munge toggle + Webform copy/open | `Campaign Cluster` | `Sanitized Raw Source TextEdit` | `Live Redacted Transcript`).
  - **Bottom:** `StatusBar` (progress, Whodis cache %, DNS in-flight, SMTP quota, Canary status, OpSec mode) + `ToastHost` (including Undo toast for `S` permanent suppress).
- **Focus-Scoped Keyboard Shortcuts:** Bare keys (`A` approve, `H` hold, `S` suppress with confirmation/Undo toast, `Space` toggle row) are strictly scoped to Queue focus so typing in `TextEdit`, `LineEdit`, or `CommandPalette` (`Ctrl+K`) is never hijacked. Global shortcuts: `Ctrl+Shift+V` Paste Drawer, `Ctrl+Enter` Send Batch, `Ctrl+K` Command Palette, `F1` Reference.
- **Headless Automated Verification:** Verified via `HeadlessEventLoop` (`VirtualClock`) 500-row stress test (`p99 < 8 ms`) and all 6 `nuski_agent` layout/WCAG/scroll-ownership audits.

## 8. Deliberate v1 Cuts (Anti-Overengineering)

Deferred cleanly behind narrow interfaces (`IWhodisClient`, `IEvidenceEnricher`, `IAbuseChannel`, `ISmtpAuth`):
- No headless browser, JS execution, or landing-page HTML rendering/screenshots.
- No QR-code or OCR image decoding (flags inline `cid:`/`data:image/` presence instead).
- No automated webform submission or CAPTCHA interaction (generates copyable Webform Dossiers + curated `https://` portal launch instead).
- No ML/LLM spam scoring.
- No direct-to-MX Port 25 delivery, port scanning, active CDN origin brute-forcing, or SMTP VRFY/RCPT probing.
- No custom raw WHOIS/RDAP reimplementation (Whodis owns all registration lookups).
- No XOAUTH2 in v1.0 (`ISmtpAuth` seam preserved for v1.1).
- No dynamic plugin marketplace, multi-window MDI, or cloud sync.
