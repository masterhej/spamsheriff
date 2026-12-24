#pragma once

namespace spamsheriff::store {

inline constexpr const char* kCacheSchemaSql = R"SQL(
CREATE TABLE IF NOT EXISTS intel_cache (
    cache_key TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    raw_zblob BLOB,
    fetched_at INTEGER NOT NULL,
    ttl_s INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS cidr_cache (
    prefix_bytes BLOB NOT NULL CHECK(length(prefix_bytes) IN (4, 16)),
    prefix_len INTEGER NOT NULL CHECK(prefix_len >= 0 AND prefix_len <= 128),
    asn INTEGER NOT NULL DEFAULT 0,
    rir TEXT NOT NULL DEFAULT '',
    block_type TEXT NOT NULL DEFAULT 'unknown',
    org_name TEXT NOT NULL DEFAULT '',
    abuse_emails_json TEXT NOT NULL DEFAULT '[]',
    fetched_at INTEGER NOT NULL,
    ttl_s INTEGER NOT NULL,
    CHECK(
        (length(prefix_bytes) = 4 AND prefix_len BETWEEN 0 AND 32) OR
        (length(prefix_bytes) = 16 AND prefix_len BETWEEN 0 AND 128)
    ),
    PRIMARY KEY (prefix_bytes, prefix_len)
);
)SQL";

inline constexpr const char* kStateSchemaSql = R"SQL(
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256 TEXT NOT NULL UNIQUE,
    blob_sha256 TEXT NOT NULL,
    ingest_source TEXT NOT NULL,
    ingest_origin_trust TEXT NOT NULL,
    state TEXT NOT NULL,
    cluster_id TEXT NOT NULL DEFAULT '',
    arrived_at INTEGER NOT NULL DEFAULT 0,
    subject_utf8 TEXT NOT NULL DEFAULT '',
    injection_ip TEXT NOT NULL DEFAULT '',
    auth_json TEXT NOT NULL DEFAULT '{}',
    evidence_hash TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_messages_cluster ON messages(cluster_id);
CREATE INDEX IF NOT EXISTS idx_messages_state ON messages(state);

-- Independent of message and recipient decisions so restoring preserves the original evidence.
CREATE TABLE IF NOT EXISTS archived_messages (
    msg_id INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS archive_dates (
    msg_id INTEGER PRIMARY KEY REFERENCES archived_messages(msg_id) ON DELETE CASCADE,
    archived_at INTEGER NOT NULL
);
CREATE TRIGGER IF NOT EXISTS timestamp_archive AFTER INSERT ON archived_messages
BEGIN INSERT OR REPLACE INTO archive_dates VALUES(NEW.msg_id,CAST(strftime('%s','now') AS INTEGER)); END;
INSERT OR IGNORE INTO archive_dates SELECT msg_id,CAST(strftime('%s','now') AS INTEGER) FROM archived_messages;

CREATE TABLE IF NOT EXISTS received_hops (
    msg_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    hop_index INTEGER NOT NULL,
    from_ip TEXT NOT NULL DEFAULT '',
    helo TEXT NOT NULL DEFAULT '',
    rdns TEXT NOT NULL DEFAULT '',
    by_host TEXT NOT NULL DEFAULT '',
    timestamp_utc INTEGER NOT NULL DEFAULT 0,
    queue_id TEXT NOT NULL DEFAULT '',
    trust_class TEXT NOT NULL,
    anomaly_flags TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (msg_id, hop_index)
);

CREATE TABLE IF NOT EXISTS artifacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    msg_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    canonical_value TEXT NOT NULL,
    raw_value TEXT NOT NULL,
    provenance_class TEXT NOT NULL,
    provenance_detail TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_artifacts_msg ON artifacts(msg_id);

CREATE TABLE IF NOT EXISTS campaigns (
    cluster_id TEXT PRIMARY KEY,
    canonical_cluster_id TEXT NOT NULL,
    simhash64 INTEGER NOT NULL DEFAULT 0,
    dom_hash64 INTEGER NOT NULL DEFAULT 0,
    primary_key TEXT NOT NULL DEFAULT '',
    first_seen INTEGER NOT NULL DEFAULT 0,
    last_seen INTEGER NOT NULL DEFAULT 0,
    msg_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS campaign_members (
    cluster_id TEXT NOT NULL REFERENCES campaigns(cluster_id) ON DELETE CASCADE,
    msg_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    PRIMARY KEY (cluster_id, msg_id)
);

CREATE TABLE IF NOT EXISTS campaign_lsh_bands (
    band_idx INTEGER NOT NULL,
    band_val INTEGER NOT NULL,
    cluster_id TEXT NOT NULL REFERENCES campaigns(cluster_id) ON DELETE CASCADE,
    PRIMARY KEY (band_idx, band_val, cluster_id)
);

CREATE INDEX IF NOT EXISTS idx_campaign_lsh_lookup
    ON campaign_lsh_bands(band_idx, band_val);

CREATE TABLE IF NOT EXISTS campaign_keys (
    key_kind TEXT NOT NULL,
    key_val TEXT NOT NULL,
    cluster_id TEXT NOT NULL REFERENCES campaigns(cluster_id) ON DELETE CASCADE,
    PRIMARY KEY (key_kind, key_val, cluster_id)
);

CREATE INDEX IF NOT EXISTS idx_campaign_keys_lookup
    ON campaign_keys(key_kind, key_val);

CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    msg_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    cluster_id TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL,
    operator_name TEXT NOT NULL DEFAULT '',
    abuse_contact TEXT NOT NULL,
    contact_kind TEXT NOT NULL,
    evidence_class TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0.0,
    eligibility_flags INTEGER NOT NULL DEFAULT 0,
    reasons_json TEXT NOT NULL DEFAULT '[]',
    decision_state TEXT NOT NULL,
    frozen_evidence_sha256 TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_targets_msg ON targets(msg_id);
CREATE INDEX IF NOT EXISTS idx_targets_state ON targets(decision_state);

CREATE TABLE IF NOT EXISTS profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL CHECK(kind IN ('smtp', 'imap')),
    label TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    tls_mode TEXT NOT NULL,
    username TEXT NOT NULL DEFAULT '',
    secret_ref TEXT NOT NULL DEFAULT '',
    rate_preset TEXT NOT NULL DEFAULT 'consumer',
    canary_verified_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS outbox_dispatches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    arf_message_id TEXT NOT NULL UNIQUE,
    dedup_key TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN (
        'DRAFT', 'REVIEW_HOLD', 'APPROVED',
        'QUEUED', 'SENDING', 'ACCEPTED', 'DEFERRED', 'REJECTED', 'DELIVERY_UNKNOWN'
    )),
    attempts INTEGER NOT NULL DEFAULT 0,
    last_smtp_code INTEGER NOT NULL DEFAULT 0,
    redacted_transcript TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    sent_at INTEGER NOT NULL DEFAULT 0
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_outbox_active_dedup
    ON outbox_dispatches(dedup_key)
    WHERE state IN ('QUEUED', 'SENDING', 'ACCEPTED', 'DELIVERY_UNKNOWN');

CREATE INDEX IF NOT EXISTS idx_outbox_target_state ON outbox_dispatches(target_id, state);

-- Cover requeue and manual overrides as well as newly composed reports.
CREATE TRIGGER IF NOT EXISTS archived_outbox_requeue
BEFORE UPDATE OF state ON outbox_dispatches
WHEN NEW.state = 'QUEUED' AND EXISTS (
    SELECT 1 FROM targets t JOIN archived_messages a ON a.msg_id = t.msg_id
    WHERE t.id = NEW.target_id
)
BEGIN
    SELECT RAISE(ABORT, 'message is archived');
END;

-- Provider decisions never overwrite the SMTP transcript or transport state.
CREATE TABLE IF NOT EXISTS case_replies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL UNIQUE,
    sender TEXT NOT NULL,
    subject TEXT NOT NULL,
    refs TEXT NOT NULL,
    excerpt TEXT NOT NULL,
    bounce INTEGER NOT NULL,
    target_id INTEGER REFERENCES targets(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS case_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    occurred_at INTEGER NOT NULL,
    action INTEGER NOT NULL CHECK(action BETWEEN 0 AND 7),
    ticket TEXT NOT NULL,
    note TEXT NOT NULL,
    reply_id INTEGER UNIQUE REFERENCES case_replies(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS case_timeline ON case_events(target_id,id);
CREATE TABLE IF NOT EXISTS submitted_forms (
    target_id INTEGER PRIMARY KEY REFERENCES targets(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS digest_members (
    outbox_id INTEGER NOT NULL REFERENCES outbox_dispatches(id) ON DELETE CASCADE,
    target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    PRIMARY KEY(outbox_id,target_id)
);
CREATE TRIGGER IF NOT EXISTS prevent_form_queue
BEFORE INSERT ON outbox_dispatches WHEN NEW.state='QUEUED' AND EXISTS(
    SELECT 1 FROM submitted_forms WHERE target_id=NEW.target_id)
BEGIN SELECT RAISE(ABORT,'form already submitted'); END;
CREATE TRIGGER IF NOT EXISTS prevent_form_retry
BEFORE UPDATE OF state ON outbox_dispatches WHEN NEW.state='QUEUED' AND EXISTS(
    SELECT 1 FROM submitted_forms WHERE target_id=NEW.target_id)
BEGIN SELECT RAISE(ABORT,'form already submitted'); END;
CREATE TABLE IF NOT EXISTS pending_imports (sha256 TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS preferences (
    name TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS whitelists (
    entry TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK(kind IN ('address', 'domain')),
    reason TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS suppressions (
    contact_or_domain TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS smtp_quota (
    profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    window_kind TEXT NOT NULL,
    bucket_start INTEGER NOT NULL,
    count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (profile_id, window_kind, bucket_start)
);

CREATE TABLE IF NOT EXISTS mailhosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL CHECK(kind IN ('direct_ingress', 'trusted_forwarder')),
    label TEXT NOT NULL,
    trusted_domains_json TEXT NOT NULL DEFAULT '[]',
    trusted_cidrs_json TEXT NOT NULL DEFAULT '[]',
    trusted_asns_json TEXT NOT NULL DEFAULT '[]',
    authserv_ids_json TEXT NOT NULL DEFAULT '[]',
    calibrated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS user_identities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email_lower TEXT NOT NULL UNIQUE,
    aliases_json TEXT NOT NULL DEFAULT '[]',
    display_name TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS imap_cursors (
    profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    folder_name TEXT NOT NULL,
    uidvalidity INTEGER NOT NULL DEFAULT 0,
    last_uid INTEGER NOT NULL DEFAULT 0,
    manual_curated_flag INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (profile_id, folder_name)
);
)SQL";

} // namespace spamsheriff::store
