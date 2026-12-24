#include "store/db.h"

#include "core/paths.h"
#include "core/sanitize.h"
#include "store/schema.h"

#include <nuski/core/json.h>

#include <charconv>
#include <unordered_map>
#include <system_error>
#include <utility>

namespace spamsheriff::store {

namespace {

struct StmtDeleter {
    void operator()(sqlite3_stmt* stmt) const noexcept {
        if (stmt != nullptr) {
            sqlite3_finalize(stmt);
        }
    }
};
using StmtPtr = std::unique_ptr<sqlite3_stmt, StmtDeleter>;

bool execSql(sqlite3* db, const char* sql, std::string* error) {
    char* errmsg = nullptr;
    const int rc = sqlite3_exec(db, sql, nullptr, nullptr, &errmsg);
    if (rc != SQLITE_OK) {
        if (error != nullptr) {
            *error = (errmsg != nullptr) ? std::string(errmsg) : std::string(sqlite3_errmsg(db));
        }
        if (errmsg != nullptr) {
            sqlite3_free(errmsg);
        }
        return false;
    }
    return true;
}

bool repairExistingDatabaseFile(const std::filesystem::path& path, std::string* error) {
    std::error_code ec;
    // A dangling link is an existing entry and must fail the no-follow check.
    if (std::filesystem::symlink_status(path, ec).type() == std::filesystem::file_type::not_found) {
        return true;
    }
    return core::repairSecureFilePermissions(path, 0600U, error);
}

bool repairSidecars(const std::filesystem::path& path, std::string* error) {
    for (const char* suffix : {"-wal", "-shm"}) {
        auto sidecar = path;
        sidecar += suffix;
        if (!repairExistingDatabaseFile(sidecar, error)) {
            return false;
        }
    }
    return true;
}

bool openDatabase(
    const std::filesystem::path& path,
    sqlite3** db,
    const char* pragmas,
    const char* schema,
    std::string& error) {
    // Reject links before SQLite can follow them, then secure newly created
    // files before publishing the store to other callers.
    if (!repairExistingDatabaseFile(path, &error) || !repairSidecars(path, &error)) {
        return false;
    }
    int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
#ifdef SQLITE_OPEN_NOFOLLOW
    flags |= SQLITE_OPEN_NOFOLLOW;
#endif
    const int rc = sqlite3_open_v2(core::pathToUtf8(path).c_str(), db, flags, nullptr);
    if (rc != SQLITE_OK || !*db) {
        error = *db ? sqlite3_errmsg(*db) : "sqlite3_open_v2 failed";
        return false;
    }
    sqlite3_busy_timeout(*db, 5000);
    return core::repairSecureFilePermissions(path, 0600U, &error) && execSql(*db, pragmas, &error) &&
           execSql(*db, schema, &error) && repairSidecars(path, &error);
}

StmtPtr prepareStmt(sqlite3* db, const char* sql, std::string* error) {
    sqlite3_stmt* raw = nullptr;
    const int rc = sqlite3_prepare_v2(db, sql, -1, &raw, nullptr);
    if (rc != SQLITE_OK) {
        if (error != nullptr) {
            *error = sqlite3_errmsg(db);
        }
        return nullptr;
    }
    return StmtPtr(raw);
}

std::string colText(sqlite3_stmt* stmt, int col) {
    const unsigned char* p = sqlite3_column_text(stmt, col);
    const int len = sqlite3_column_bytes(stmt, col);
    if (p == nullptr || len <= 0) {
        return {};
    }
    return std::string(reinterpret_cast<const char*>(p), static_cast<std::size_t>(len));
}

std::vector<uint8_t> colBlob(sqlite3_stmt* stmt, int col) {
    const void* p = sqlite3_column_blob(stmt, col);
    const int len = sqlite3_column_bytes(stmt, col);
    if (p == nullptr || len <= 0) {
        return {};
    }
    const auto* bytes = static_cast<const uint8_t*>(p);
    return std::vector<uint8_t>(bytes, bytes + len);
}

std::string encodeStringArrayJson(const std::vector<std::string>& items) {
    nuski::core::JsonValue::Array arr;
    arr.reserve(items.size());
    for (const auto& s : items) {
        arr.emplace_back(core::sanitizeUtf8(s));
    }
    nuski::core::JsonValue val(std::move(arr));
    return val.serialize();
}

std::vector<std::string> decodeStringArrayJson(std::string_view json_text) {
    std::vector<std::string> out;
    const auto parsed = nuski::core::JsonValue::parse(json_text);
    if (!parsed.has_value()) {
        return out;
    }
    const auto* arr = parsed->getIf<nuski::core::JsonValue::Array>();
    if (arr == nullptr) {
        return out;
    }
    out.reserve(arr->size());
    for (const auto& elem : *arr) {
        if (const auto* s = elem.getIf<std::string>(); s != nullptr) {
            out.push_back(*s);
        }
    }
    return out;
}

std::string encodeU32ArrayJson(const std::vector<uint32_t>& items) {
    std::string out = "[";
    for (std::size_t i = 0; i < items.size(); ++i) {
        if (i > 0) {
            out.push_back(',');
        }
        out.append(std::to_string(items[i]));
    }
    out.push_back(']');
    return out;
}

std::vector<uint32_t> decodeU32ArrayJson(std::string_view text) {
    std::vector<uint32_t> out;
    std::size_t pos = 0;
    while (pos < text.size()) {
        while (pos < text.size() && (text[pos] < '0' || text[pos] > '9')) {
            ++pos;
        }
        if (pos >= text.size()) {
            break;
        }
        std::size_t end = pos;
        while (end < text.size() && text[end] >= '0' && text[end] <= '9') {
            ++end;
        }
        uint32_t val = 0;
        const auto res = std::from_chars(text.data() + pos, text.data() + end, val);
        if (res.ec == std::errc{}) {
            out.push_back(val);
        }
        pos = end;
    }
    return out;
}

core::CidrBlockType parseCidrBlockType(std::string_view s) noexcept {
    if (s == "assigned") return core::CidrBlockType::Assigned;
    if (s == "allocated") return core::CidrBlockType::Allocated;
    if (s == "lir") return core::CidrBlockType::Lir;
    if (s == "rwhois_referred") return core::CidrBlockType::RwhoisReferred;
    return core::CidrBlockType::Unknown;
}

core::IngestSource parseIngestSource(std::string_view s) noexcept {
    if (s == "file_drop") return core::IngestSource::FileDrop;
    if (s == "paste") return core::IngestSource::Paste;
    if (s == "file_picker") return core::IngestSource::FilePicker;
    if (s == "watch_folder") return core::IngestSource::WatchFolder;
    if (s == "imap_pull") return core::IngestSource::ImapPull;
    return core::IngestSource::Cli;
}

core::IngestOriginTrust parseIngestOriginTrust(std::string_view s) noexcept {
    if (s == "user_confirmed") return core::IngestOriginTrust::UserConfirmed;
    if (s == "curated_folder") return core::IngestOriginTrust::CuratedFolder;
    return core::IngestOriginTrust::UncuratedJunk;
}

core::MessageState parseMessageState(std::string_view s) noexcept {
    if (s == "INGESTED") return core::MessageState::Ingested;
    if (s == "PARSING") return core::MessageState::Parsing;
    if (s == "ENRICHING") return core::MessageState::Enriching;
    if (s == "ANALYZED") return core::MessageState::Analyzed;
    if (s == "HELD") return core::MessageState::Held;
    if (s == "APPROVED") return core::MessageState::Approved;
    if (s == "QUEUED") return core::MessageState::Queued;
    if (s == "SENDING") return core::MessageState::Sending;
    if (s == "IGNORED") return core::MessageState::Ignored;
    if (s == "REPORTED") return core::MessageState::Reported;
    return core::MessageState::Failed;
}

core::DecisionState parseDecisionState(std::string_view s) noexcept {
    if (s == "DRAFT") return core::DecisionState::Draft;
    if (s == "REVIEW_HOLD") return core::DecisionState::ReviewHold;
    if (s == "APPROVED") return core::DecisionState::Approved;
    if (s == "QUEUED") return core::DecisionState::Queued;
    if (s == "SENDING") return core::DecisionState::Sending;
    if (s == "ACCEPTED") return core::DecisionState::Accepted;
    if (s == "DEFERRED") return core::DecisionState::Deferred;
    if (s == "REJECTED") return core::DecisionState::Rejected;
    if (s == "DELIVERY_UNKNOWN") return core::DecisionState::DeliveryUnknown;
    if (s == "SUPPRESSED") return core::DecisionState::Suppressed;
    return core::DecisionState::Skipped;
}

core::MailhostKind parseMailhostKind(std::string_view s) noexcept {
    if (s == "trusted_forwarder") return core::MailhostKind::TrustedForwarder;
    return core::MailhostKind::DirectIngress;
}

core::ProfileKind parseProfileKind(std::string_view s) noexcept {
    if (s == "imap") return core::ProfileKind::Imap;
    return core::ProfileKind::Smtp;
}

core::TlsMode parseTlsMode(std::string_view s) noexcept {
    if (s == "implicit_tls") return core::TlsMode::ImplicitTls;
    return core::TlsMode::StartTls;
}

core::TrustClass parseTrustClass(std::string_view s) noexcept {
    if (s == "TRUSTED_INGRESS") return core::TrustClass::TrustedIngress;
    if (s == "TRUSTED_FORWARDER") return core::TrustClass::TrustedForwarder;
    if (s == "INJECTION_BOUNDARY") return core::TrustClass::InjectionBoundary;
    return core::TrustClass::UntrustedBelowBoundary;
}

core::ArtifactKind parseArtifactKind(std::string_view s) noexcept {
    if (s == "ip") return core::ArtifactKind::IpAddress;
    if (s == "domain") return core::ArtifactKind::Domain;
    if (s == "url") return core::ArtifactKind::Url;
    if (s == "email") return core::ArtifactKind::EmailAddress;
    if (s == "esp_tenant") return core::ArtifactKind::EspTenant;
    if (s == "saas_resource") return core::ArtifactKind::SaasResource;
    if (s == "hash") return core::ArtifactKind::Hash;
    if (s == "phone") return core::ArtifactKind::Phone;
    if (s == "attachment_uri") return core::ArtifactKind::AttachmentUri;
    return core::ArtifactKind::Domain;
}

core::EvidenceClass parseEvidenceClass(std::string_view s) noexcept {
    if (s == "CLASS_A") return core::EvidenceClass::ClassA_TrustedIngress;
    if (s == "CLASS_B") return core::EvidenceClass::ClassB_CryptoOrAuthoritative;
    return core::EvidenceClass::ClassC_Unauthenticated;
}

core::TargetRole parseTargetRole(std::string_view s) noexcept {
    if (s == "origin_network") return core::TargetRole::OriginNetwork;
    if (s == "origin_asn") return core::TargetRole::OriginAsn;
    if (s == "esp_operator") return core::TargetRole::EspOperator;
    if (s == "compromised_host") return core::TargetRole::CompromisedHost;
    if (s == "registrar") return core::TargetRole::Registrar;
    if (s == "authoritative_dns") return core::TargetRole::AuthoritativeDns;
    if (s == "hosting_provider") return core::TargetRole::HostingProvider;
    if (s == "cdn_operator") return core::TargetRole::CdnOperator;
    if (s == "url_shortener") return core::TargetRole::UrlShortener;
    if (s == "saas_backend") return core::TargetRole::SaasBackend;
    return core::TargetRole::OriginNetwork;
}

core::ContactKind parseContactKind(std::string_view s) noexcept {
    if (s == "email_plain") return core::ContactKind::EmailPlain;
    if (s == "webform_dossier") return core::ContactKind::WebformDossier;
    return core::ContactKind::EmailArf;
}

core::MessageRecord readMessageRow(sqlite3_stmt* stmt) {
    core::MessageRecord m;
    m.id = sqlite3_column_int64(stmt, 0);
    m.sha256 = colText(stmt, 1);
    m.blob_sha256 = colText(stmt, 2);
    m.ingest_source = parseIngestSource(colText(stmt, 3));
    m.ingest_origin_trust = parseIngestOriginTrust(colText(stmt, 4));
    m.state = parseMessageState(colText(stmt, 5));
    m.cluster_id = colText(stmt, 6);
    m.arrived_at = sqlite3_column_int64(stmt, 7);
    m.subject_utf8 = colText(stmt, 8);
    m.injection_ip = colText(stmt, 9);
    m.auth_json = colText(stmt, 10);
    m.evidence_hash = colText(stmt, 11);
    m.archived = sqlite3_column_int(stmt, 12) != 0;
    return m;
}

core::TargetRecord readTargetRow(sqlite3_stmt* stmt) {
    core::TargetRecord t;
    t.id = sqlite3_column_int64(stmt, 0);
    t.msg_id = sqlite3_column_int64(stmt, 1);
    t.cluster_id = colText(stmt, 2);
    t.role = parseTargetRole(colText(stmt, 3));
    t.operator_name = colText(stmt, 4);
    t.abuse_contact = colText(stmt, 5);
    t.contact_kind = parseContactKind(colText(stmt, 6));
    t.evidence_class = parseEvidenceClass(colText(stmt, 7));
    t.confidence = sqlite3_column_double(stmt, 8);
    t.eligibility_flags = static_cast<uint64_t>(sqlite3_column_int64(stmt, 9));
    t.reasons_json = colText(stmt, 10);
    t.decision_state = parseDecisionState(colText(stmt, 11));
    t.frozen_evidence_sha256 = colText(stmt, 12);
    t.form_submitted = sqlite3_column_int(stmt, 13) != 0;
    return t;
}

core::ProfileRecord readProfileRow(sqlite3_stmt* stmt) {
    core::ProfileRecord p;
    p.id = sqlite3_column_int64(stmt, 0);
    p.kind = parseProfileKind(colText(stmt, 1));
    p.label = colText(stmt, 2);
    p.host = colText(stmt, 3);
    p.port = static_cast<uint16_t>(sqlite3_column_int(stmt, 4));
    p.tls_mode = parseTlsMode(colText(stmt, 5));
    p.username = colText(stmt, 6);
    p.secret_ref = colText(stmt, 7);
    p.rate_preset = colText(stmt, 8);
    p.canary_verified_at = sqlite3_column_int64(stmt, 9);
    return p;
}

core::OutboxDispatchRecord readOutboxRow(sqlite3_stmt* stmt) {
    core::OutboxDispatchRecord rec;
    rec.id = sqlite3_column_int64(stmt, 0);
    rec.target_id = sqlite3_column_int64(stmt, 1);
    rec.profile_id = sqlite3_column_int64(stmt, 2);
    rec.arf_message_id = colText(stmt, 3);
    rec.dedup_key = colText(stmt, 4);
    rec.state = parseDecisionState(colText(stmt, 5));
    rec.attempts = sqlite3_column_int(stmt, 6);
    rec.last_smtp_code = sqlite3_column_int(stmt, 7);
    rec.redacted_transcript = colText(stmt, 8);
    rec.created_at = sqlite3_column_int64(stmt, 9);
    rec.sent_at = sqlite3_column_int64(stmt, 10);
    return rec;
}

bool isValidPragmaIdentifier(std::string_view name) noexcept {
    if (name.empty() || name.size() > 64U) {
        return false;
    }
    for (char c : name) {
        const bool ok =
            (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_';
        if (!ok) {
            return false;
        }
    }
    return true;
}

std::optional<std::string> queryPragmaOnDb(sqlite3* db, std::string_view pragma_name) {
    if (db == nullptr || !isValidPragmaIdentifier(pragma_name)) {
        return std::nullopt;
    }
    const std::string sql = "PRAGMA " + std::string(pragma_name) + ";";
    auto stmt = prepareStmt(db, sql.c_str(), nullptr);
    if (!stmt) {
        return std::nullopt;
    }
    if (sqlite3_step(stmt.get()) == SQLITE_ROW) {
        return colText(stmt.get(), 0);
    }
    return std::nullopt;
}

void setError(std::string* out, std::string msg) {
    if (out != nullptr) {
        *out = std::move(msg);
    }
}

void clearError(std::string* out) {
    if (out != nullptr) {
        out->clear();
    }
}

thread_local const void* g_active_serial_lane = nullptr;

std::filesystem::path normalizeCanonicalPath(const std::filesystem::path& p) {
    if (p.empty()) {
        return {};
    }
    std::error_code ec;
    auto canon = std::filesystem::weakly_canonical(p, ec);
    if (!ec) {
        return canon.lexically_normal();
    }
    ec.clear();
    auto abs = std::filesystem::absolute(p, ec);
    return ec ? p.lexically_normal() : abs.lexically_normal();
}

bool normalizeCidrPrefix(
    const std::vector<uint8_t>& raw_bytes,
    uint8_t prefix_len,
    std::vector<uint8_t>& out_masked,
    std::string* error) {
    if (raw_bytes.size() == 4U) {
        if (prefix_len > 32U) {
            setError(error, "invalid IPv4 prefix_len > 32");
            return false;
        }
    } else if (raw_bytes.size() == 16U) {
        if (prefix_len > 128U) {
            setError(error, "invalid IPv6 prefix_len > 128");
            return false;
        }
    } else {
        setError(error, "prefix_bytes must be 4 bytes (IPv4) or 16 bytes (IPv6)");
        return false;
    }

    out_masked = raw_bytes;
    const std::size_t full_bytes = static_cast<std::size_t>(prefix_len) / 8U;
    const uint8_t rem_bits = static_cast<uint8_t>(prefix_len % 8U);
    if (full_bytes < out_masked.size()) {
        if (rem_bits > 0U) {
            const uint8_t mask = static_cast<uint8_t>(0xFFU << (8U - rem_bits));
            out_masked[full_bytes] &= mask;
            for (std::size_t i = full_bytes + 1U; i < out_masked.size(); ++i) {
                out_masked[i] = 0U;
            }
        } else {
            for (std::size_t i = full_bytes; i < out_masked.size(); ++i) {
                out_masked[i] = 0U;
            }
        }
    }
    return true;
}

bool isAllowedOutboxTransition(core::DecisionState from, core::DecisionState to) noexcept {
    using core::DecisionState;
    // Entry into Sending is reserved strictly for Store::claimNextOutbox(DispatchLock&).
    if (to == DecisionState::Sending) {
        return false;
    }
    switch (from) {
        case DecisionState::Draft:
            return to == DecisionState::ReviewHold || to == DecisionState::Approved;
        case DecisionState::ReviewHold:
        case DecisionState::Approved:
            return to == DecisionState::Queued;
        case DecisionState::Queued:
            return to == DecisionState::Deferred;
        case DecisionState::Sending:
            return to == DecisionState::Accepted ||
                   to == DecisionState::Deferred ||
                   to == DecisionState::Rejected ||
                   to == DecisionState::DeliveryUnknown;
        case DecisionState::Deferred:
            return to == DecisionState::Queued;
        case DecisionState::Accepted:
        case DecisionState::Rejected:
        case DecisionState::DeliveryUnknown:
        case DecisionState::Suppressed:
        case DecisionState::Skipped:
            return false;
    }
    return false;
}

bool isTerminalOverrideSourceState(core::DecisionState state) noexcept {
    using core::DecisionState;
    return state == DecisionState::Accepted ||
           state == DecisionState::DeliveryUnknown ||
           state == DecisionState::Rejected;
}

} // namespace

namespace detail {

ActiveLaneGuard::ActiveLaneGuard(const void* lane_token) noexcept
    : prev_(g_active_serial_lane) {
    g_active_serial_lane = lane_token;
}

ActiveLaneGuard::~ActiveLaneGuard() {
    g_active_serial_lane = prev_;
}

bool isOnSerialLane(const void* lane_token) noexcept {
    return lane_token != nullptr && g_active_serial_lane == lane_token;
}

} // namespace detail

// --- DispatchLock ---

DispatchLock::DispatchLock(std::filesystem::path lock_path)
    : lock_path_(std::move(lock_path)), data_dir_(lock_path_.parent_path()) {}

bool DispatchLock::tryAcquire(std::string* error) {
    return acquireImpl(false, error);
}

bool DispatchLock::acquire(std::string* error) {
    return acquireImpl(true, error);
}

bool DispatchLock::acquireImpl(bool blocking, std::string* error) {
    clearError(error);
    if (isLocked()) {
        return verifyPathIdentity(error);
    }
    if (!data_dir_.empty() && !core::ensureSecureDir(data_dir_)) {
        setError(error, "failed to secure dispatch lock directory");
        return false;
    }

    // Canonicalizing the final component would follow a substituted symlink.
    data_dir_ = normalizeCanonicalPath(data_dir_.empty() ? "." : data_dir_);
    lock_path_ = data_dir_ / lock_path_.filename();
    return lock_.acquire(lock_path_, blocking, error);
}

void DispatchLock::release() noexcept {
    lock_.release();
}

// --- Store ---

Store::~Store() {
    close();
}

bool Store::open(const std::filesystem::path& data_dir, std::string* error) {
    clearError(error);
    if (detail::isOnSerialLane(cacheLaneToken()) ||
        detail::isOnSerialLane(stateLaneToken())) {
        setError(error, "Store::open() cannot be called from a Store serial lane");
        return false;
    }
    std::lock_guard<std::mutex> outer_lock(open_close_mu_);
    closeLocked();

    if (!core::ensureSecureDir(data_dir, 0700U)) {
        setError(error, "failed to secure data directory: " + core::pathToUtf8(data_dir));
        return false;
    }

    std::filesystem::path canonical_dir = normalizeCanonicalPath(data_dir);
    {
        std::lock_guard<std::mutex> lock(lifecycle_mu_);
        data_dir_ = std::move(canonical_dir);
        closing_ = false;
        open_.store(false, std::memory_order_release);
        cache_lane_ = std::make_unique<nuski::SerialLane>(kLaneQueueCapacity);
        state_lane_ = std::make_unique<nuski::SerialLane>(kLaneQueueCapacity);
    }

    const std::filesystem::path cache_path = data_dir_ / "cache.db";
    const std::filesystem::path state_path = data_dir_ / "state.db";

    // Bootstrap on each lane before publishing an active open generation.
    // Initialize cache.db permanently as WAL + synchronous=NORMAL
    std::string cache_err;
    const bool cache_ok = submitCacheTask([this, &cache_path, &cache_err]() -> bool {
        return openDatabase(
            cache_path,
            &cache_db_,
            "PRAGMA busy_timeout = 5000;"
            "PRAGMA journal_mode = WAL;"
            "PRAGMA synchronous = NORMAL;",
            kCacheSchemaSql,
            cache_err);
    }).get();

    if (!cache_ok) {
        setError(error, "cache.db init failed: " + cache_err);
        closeLocked();
        return false;
    }

    // Initialize state.db permanently as WAL + synchronous=FULL + foreign_keys=ON
    std::string state_err;
    const bool state_ok = submitStateTask([this, &state_path, &state_err]() -> bool {
        return openDatabase(
            state_path,
            &state_db_,
            "PRAGMA busy_timeout = 5000;"
            "PRAGMA journal_mode = WAL;"
            "PRAGMA synchronous = FULL;"
            "PRAGMA foreign_keys = ON;",
            kStateSchemaSql,
            state_err);
    }).get();

    if (!state_ok) {
        setError(error, "state.db init failed: " + state_err);
        closeLocked();
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(lifecycle_mu_);
        open_generation_.fetch_add(1, std::memory_order_acq_rel);
        open_.store(true, std::memory_order_release);
    }

    return true;
}

std::optional<uint64_t> Store::activeOpenGeneration() const noexcept {
    std::lock_guard<std::mutex> lock(lifecycle_mu_);
    if (!open_.load(std::memory_order_acquire) || closing_) {
        return std::nullopt;
    }
    return open_generation_.load(std::memory_order_acquire);
}

bool Store::isOpen() const noexcept {
    if (detail::isOnSerialLane(cacheLaneToken()) ||
        detail::isOnSerialLane(stateLaneToken())) {
        return open_.load(std::memory_order_acquire);
    }
    std::lock_guard<std::mutex> lock(lifecycle_mu_);
    return open_.load(std::memory_order_acquire) && !closing_;
}

bool Store::validateDispatchLock(const DispatchLock& lock, std::string* error) const {
    if (!lock.isLocked()) {
        setError(error, "dispatch.lock must be acquired before this operation");
        return false;
    }
    std::filesystem::path expected_dir;
    if (detail::isOnSerialLane(cacheLaneToken()) ||
        detail::isOnSerialLane(stateLaneToken())) {
        expected_dir = data_dir_;
    } else {
        std::lock_guard<std::mutex> g(lifecycle_mu_);
        expected_dir = data_dir_;
    }
    const auto expected_lock = expected_dir / "dispatch.lock";
    if (lock.dataDir() != expected_dir || lock.path() != expected_lock) {
        setError(
            error,
            "dispatch.lock does not match store data directory: expected " +
                core::pathToUtf8(expected_lock) + ", got " + core::pathToUtf8(lock.path()));
        return false;
    }
    return lock.verifyPathIdentity(error);
}

void Store::close() {
    if (detail::isOnSerialLane(cacheLaneToken()) ||
        detail::isOnSerialLane(stateLaneToken())) {
        return;
    }
    std::lock_guard<std::mutex> outer_lock(open_close_mu_);
    closeLocked();
}

void Store::closeLocked() {
    std::unique_ptr<nuski::SerialLane> cache_lane;
    std::unique_ptr<nuski::SerialLane> state_lane;
    {
        std::lock_guard<std::mutex> lock(lifecycle_mu_);
        if (!cache_lane_ && !state_lane_ &&
            cache_db_ == nullptr && state_db_ == nullptr &&
            !open_.load(std::memory_order_acquire)) {
            return;
        }
        closing_ = true;
        open_generation_.fetch_add(1, std::memory_order_acq_rel);
        cache_lane = std::move(cache_lane_);
        state_lane = std::move(state_lane_);
    }

    // Drain and destroy both serial lanes completely BEFORE closing SQLite handles.
    // In-flight lane tasks execute inline via detail::isOnSerialLane() against still-open handles.
    cache_lane.reset();
    state_lane.reset();

    open_.store(false, std::memory_order_release);

    sqlite3* cache_db = nullptr;
    sqlite3* state_db = nullptr;
    {
        std::lock_guard<std::mutex> lock(lifecycle_mu_);
        cache_db = std::exchange(cache_db_, nullptr);
        state_db = std::exchange(state_db_, nullptr);
    }

    if (cache_db != nullptr) {
        sqlite3_close_v2(cache_db);
    }
    if (state_db != nullptr) {
        sqlite3_close_v2(state_db);
    }

    {
        std::lock_guard<std::mutex> lock(lifecycle_mu_);
        closing_ = false;
    }
}

std::optional<std::string> Store::queryCachePragma(std::string_view pragma_name) {
    if (!isOpen()) {
        return std::nullopt;
    }
    std::string name(pragma_name);
    return runOnCacheLane([this, &name]() {
        return queryPragmaOnDb(cache_db_, name);
    });
}

std::optional<std::string> Store::queryStatePragma(std::string_view pragma_name) {
    if (!isOpen()) {
        return std::nullopt;
    }
    std::string name(pragma_name);
    return runOnStateLane([this, &name]() {
        return queryPragmaOnDb(state_db_, name);
    });
}

bool Store::putIntelCache(const core::IntelCacheEntry& entry, std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return false;
    }
    std::string local_err;
    const bool ok = runOnCacheLane([this, &entry, &local_err]() -> bool {
        auto stmt = prepareStmt(
            cache_db_,
            "INSERT INTO intel_cache (cache_key, source, payload_json, raw_zblob, fetched_at, ttl_s) "
            "VALUES (?1, ?2, ?3, ?4, ?5, ?6) "
            "ON CONFLICT(cache_key) DO UPDATE SET "
            "source=excluded.source, payload_json=excluded.payload_json, "
            "raw_zblob=excluded.raw_zblob, fetched_at=excluded.fetched_at, ttl_s=excluded.ttl_s;",
            &local_err);
        if (!stmt) {
            return false;
        }
        const std::string safe_json = core::sanitizeUtf8(entry.payload_json);
        sqlite3_bind_text(stmt.get(), 1, entry.cache_key.c_str(), static_cast<int>(entry.cache_key.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 2, entry.source.c_str(), static_cast<int>(entry.source.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 3, safe_json.c_str(), static_cast<int>(safe_json.size()), SQLITE_TRANSIENT);
        if (entry.raw_zblob.empty()) {
            sqlite3_bind_null(stmt.get(), 4);
        } else {
            sqlite3_bind_blob(stmt.get(), 4, entry.raw_zblob.data(), static_cast<int>(entry.raw_zblob.size()), SQLITE_TRANSIENT);
        }
        sqlite3_bind_int64(stmt.get(), 5, entry.fetched_at);
        sqlite3_bind_int64(stmt.get(), 6, entry.ttl_s);

        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(cache_db_);
            return false;
        }
        return true;
    });

    if (!ok) {
        setError(error, std::move(local_err));
    }
    return ok;
}

std::optional<core::IntelCacheEntry> Store::getIntelCache(std::string_view cache_key) {
    if (!isOpen()) {
        return std::nullopt;
    }
    std::string key(cache_key);
    return runOnCacheLane([this, &key]() -> std::optional<core::IntelCacheEntry> {
        auto stmt = prepareStmt(
            cache_db_,
            "SELECT cache_key, source, payload_json, raw_zblob, fetched_at, ttl_s "
            "FROM intel_cache WHERE cache_key = ?1;",
            nullptr);
        if (!stmt) {
            return std::nullopt;
        }
        sqlite3_bind_text(stmt.get(), 1, key.c_str(), static_cast<int>(key.size()), SQLITE_TRANSIENT);
        if (sqlite3_step(stmt.get()) != SQLITE_ROW) {
            return std::nullopt;
        }
        core::IntelCacheEntry entry;
        entry.cache_key = colText(stmt.get(), 0);
        entry.source = colText(stmt.get(), 1);
        entry.payload_json = colText(stmt.get(), 2);
        entry.raw_zblob = colBlob(stmt.get(), 3);
        entry.fetched_at = sqlite3_column_int64(stmt.get(), 4);
        entry.ttl_s = sqlite3_column_int64(stmt.get(), 5);
        return entry;
    });
}

bool Store::putCidrCache(const core::CidrCacheEntry& entry, std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return false;
    }

    std::vector<uint8_t> masked_prefix;
    if (!normalizeCidrPrefix(entry.prefix_bytes, entry.prefix_len, masked_prefix, error)) {
        return false;
    }

    std::string local_err;
    const bool ok = runOnCacheLane([this, &entry, &masked_prefix, &local_err]() -> bool {
        auto stmt = prepareStmt(
            cache_db_,
            "INSERT INTO cidr_cache "
            "(prefix_bytes, prefix_len, asn, rir, block_type, org_name, abuse_emails_json, fetched_at, ttl_s) "
            "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) "
            "ON CONFLICT(prefix_bytes, prefix_len) DO UPDATE SET "
            "asn=excluded.asn, rir=excluded.rir, block_type=excluded.block_type, "
            "org_name=excluded.org_name, abuse_emails_json=excluded.abuse_emails_json, "
            "fetched_at=excluded.fetched_at, ttl_s=excluded.ttl_s;",
            &local_err);
        if (!stmt) {
            return false;
        }
        sqlite3_bind_blob(stmt.get(), 1, masked_prefix.data(), static_cast<int>(masked_prefix.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt.get(), 2, static_cast<int>(entry.prefix_len));
        sqlite3_bind_int64(stmt.get(), 3, static_cast<int64_t>(entry.asn));
        sqlite3_bind_text(stmt.get(), 4, entry.rir.c_str(), static_cast<int>(entry.rir.size()), SQLITE_TRANSIENT);
        const std::string_view bt = core::toString(entry.block_type);
        sqlite3_bind_text(stmt.get(), 5, bt.data(), static_cast<int>(bt.size()), SQLITE_TRANSIENT);
        const std::string safe_org = core::sanitizeUtf8(entry.org_name);
        sqlite3_bind_text(stmt.get(), 6, safe_org.c_str(), static_cast<int>(safe_org.size()), SQLITE_TRANSIENT);
        const std::string emails_json = encodeStringArrayJson(entry.abuse_emails);
        sqlite3_bind_text(stmt.get(), 7, emails_json.c_str(), static_cast<int>(emails_json.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt.get(), 8, entry.fetched_at);
        sqlite3_bind_int64(stmt.get(), 9, entry.ttl_s);

        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(cache_db_);
            return false;
        }
        return true;
    });

    if (!ok) {
        setError(error, std::move(local_err));
    }
    return ok;
}

std::optional<core::CidrCacheEntry> Store::getCidrCache(
    const std::vector<uint8_t>& prefix_bytes,
    uint8_t prefix_len) {
    if (!isOpen()) {
        return std::nullopt;
    }
    std::vector<uint8_t> masked_prefix;
    if (!normalizeCidrPrefix(prefix_bytes, prefix_len, masked_prefix, nullptr)) {
        return std::nullopt;
    }
    return runOnCacheLane([this, &masked_prefix, prefix_len]() -> std::optional<core::CidrCacheEntry> {
        auto stmt = prepareStmt(
            cache_db_,
            "SELECT prefix_bytes, prefix_len, asn, rir, block_type, org_name, abuse_emails_json, fetched_at, ttl_s "
            "FROM cidr_cache WHERE prefix_bytes = ?1 AND prefix_len = ?2;",
            nullptr);
        if (!stmt) {
            return std::nullopt;
        }
        sqlite3_bind_blob(stmt.get(), 1, masked_prefix.data(), static_cast<int>(masked_prefix.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt.get(), 2, static_cast<int>(prefix_len));
        if (sqlite3_step(stmt.get()) != SQLITE_ROW) {
            return std::nullopt;
        }
        core::CidrCacheEntry e;
        e.prefix_bytes = colBlob(stmt.get(), 0);
        e.prefix_len = static_cast<uint8_t>(sqlite3_column_int(stmt.get(), 1));
        e.asn = static_cast<uint32_t>(sqlite3_column_int64(stmt.get(), 2));
        e.rir = colText(stmt.get(), 3);
        e.block_type = parseCidrBlockType(colText(stmt.get(), 4));
        e.org_name = colText(stmt.get(), 5);
        e.abuse_emails = decodeStringArrayJson(colText(stmt.get(), 6));
        e.fetched_at = sqlite3_column_int64(stmt.get(), 7);
        e.ttl_s = sqlite3_column_int64(stmt.get(), 8);
        return e;
    });
}

std::vector<core::CidrCacheEntry> Store::listCidrCache() {
    if (!isOpen()) {
        return {};
    }
    return runOnCacheLane([this]() -> std::vector<core::CidrCacheEntry> {
        std::vector<core::CidrCacheEntry> out;
        auto stmt = prepareStmt(
            cache_db_,
            "SELECT prefix_bytes, prefix_len, asn, rir, block_type, org_name, abuse_emails_json, fetched_at, ttl_s "
            "FROM cidr_cache;",
            nullptr);
        if (!stmt) {
            return out;
        }
        while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
            core::CidrCacheEntry e;
            e.prefix_bytes = colBlob(stmt.get(), 0);
            e.prefix_len = static_cast<uint8_t>(sqlite3_column_int(stmt.get(), 1));
            e.asn = static_cast<uint32_t>(sqlite3_column_int64(stmt.get(), 2));
            e.rir = colText(stmt.get(), 3);
            e.block_type = parseCidrBlockType(colText(stmt.get(), 4));
            e.org_name = colText(stmt.get(), 5);
            e.abuse_emails = decodeStringArrayJson(colText(stmt.get(), 6));
            e.fetched_at = sqlite3_column_int64(stmt.get(), 7);
            e.ttl_s = sqlite3_column_int64(stmt.get(), 8);
            out.push_back(std::move(e));
        }
        return out;
    });
}

std::optional<int64_t> Store::insertMessage(const core::MessageRecord& msg, std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return std::nullopt;
    }
    std::string local_err;
    auto res = runOnStateLane([this, &msg, &local_err]() -> std::optional<int64_t> {
        auto stmt = prepareStmt(
            state_db_,
            "INSERT INTO messages "
            "(sha256, blob_sha256, ingest_source, ingest_origin_trust, state, cluster_id, "
            " arrived_at, subject_utf8, injection_ip, auth_json, evidence_hash) "
            "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11);",
            &local_err);
        if (!stmt) {
            return std::nullopt;
        }
        const std::string_view src = core::toString(msg.ingest_source);
        const std::string_view trust = core::toString(msg.ingest_origin_trust);
        const std::string_view st = core::toString(msg.state);
        const std::string safe_subj = core::sanitizeUtf8(msg.subject_utf8);
        const std::string safe_auth = core::sanitizeUtf8(msg.auth_json);

        sqlite3_bind_text(stmt.get(), 1, msg.sha256.c_str(), static_cast<int>(msg.sha256.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 2, msg.blob_sha256.c_str(), static_cast<int>(msg.blob_sha256.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 3, src.data(), static_cast<int>(src.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 4, trust.data(), static_cast<int>(trust.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 5, st.data(), static_cast<int>(st.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 6, msg.cluster_id.c_str(), static_cast<int>(msg.cluster_id.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt.get(), 7, msg.arrived_at);
        sqlite3_bind_text(stmt.get(), 8, safe_subj.c_str(), static_cast<int>(safe_subj.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 9, msg.injection_ip.c_str(), static_cast<int>(msg.injection_ip.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 10, safe_auth.c_str(), static_cast<int>(safe_auth.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 11, msg.evidence_hash.c_str(), static_cast<int>(msg.evidence_hash.size()), SQLITE_TRANSIENT);

        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(state_db_);
            return std::nullopt;
        }
        return sqlite3_last_insert_rowid(state_db_);
    });

    if (!res.has_value()) {
        setError(error, std::move(local_err));
    }
    return res;
}

std::optional<core::MessageRecord> Store::getMessageBySha256(std::string_view sha256) {
    if (!isOpen()) {
        return std::nullopt;
    }
    std::string key(sha256);
    return runOnStateLane([this, &key]() -> std::optional<core::MessageRecord> {
        auto stmt = prepareStmt(
            state_db_,
            "SELECT id, sha256, blob_sha256, ingest_source, ingest_origin_trust, state, cluster_id, "
            "arrived_at, subject_utf8, injection_ip, auth_json, evidence_hash, "
            "EXISTS(SELECT 1 FROM archived_messages a WHERE a.msg_id=messages.id) "
            "FROM messages WHERE sha256 = ?1;",
            nullptr);
        if (!stmt) {
            return std::nullopt;
        }
        sqlite3_bind_text(stmt.get(), 1, key.c_str(), static_cast<int>(key.size()), SQLITE_TRANSIENT);
        if (sqlite3_step(stmt.get()) != SQLITE_ROW) {
            return std::nullopt;
        }
        return readMessageRow(stmt.get());
    });
}

std::optional<int64_t> Store::insertTarget(const core::TargetRecord& target, std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return std::nullopt;
    }
    std::string local_err;
    auto res = runOnStateLane([this, &target, &local_err]() -> std::optional<int64_t> {
        auto stmt = prepareStmt(
            state_db_,
            "INSERT INTO targets "
            "(msg_id, cluster_id, role, operator_name, abuse_contact, contact_kind, "
            " evidence_class, confidence, eligibility_flags, reasons_json, decision_state, frozen_evidence_sha256) "
            "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12);",
            &local_err);
        if (!stmt) {
            return std::nullopt;
        }
        const std::string_view role = core::toString(target.role);
        const std::string_view ck = core::toString(target.contact_kind);
        const std::string_view ec = core::toString(target.evidence_class);
        const std::string_view ds = core::toString(target.decision_state);
        const std::string safe_op = core::sanitizeUtf8(target.operator_name);
        const std::string safe_reasons = core::sanitizeUtf8(target.reasons_json);

        sqlite3_bind_int64(stmt.get(), 1, target.msg_id);
        sqlite3_bind_text(stmt.get(), 2, target.cluster_id.c_str(), static_cast<int>(target.cluster_id.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 3, role.data(), static_cast<int>(role.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 4, safe_op.c_str(), static_cast<int>(safe_op.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 5, target.abuse_contact.c_str(), static_cast<int>(target.abuse_contact.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 6, ck.data(), static_cast<int>(ck.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 7, ec.data(), static_cast<int>(ec.size()), SQLITE_TRANSIENT);
        sqlite3_bind_double(stmt.get(), 8, target.confidence);
        sqlite3_bind_int64(stmt.get(), 9, static_cast<int64_t>(target.eligibility_flags));
        sqlite3_bind_text(stmt.get(), 10, safe_reasons.c_str(), static_cast<int>(safe_reasons.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 11, ds.data(), static_cast<int>(ds.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 12, target.frozen_evidence_sha256.c_str(), static_cast<int>(target.frozen_evidence_sha256.size()), SQLITE_TRANSIENT);

        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(state_db_);
            return std::nullopt;
        }
        return sqlite3_last_insert_rowid(state_db_);
    });

    if (!res.has_value()) {
        setError(error, std::move(local_err));
    }
    return res;
}

std::optional<int64_t> Store::insertProfile(const core::ProfileRecord& profile, std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return std::nullopt;
    }
    std::string local_err;
    auto res = runOnStateLane([this, &profile, &local_err]() -> std::optional<int64_t> {
        auto stmt = prepareStmt(
            state_db_,
            "INSERT INTO profiles "
            "(kind, label, host, port, tls_mode, username, secret_ref, rate_preset, canary_verified_at) "
            "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9);",
            &local_err);
        if (!stmt) {
            return std::nullopt;
        }
        const std::string_view kind = core::toString(profile.kind);
        const std::string_view tls = core::toString(profile.tls_mode);
        const std::string safe_label = core::sanitizeUtf8(profile.label);

        sqlite3_bind_text(stmt.get(), 1, kind.data(), static_cast<int>(kind.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 2, safe_label.c_str(), static_cast<int>(safe_label.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 3, profile.host.c_str(), static_cast<int>(profile.host.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt.get(), 4, static_cast<int>(profile.port));
        sqlite3_bind_text(stmt.get(), 5, tls.data(), static_cast<int>(tls.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 6, profile.username.c_str(), static_cast<int>(profile.username.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 7, profile.secret_ref.c_str(), static_cast<int>(profile.secret_ref.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 8, profile.rate_preset.c_str(), static_cast<int>(profile.rate_preset.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt.get(), 9, profile.canary_verified_at);

        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(state_db_);
            return std::nullopt;
        }
        return sqlite3_last_insert_rowid(state_db_);
    });

    if (!res.has_value()) {
        setError(error, std::move(local_err));
    }
    return res;
}

std::optional<core::ProfileRecord> Store::getProfile(int64_t profile_id) {
    if (!isOpen()) {
        return std::nullopt;
    }
    return runOnStateLane([this, profile_id]() -> std::optional<core::ProfileRecord> {
        auto stmt = prepareStmt(
            state_db_,
            "SELECT id, kind, label, host, port, tls_mode, username, secret_ref, rate_preset, canary_verified_at "
            "FROM profiles WHERE id = ?1;",
            nullptr);
        if (!stmt) {
            return std::nullopt;
        }
        sqlite3_bind_int64(stmt.get(), 1, profile_id);
        if (sqlite3_step(stmt.get()) != SQLITE_ROW) {
            return std::nullopt;
        }
        core::ProfileRecord p;
        p.id = sqlite3_column_int64(stmt.get(), 0);
        p.kind = parseProfileKind(colText(stmt.get(), 1));
        p.label = colText(stmt.get(), 2);
        p.host = colText(stmt.get(), 3);
        p.port = static_cast<uint16_t>(sqlite3_column_int(stmt.get(), 4));
        p.tls_mode = parseTlsMode(colText(stmt.get(), 5));
        p.username = colText(stmt.get(), 6);
        p.secret_ref = colText(stmt.get(), 7);
        p.rate_preset = colText(stmt.get(), 8);
        p.canary_verified_at = sqlite3_column_int64(stmt.get(), 9);
        return p;
    });
}

bool Store::upsertImapCursor(const core::ImapCursorRecord& cursor, std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return false;
    }
    std::string local_err;
    const bool ok = runOnStateLane([this, &cursor, &local_err]() -> bool {
        auto stmt = prepareStmt(
            state_db_,
            "INSERT INTO imap_cursors (profile_id, folder_name, uidvalidity, last_uid, manual_curated_flag) "
            "VALUES (?1, ?2, ?3, ?4, ?5) "
            "ON CONFLICT(profile_id, folder_name) DO UPDATE SET "
            "uidvalidity=excluded.uidvalidity, last_uid=excluded.last_uid, "
            "manual_curated_flag=excluded.manual_curated_flag;",
            &local_err);
        if (!stmt) {
            return false;
        }
        const std::string safe_folder = core::sanitizeUtf8(cursor.folder_name);
        sqlite3_bind_int64(stmt.get(), 1, cursor.profile_id);
        sqlite3_bind_text(stmt.get(), 2, safe_folder.c_str(), static_cast<int>(safe_folder.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt.get(), 3, static_cast<int64_t>(cursor.uidvalidity));
        sqlite3_bind_int64(stmt.get(), 4, static_cast<int64_t>(cursor.last_uid));
        sqlite3_bind_int(stmt.get(), 5, cursor.manual_curated_flag ? 1 : 0);

        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(state_db_);
            return false;
        }
        return true;
    });

    if (!ok) {
        setError(error, std::move(local_err));
    }
    return ok;
}

std::optional<core::ImapCursorRecord> Store::getImapCursor(
    int64_t profile_id,
    std::string_view folder_name) {
    if (!isOpen()) {
        return std::nullopt;
    }
    std::string folder(folder_name);
    return runOnStateLane([this, profile_id, &folder]() -> std::optional<core::ImapCursorRecord> {
        auto stmt = prepareStmt(
            state_db_,
            "SELECT profile_id, folder_name, uidvalidity, last_uid, manual_curated_flag "
            "FROM imap_cursors WHERE profile_id = ?1 AND folder_name = ?2;",
            nullptr);
        if (!stmt) {
            return std::nullopt;
        }
        sqlite3_bind_int64(stmt.get(), 1, profile_id);
        sqlite3_bind_text(stmt.get(), 2, folder.c_str(), static_cast<int>(folder.size()), SQLITE_TRANSIENT);
        if (sqlite3_step(stmt.get()) != SQLITE_ROW) {
            return std::nullopt;
        }
        core::ImapCursorRecord c;
        c.profile_id = sqlite3_column_int64(stmt.get(), 0);
        c.folder_name = colText(stmt.get(), 1);
        c.uidvalidity = static_cast<uint32_t>(sqlite3_column_int64(stmt.get(), 2));
        c.last_uid = static_cast<uint32_t>(sqlite3_column_int64(stmt.get(), 3));
        c.manual_curated_flag = (sqlite3_column_int(stmt.get(), 4) != 0);
        return c;
    });
}

std::optional<int64_t> Store::insertMailhost(const core::MailhostRecord& mh, std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return std::nullopt;
    }
    std::string local_err;
    auto res = runOnStateLane([this, &mh, &local_err]() -> std::optional<int64_t> {
        auto stmt = prepareStmt(
            state_db_,
            "INSERT INTO mailhosts "
            "(kind, label, trusted_domains_json, trusted_cidrs_json, trusted_asns_json, authserv_ids_json, calibrated_at) "
            "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7);",
            &local_err);
        if (!stmt) {
            return std::nullopt;
        }
        const std::string_view kind = core::toString(mh.kind);
        const std::string safe_label = core::sanitizeUtf8(mh.label);
        const std::string doms = encodeStringArrayJson(mh.trusted_domains);
        const std::string cidrs = encodeStringArrayJson(mh.trusted_cidrs);
        const std::string asns = encodeU32ArrayJson(mh.trusted_asns);
        const std::string auths = encodeStringArrayJson(mh.authserv_ids);

        sqlite3_bind_text(stmt.get(), 1, kind.data(), static_cast<int>(kind.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 2, safe_label.c_str(), static_cast<int>(safe_label.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 3, doms.c_str(), static_cast<int>(doms.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 4, cidrs.c_str(), static_cast<int>(cidrs.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 5, asns.c_str(), static_cast<int>(asns.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 6, auths.c_str(), static_cast<int>(auths.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt.get(), 7, mh.calibrated_at);

        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(state_db_);
            return std::nullopt;
        }
        return sqlite3_last_insert_rowid(state_db_);
    });

    if (!res.has_value()) {
        setError(error, std::move(local_err));
    }
    return res;
}

std::vector<core::MailhostRecord> Store::listMailhosts() {
    if (!isOpen()) {
        return {};
    }
    return runOnStateLane([this]() -> std::vector<core::MailhostRecord> {
        std::vector<core::MailhostRecord> out;
        auto stmt = prepareStmt(
            state_db_,
            "SELECT id, kind, label, trusted_domains_json, trusted_cidrs_json, "
            "trusted_asns_json, authserv_ids_json, calibrated_at FROM mailhosts ORDER BY id ASC;",
            nullptr);
        if (!stmt) {
            return out;
        }
        while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
            core::MailhostRecord mh;
            mh.id = sqlite3_column_int64(stmt.get(), 0);
            mh.kind = parseMailhostKind(colText(stmt.get(), 1));
            mh.label = colText(stmt.get(), 2);
            mh.trusted_domains = decodeStringArrayJson(colText(stmt.get(), 3));
            mh.trusted_cidrs = decodeStringArrayJson(colText(stmt.get(), 4));
            mh.trusted_asns = decodeU32ArrayJson(colText(stmt.get(), 5));
            mh.authserv_ids = decodeStringArrayJson(colText(stmt.get(), 6));
            mh.calibrated_at = sqlite3_column_int64(stmt.get(), 7);
            out.push_back(std::move(mh));
        }
        return out;
    });
}

std::optional<int64_t> Store::insertUserIdentity(
    const core::UserIdentityRecord& identity,
    std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return std::nullopt;
    }
    std::string local_err;
    auto res = runOnStateLane([this, &identity, &local_err]() -> std::optional<int64_t> {
        auto stmt = prepareStmt(
            state_db_,
            "INSERT INTO user_identities (email_lower, aliases_json, display_name) "
            "VALUES (?1, ?2, ?3);",
            &local_err);
        if (!stmt) {
            return std::nullopt;
        }
        const std::string lower_email = core::toLowerAscii(core::sanitizeUtf8(identity.email_lower));
        const std::string aliases = encodeStringArrayJson(identity.aliases);
        const std::string safe_name = core::sanitizeUtf8(identity.display_name);

        sqlite3_bind_text(stmt.get(), 1, lower_email.c_str(), static_cast<int>(lower_email.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 2, aliases.c_str(), static_cast<int>(aliases.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 3, safe_name.c_str(), static_cast<int>(safe_name.size()), SQLITE_TRANSIENT);

        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(state_db_);
            return std::nullopt;
        }
        return sqlite3_last_insert_rowid(state_db_);
    });

    if (!res.has_value()) {
        setError(error, std::move(local_err));
    }
    return res;
}

std::vector<core::UserIdentityRecord> Store::listUserIdentities() {
    if (!isOpen()) {
        return {};
    }
    return runOnStateLane([this]() -> std::vector<core::UserIdentityRecord> {
        std::vector<core::UserIdentityRecord> out;
        auto stmt = prepareStmt(
            state_db_,
            "SELECT id, email_lower, aliases_json, display_name FROM user_identities ORDER BY id ASC;",
            nullptr);
        if (!stmt) {
            return out;
        }
        while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
            core::UserIdentityRecord r;
            r.id = sqlite3_column_int64(stmt.get(), 0);
            r.email_lower = colText(stmt.get(), 1);
            r.aliases = decodeStringArrayJson(colText(stmt.get(), 2));
            r.display_name = colText(stmt.get(), 3);
            out.push_back(std::move(r));
        }
        return out;
    });
}

bool Store::stateTransaction(const std::function<bool()>& operation, std::string* error) {
    clearError(error);
    return runOnStateLane(
        [&] {
            if (!execSql(state_db_, "BEGIN IMMEDIATE", error)) return false;
            struct Rollback {
                sqlite3* db;
                ~Rollback() {
                    if (db) (void)execSql(db, "ROLLBACK", nullptr);
                }
            } rollback{state_db_};
            if (!operation() || !execSql(state_db_, "COMMIT", error)) return false;
            rollback.db = nullptr;
            return true;
        },
        error);
}

static bool finishWrite(sqlite3* db, sqlite3_stmt* stmt, std::string* error) {
    if (sqlite3_step(stmt) == SQLITE_DONE) return true;
    setError(error, sqlite3_errmsg(db));
    return false;
}

bool Store::updateMessageState(int64_t msg_id, core::MessageState state, std::string* error) {
    clearError(error);
    return runOnStateLane(
        [&] {
            auto stmt = prepareStmt(state_db_, "UPDATE messages SET state=?1 WHERE id=?2", error);
            if (!stmt) return false;
            const auto value = core::toString(state);
            sqlite3_bind_text(stmt.get(), 1, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT);
            sqlite3_bind_int64(stmt.get(), 2, msg_id);
            if (!finishWrite(state_db_, stmt.get(), error)) return false;
            if (sqlite3_changes(state_db_)) return true;
            setError(error, "message not found");
            return false;
        },
        error);
}

bool Store::setMessagesArchived(const std::vector<int64_t>& ids, bool archived, std::string* error) {
    // Guard both the targets (including digest members) and the real SMTP outbox.
    // A stale selection or a new send rolls back the whole action, including Undo.
    return stateTransaction(
        [&] {
            auto stmt = prepareStmt(
                state_db_,
                archived
                    ? "INSERT OR IGNORE INTO archived_messages(msg_id) SELECT id FROM messages WHERE id=?1 "
                      "AND NOT EXISTS (SELECT 1 FROM targets t LEFT JOIN outbox_dispatches o ON o.target_id=t.id "
                      "WHERE t.msg_id=?1 AND (t.decision_state IN ('QUEUED','SENDING') OR o.state IN "
                      "('QUEUED','SENDING')))"
                    : "DELETE FROM archived_messages WHERE msg_id=?1 AND EXISTS "
                      "(SELECT 1 FROM messages WHERE id=?1 AND blob_sha256!='')",
                error);
            if (!stmt) return false;
            for (const auto id : ids) {
                sqlite3_reset(stmt.get());
                sqlite3_bind_int64(stmt.get(), 1, id);
                if (!finishWrite(state_db_, stmt.get(), error)) return false;
                if (!sqlite3_changes(state_db_)) {
                    setError(error, "Selection changed, reporting started or the original was removed.");
                    return false;
                }
            }
            return true;
        },
        error);
}

bool Store::deleteMessage(int64_t msg_id, std::string* error) {
    return stateTransaction(
        [&] {
            const auto msg = getMessageById(msg_id);
            if (!msg) {
                setError(error, "message not found");
                return false;
            }
            // Only the representative target of a coalesced digest owns an outbox row.
            auto del =
                prepareStmt(state_db_,
                            "DELETE FROM messages WHERE id=?1 AND NOT EXISTS ("
                            "SELECT 1 FROM targets t LEFT JOIN outbox_dispatches o ON o.target_id=t.id "
                            "WHERE t.msg_id=?1 AND (t.decision_state IN ('QUEUED','SENDING') "
                            "OR o.state IN ('QUEUED','SENDING')))",
                            error);
            if (!del) return false;
            sqlite3_bind_int64(del.get(), 1, msg_id);
            if (!finishWrite(state_db_, del.get(), error)) return false;
            if (!sqlite3_changes(state_db_)) {
                setError(error, "message has queued or sending dispatches");
                return false;
            }
            if (msg->cluster_id.empty()) return true;
            for (const char* sql :
                 {"UPDATE campaigns SET msg_count=(SELECT COUNT(*) FROM messages WHERE cluster_id=?1) "
                  "WHERE cluster_id=?1",
                  "DELETE FROM campaigns WHERE cluster_id=?1 AND msg_count=0"}) {
                auto stmt = prepareStmt(state_db_, sql, error);
                if (!stmt) return false;
                sqlite3_bind_text(stmt.get(), 1, msg->cluster_id.c_str(), -1, SQLITE_TRANSIENT);
                if (!finishWrite(state_db_, stmt.get(), error)) return false;
            }
            return true;
        },
        error);
}

bool Store::addWhitelist(std::string_view entry, std::string_view kind, std::string_view reason,
                         int64_t created_at, std::string* error) {
    clearError(error);
    if (entry.empty() || entry.find(char{}) != entry.npos || (kind != "address" && kind != "domain") ||
        (kind == "address") != (entry.find('@') != entry.npos)) {
        setError(error, "invalid whitelist entry or kind");
        return false;
    }
    return runOnStateLane(
        [&] {
            auto stmt = prepareStmt(state_db_,
                                    "INSERT INTO whitelists(entry,kind,reason,created_at) VALUES(?1,?2,?3,?4) "
                                    "ON CONFLICT(entry) DO UPDATE SET kind=excluded.kind,reason=excluded.reason,"
                                    "created_at=excluded.created_at",
                                    error);
            if (!stmt) return false;
            const auto key = core::toLowerAscii(entry);
            const auto safe = core::sanitizeUtf8(reason);
            sqlite3_bind_text(stmt.get(), 1, key.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt.get(), 2, kind.data(), static_cast<int>(kind.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt.get(), 3, safe.c_str(), static_cast<int>(safe.size()), SQLITE_TRANSIENT);
            sqlite3_bind_int64(stmt.get(), 4, created_at);
            return finishWrite(state_db_, stmt.get(), error);
        },
        error);
}

bool Store::removeWhitelist(std::string_view entry, std::string* error) {
    clearError(error);
    return runOnStateLane(
        [&] {
            auto stmt = prepareStmt(state_db_, "DELETE FROM whitelists WHERE entry=?1", error);
            if (!stmt) return false;
            const auto key = core::toLowerAscii(entry);
            sqlite3_bind_text(stmt.get(), 1, key.data(), static_cast<int>(key.size()), SQLITE_TRANSIENT);
            return finishWrite(state_db_, stmt.get(), error);
        },
        error);
}

bool Store::isWhitelistedEntry(std::string_view entry) {
    return runOnStateLane([&] {
        auto stmt = prepareStmt(state_db_, "SELECT 1 FROM whitelists WHERE entry=?1", nullptr);
        if (!stmt) return false;
        const auto key = core::toLowerAscii(entry);
        sqlite3_bind_text(stmt.get(), 1, key.data(), static_cast<int>(key.size()), SQLITE_TRANSIENT);
        return sqlite3_step(stmt.get()) == SQLITE_ROW;
    });
}

std::vector<Store::WhitelistRecord> Store::listWhitelist() {
    return runOnStateLane([&] {
        std::vector<WhitelistRecord> rows;
        auto stmt =
            prepareStmt(state_db_, "SELECT entry,kind,reason,created_at FROM whitelists ORDER BY entry", nullptr);
        while (stmt && sqlite3_step(stmt.get()) == SQLITE_ROW) {
            rows.push_back({colText(stmt.get(), 0), colText(stmt.get(), 1), colText(stmt.get(), 2),
                            sqlite3_column_int64(stmt.get(), 3)});
        }
        return rows;
    });
}

bool Store::addSuppression(
    std::string_view contact_or_domain,
    std::string_view kind,
    std::string_view reason,
    int64_t created_at,
    std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return false;
    }
    std::string contact = core::toLowerAscii(core::sanitizeUtf8(contact_or_domain));
    std::string k(kind);
    std::string r = core::sanitizeUtf8(reason);
    std::string local_err;
    const bool ok = runOnStateLane([this, &contact, &k, &r, created_at, &local_err]() -> bool {
        auto stmt = prepareStmt(
            state_db_,
            "INSERT INTO suppressions (contact_or_domain, kind, reason, created_at) "
            "VALUES (?1, ?2, ?3, ?4) "
            "ON CONFLICT(contact_or_domain) DO UPDATE SET "
            "kind=excluded.kind, reason=excluded.reason, created_at=excluded.created_at;",
            &local_err);
        if (!stmt) {
            return false;
        }
        sqlite3_bind_text(stmt.get(), 1, contact.c_str(), static_cast<int>(contact.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 2, k.c_str(), static_cast<int>(k.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 3, r.c_str(), static_cast<int>(r.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt.get(), 4, created_at);
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(state_db_);
            return false;
        }
        return true;
    });

    if (!ok) {
        setError(error, std::move(local_err));
    }
    return ok;
}

bool Store::isSuppressed(std::string_view contact_or_domain) {
    if (!isOpen()) {
        return false;
    }
    std::string key = core::toLowerAscii(contact_or_domain);
    return runOnStateLane([this, &key]() -> bool {
        auto stmt = prepareStmt(
            state_db_,
            "SELECT 1 FROM suppressions WHERE contact_or_domain = ?1 LIMIT 1;",
            nullptr);
        if (!stmt) {
            return false;
        }
        sqlite3_bind_text(stmt.get(), 1, key.c_str(), static_cast<int>(key.size()), SQLITE_TRANSIENT);
        return sqlite3_step(stmt.get()) == SQLITE_ROW;
    });
}

bool Store::incrementSmtpQuota(
    int64_t profile_id,
    std::string_view window_kind,
    int64_t bucket_start,
    int64_t delta,
    std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return false;
    }
    std::string wk(window_kind);
    std::string local_err;
    const bool ok = runOnStateLane([this, profile_id, &wk, bucket_start, delta, &local_err]() -> bool {
        auto stmt = prepareStmt(
            state_db_,
            "INSERT INTO smtp_quota (profile_id, window_kind, bucket_start, count) "
            "VALUES (?1, ?2, ?3, ?4) "
            "ON CONFLICT(profile_id, window_kind, bucket_start) DO UPDATE SET "
            "count = smtp_quota.count + excluded.count;",
            &local_err);
        if (!stmt) {
            return false;
        }
        sqlite3_bind_int64(stmt.get(), 1, profile_id);
        sqlite3_bind_text(stmt.get(), 2, wk.c_str(), static_cast<int>(wk.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt.get(), 3, bucket_start);
        sqlite3_bind_int64(stmt.get(), 4, delta);
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(state_db_);
            return false;
        }
        return true;
    });

    if (!ok) {
        setError(error, std::move(local_err));
    }
    return ok;
}

int64_t Store::getSmtpQuota(
    int64_t profile_id,
    std::string_view window_kind,
    int64_t bucket_start) {
    if (!isOpen()) {
        return 0;
    }
    std::string wk(window_kind);
    return runOnStateLane([this, profile_id, &wk, bucket_start]() -> int64_t {
        auto stmt = prepareStmt(
            state_db_,
            "SELECT count FROM smtp_quota WHERE profile_id = ?1 AND window_kind = ?2 AND bucket_start = ?3;",
            nullptr);
        if (!stmt) {
            return 0;
        }
        sqlite3_bind_int64(stmt.get(), 1, profile_id);
        sqlite3_bind_text(stmt.get(), 2, wk.c_str(), static_cast<int>(wk.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt.get(), 3, bucket_start);
        if (sqlite3_step(stmt.get()) == SQLITE_ROW) {
            return sqlite3_column_int64(stmt.get(), 0);
        }
        return 0;
    });
}

std::optional<int64_t> Store::enqueueOutbox(
    const core::OutboxDispatchRecord& rec,
    std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return std::nullopt;
    }
    if (rec.state == core::DecisionState::Sending) {
        setError(
            error,
            "cannot enqueue outbox record directly into SENDING state; use claimNextOutbox()");
        return std::nullopt;
    }
    std::string local_err;
    auto res = runOnStateLane([this, &rec, &local_err]() -> std::optional<int64_t> {
        auto stmt = prepareStmt(
            state_db_,
            "INSERT INTO outbox_dispatches "
            "(target_id, profile_id, arf_message_id, dedup_key, state, attempts, "
            " last_smtp_code, redacted_transcript, created_at, sent_at) "
            "SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10 WHERE NOT EXISTS ("
            "SELECT 1 FROM targets t JOIN messages m ON m.id=t.msg_id "
            "WHERE t.id=?1 AND ?5='QUEUED' AND (m.state='IGNORED' OR EXISTS ("
            "SELECT 1 FROM archived_messages a WHERE a.msg_id=m.id)));",
            &local_err);
        if (!stmt) {
            return std::nullopt;
        }
        const std::string_view st = core::toString(rec.state);
        const std::string safe_transcript = core::sanitizeUtf8(rec.redacted_transcript);

        sqlite3_bind_int64(stmt.get(), 1, rec.target_id);
        sqlite3_bind_int64(stmt.get(), 2, rec.profile_id);
        sqlite3_bind_text(stmt.get(), 3, rec.arf_message_id.c_str(), static_cast<int>(rec.arf_message_id.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 4, rec.dedup_key.c_str(), static_cast<int>(rec.dedup_key.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 5, st.data(), static_cast<int>(st.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt.get(), 6, rec.attempts);
        sqlite3_bind_int(stmt.get(), 7, rec.last_smtp_code);
        sqlite3_bind_text(stmt.get(), 8, safe_transcript.c_str(), static_cast<int>(safe_transcript.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt.get(), 9, rec.created_at);
        sqlite3_bind_int64(stmt.get(), 10, rec.sent_at);

        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(state_db_);
            return std::nullopt;
        }
        if (!sqlite3_changes(state_db_)) {
            local_err = "message is ignored or archived";
            return std::nullopt;
        }
        return sqlite3_last_insert_rowid(state_db_);
    });

    if (!res.has_value()) {
        setError(error, std::move(local_err));
    }
    return res;
}

std::optional<core::OutboxDispatchRecord> Store::claimNextOutbox(int64_t profile_id, DispatchLock& held_lock,
                                                                 std::string* error, int64_t expected_id) {
    clearError(error);
    const auto expected_gen_opt = activeOpenGeneration();
    if (!expected_gen_opt.has_value()) {
        setError(error, "store is not open");
        return std::nullopt;
    }
    const uint64_t expected_gen = *expected_gen_opt;
    if (!validateDispatchLock(held_lock, error)) {
        return std::nullopt;
    }
    std::string local_err;
    bool executed = false;
    auto res = runOnStateLane([this, profile_id, &held_lock, expected_gen, &local_err, &executed,
                               expected_id]() -> std::optional<core::OutboxDispatchRecord> {
        executed = true;
        if (state_db_ == nullptr ||
            !open_.load(std::memory_order_acquire) ||
            open_generation_.load(std::memory_order_acquire) != expected_gen) {
            local_err = "store lifecycle generation changed before outbox claim";
            return std::nullopt;
        }
        if (!execSql(state_db_, "BEGIN IMMEDIATE;", &local_err)) {
            return std::nullopt;
        }

        auto rollback = [&]() {
            (void)execSql(state_db_, "ROLLBACK;", nullptr);
        };

        if (!open_.load(std::memory_order_acquire) ||
            open_generation_.load(std::memory_order_acquire) != expected_gen) {
            local_err = "store lifecycle generation changed during outbox claim";
            rollback();
            return std::nullopt;
        }
        if (!validateDispatchLock(held_lock, &local_err)) {
            rollback();
            return std::nullopt;
        }

        auto sel = prepareStmt(state_db_,
                               "SELECT id, target_id, profile_id, arf_message_id, dedup_key, state, attempts, "
                               "last_smtp_code, redacted_transcript, created_at, sent_at "
                               "FROM outbox_dispatches "
                               "WHERE profile_id = ?1 AND state = 'QUEUED' AND (?2=0 OR id=?2) "
                               "ORDER BY created_at ASC, id ASC LIMIT 1;",
                               &local_err);
        if (!sel) {
            rollback();
            return std::nullopt;
        }
        sqlite3_bind_int64(sel.get(), 1, profile_id);
        sqlite3_bind_int64(sel.get(), 2, expected_id);

        const int step_rc = sqlite3_step(sel.get());
        if (step_rc == SQLITE_DONE) {
            (void)execSql(state_db_, "COMMIT;", nullptr);
            return std::nullopt;
        }
        if (step_rc != SQLITE_ROW) {
            local_err = sqlite3_errmsg(state_db_);
            rollback();
            return std::nullopt;
        }

        core::OutboxDispatchRecord rec;
        rec.id = sqlite3_column_int64(sel.get(), 0);
        rec.target_id = sqlite3_column_int64(sel.get(), 1);
        rec.profile_id = sqlite3_column_int64(sel.get(), 2);
        rec.arf_message_id = colText(sel.get(), 3);
        rec.dedup_key = colText(sel.get(), 4);
        rec.state = core::DecisionState::Sending;
        rec.attempts = sqlite3_column_int(sel.get(), 6) + 1;
        rec.last_smtp_code = sqlite3_column_int(sel.get(), 7);
        rec.redacted_transcript = colText(sel.get(), 8);
        rec.created_at = sqlite3_column_int64(sel.get(), 9);
        rec.sent_at = sqlite3_column_int64(sel.get(), 10);
        sel.reset();

        auto upd = prepareStmt(
            state_db_,
            "UPDATE outbox_dispatches SET state = 'SENDING', attempts = attempts + 1 "
            "WHERE id = ?1 AND state = 'QUEUED';",
            &local_err);
        if (!upd) {
            rollback();
            return std::nullopt;
        }
        sqlite3_bind_int64(upd.get(), 1, rec.id);
        if (sqlite3_step(upd.get()) != SQLITE_DONE || sqlite3_changes(state_db_) != 1) {
            local_err = "concurrent outbox claim conflict";
            rollback();
            return std::nullopt;
        }
        upd.reset();

        if (!execSql(state_db_, "COMMIT;", &local_err)) {
            rollback();
            return std::nullopt;
        }
        return rec;
    });

    if (!executed) {
        setError(error, "store is not open");
        return std::nullopt;
    }
    if (!res.has_value() && !local_err.empty()) {
        setError(error, std::move(local_err));
    }
    return res;
}

bool Store::deferQueuedOutboxForProfile(
    int64_t profile_id,
    DispatchLock& held_lock,
    std::string_view reason,
    std::vector<int64_t>* deferred_target_ids,
    std::string* error) {
    clearError(error);
    if (deferred_target_ids) deferred_target_ids->clear();
    if (!validateDispatchLock(held_lock, error)) return false;
    const auto safe_reason = core::sanitizeUtf8(reason);
    return runOnStateLane([&]() {
        auto stmt = prepareStmt(state_db_,
            "UPDATE outbox_dispatches SET state = 'DEFERRED', "
            "redacted_transcript = redacted_transcript || "
            "CASE WHEN redacted_transcript = '' THEN '' ELSE char(10) END || ?2 "
            "WHERE profile_id = ?1 AND state = 'QUEUED' AND attempts = 0 RETURNING target_id;",
            error);
        if (!stmt || !validateDispatchLock(held_lock, error)) return false;
        sqlite3_bind_int64(stmt.get(), 1, profile_id);
        sqlite3_bind_text(stmt.get(), 2, safe_reason.data(), static_cast<int>(safe_reason.size()), SQLITE_TRANSIENT);
        std::vector<int64_t> ids;
        int rc;
        while ((rc = sqlite3_step(stmt.get())) == SQLITE_ROW) {
            ids.push_back(sqlite3_column_int64(stmt.get(), 0));
        }
        if (rc != SQLITE_DONE) {
            setError(error, sqlite3_errmsg(state_db_));
            return false;
        }
        if (deferred_target_ids) *deferred_target_ids = std::move(ids);
        return true;
    }, error);
}

bool Store::updateOutboxState(
    int64_t outbox_id,
    core::DecisionState new_state,
    int32_t smtp_code,
    std::string_view redacted_transcript,
    int64_t sent_at,
    std::string* error) {
    clearError(error);
    if (new_state == core::DecisionState::Sending) {
        setError(
            error,
            "cannot transition outbox record to SENDING via updateOutboxState(); use claimNextOutbox()");
        return false;
    }
    std::string local_err;
    const bool ok = runOnStateLane([this, outbox_id, new_state, smtp_code, redacted_transcript, sent_at, &local_err]() -> bool {
        const auto safe_transcript = core::sanitizeUtf8(redacted_transcript);
        if (!execSql(state_db_, "BEGIN IMMEDIATE;", &local_err)) {
            return false;
        }
        auto rollback = [&]() {
            (void)execSql(state_db_, "ROLLBACK;", nullptr);
        };

        auto sel = prepareStmt(
            state_db_,
            "SELECT state, redacted_transcript FROM outbox_dispatches WHERE id = ?1;",
            &local_err);
        if (!sel) {
            rollback();
            return false;
        }
        sqlite3_bind_int64(sel.get(), 1, outbox_id);
        const int step_rc = sqlite3_step(sel.get());
        if (step_rc != SQLITE_ROW) {
            local_err = (step_rc == SQLITE_DONE) ? "outbox record not found" : sqlite3_errmsg(state_db_);
            rollback();
            return false;
        }

        const std::string cur_state_str = colText(sel.get(), 0);
        std::string merged_transcript = colText(sel.get(), 1);
        const core::DecisionState cur_state = parseDecisionState(cur_state_str);
        sel.reset();

        if (!isAllowedOutboxTransition(cur_state, new_state)) {
            local_err = "disallowed outbox state transition: " +
                        std::string(core::toString(cur_state)) + " -> " +
                        std::string(core::toString(new_state));
            rollback();
            return false;
        }

        // Append new transcript lines so prior manual-override audit entries and
        // attempt transcripts are never overwritten.
        if (!safe_transcript.empty()) {
            if (!merged_transcript.empty() && merged_transcript.back() != '\n') {
                merged_transcript.push_back('\n');
            }
            merged_transcript.append(safe_transcript);
        }

        auto stmt = prepareStmt(
            state_db_,
            "UPDATE outbox_dispatches "
            "SET state = ?1, last_smtp_code = ?2, redacted_transcript = ?3, sent_at = ?4 "
            "WHERE id = ?5 AND state = ?6;",
            &local_err);
        if (!stmt) {
            rollback();
            return false;
        }
        const std::string_view st = core::toString(new_state);
        sqlite3_bind_text(stmt.get(), 1, st.data(), static_cast<int>(st.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt.get(), 2, smtp_code);
        sqlite3_bind_text(stmt.get(), 3, merged_transcript.c_str(), static_cast<int>(merged_transcript.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt.get(), 4, sent_at);
        sqlite3_bind_int64(stmt.get(), 5, outbox_id);
        sqlite3_bind_text(stmt.get(), 6, cur_state_str.c_str(), static_cast<int>(cur_state_str.size()), SQLITE_TRANSIENT);

        if (sqlite3_step(stmt.get()) != SQLITE_DONE || sqlite3_changes(state_db_) != 1) {
            local_err = sqlite3_errmsg(state_db_);
            rollback();
            return false;
        }
        stmt.reset();

        if (!execSql(state_db_, "COMMIT;", &local_err)) {
            rollback();
            return false;
        }
        return true;
    }, &local_err);

    if (!ok && !local_err.empty()) {
        setError(error, std::move(local_err));
    }
    return ok;
}

bool Store::manualOverrideOutboxState(
    int64_t outbox_id,
    core::DecisionState new_state,
    std::string_view operator_reason,
    std::string* error) {
    clearError(error);
    if (new_state == core::DecisionState::Sending) {
        setError(
            error,
            "cannot manually override outbox record into SENDING state; use claimNextOutbox()");
        return false;
    }
    if (operator_reason.empty()) {
        setError(error, "manual override requires a non-empty operator reason");
        return false;
    }
    std::string local_err;
    const bool ok = runOnStateLane([this, outbox_id, new_state, operator_reason, &local_err]() -> bool {
        const auto safe_reason = core::sanitizeUtf8(operator_reason);
        if (!execSql(state_db_, "BEGIN IMMEDIATE;", &local_err)) {
            return false;
        }
        auto rollback = [&]() {
            (void)execSql(state_db_, "ROLLBACK;", nullptr);
        };

        auto sel = prepareStmt(
            state_db_,
            "SELECT state, redacted_transcript FROM outbox_dispatches WHERE id = ?1;",
            &local_err);
        if (!sel) {
            rollback();
            return false;
        }
        sqlite3_bind_int64(sel.get(), 1, outbox_id);
        const int step_rc = sqlite3_step(sel.get());
        if (step_rc != SQLITE_ROW) {
            local_err = (step_rc == SQLITE_DONE) ? "outbox record not found" : sqlite3_errmsg(state_db_);
            rollback();
            return false;
        }
        const std::string prev_state = colText(sel.get(), 0);
        std::string transcript = colText(sel.get(), 1);
        sel.reset();

        const core::DecisionState cur_state = parseDecisionState(prev_state);
        if (!isTerminalOverrideSourceState(cur_state)) {
            local_err = "manual override restricted to terminal states (ACCEPTED, DELIVERY_UNKNOWN, REJECTED); current state is " +
                        std::string(core::toString(cur_state));
            rollback();
            return false;
        }

        if (!transcript.empty() && transcript.back() != '\n') {
            transcript.push_back('\n');
        }
        transcript.append("[MANUAL OVERRIDE ");
        transcript.append(prev_state);
        transcript.append(" -> ");
        transcript.append(core::toString(new_state));
        transcript.append("] ");
        transcript.append(safe_reason);

        auto upd = prepareStmt(
            state_db_,
            "UPDATE outbox_dispatches SET state = ?1, redacted_transcript = ?2 WHERE id = ?3 AND state = ?4;",
            &local_err);
        if (!upd) {
            rollback();
            return false;
        }
        const std::string_view st = core::toString(new_state);
        sqlite3_bind_text(upd.get(), 1, st.data(), static_cast<int>(st.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(upd.get(), 2, transcript.c_str(), static_cast<int>(transcript.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(upd.get(), 3, outbox_id);
        sqlite3_bind_text(upd.get(), 4, prev_state.c_str(), static_cast<int>(prev_state.size()), SQLITE_TRANSIENT);

        if (sqlite3_step(upd.get()) != SQLITE_DONE || sqlite3_changes(state_db_) != 1) {
            local_err = sqlite3_errmsg(state_db_);
            rollback();
            return false;
        }
        upd.reset();

        if (!execSql(state_db_, "COMMIT;", &local_err)) {
            rollback();
            return false;
        }
        return true;
    }, &local_err);

    if (!ok && !local_err.empty()) {
        setError(error, std::move(local_err));
    }
    return ok;
}

std::optional<core::OutboxDispatchRecord> Store::getOutboxById(int64_t outbox_id) {
    if (!isOpen()) {
        return std::nullopt;
    }
    return runOnStateLane([this, outbox_id]() -> std::optional<core::OutboxDispatchRecord> {
        auto stmt = prepareStmt(
            state_db_,
            "SELECT id, target_id, profile_id, arf_message_id, dedup_key, state, attempts, "
            "last_smtp_code, redacted_transcript, created_at, sent_at "
            "FROM outbox_dispatches WHERE id = ?1;",
            nullptr);
        if (!stmt) {
            return std::nullopt;
        }
        sqlite3_bind_int64(stmt.get(), 1, outbox_id);
        if (sqlite3_step(stmt.get()) != SQLITE_ROW) {
            return std::nullopt;
        }
        core::OutboxDispatchRecord rec;
        rec.id = sqlite3_column_int64(stmt.get(), 0);
        rec.target_id = sqlite3_column_int64(stmt.get(), 1);
        rec.profile_id = sqlite3_column_int64(stmt.get(), 2);
        rec.arf_message_id = colText(stmt.get(), 3);
        rec.dedup_key = colText(stmt.get(), 4);
        rec.state = parseDecisionState(colText(stmt.get(), 5));
        rec.attempts = sqlite3_column_int(stmt.get(), 6);
        rec.last_smtp_code = sqlite3_column_int(stmt.get(), 7);
        rec.redacted_transcript = colText(stmt.get(), 8);
        rec.created_at = sqlite3_column_int64(stmt.get(), 9);
        rec.sent_at = sqlite3_column_int64(stmt.get(), 10);
        return rec;
    });
}

std::optional<int64_t> Store::recoverOrphanedSending(
    DispatchLock& held_lock,
    std::string* error) {
    clearError(error);
    const auto expected_gen_opt = activeOpenGeneration();
    if (!expected_gen_opt.has_value()) {
        setError(error, "store is not open");
        return std::nullopt;
    }
    const uint64_t expected_gen = *expected_gen_opt;
    if (!validateDispatchLock(held_lock, error)) {
        return std::nullopt;
    }

    std::string local_err;
    bool executed = false;
    auto recovered = runOnStateLane([this, &held_lock, expected_gen, &local_err, &executed]() -> std::optional<int64_t> {
        executed = true;
        if (state_db_ == nullptr ||
            !open_.load(std::memory_order_acquire) ||
            open_generation_.load(std::memory_order_acquire) != expected_gen) {
            local_err = "store lifecycle generation changed before orphan recovery";
            return std::nullopt;
        }
        if (!execSql(state_db_, "BEGIN IMMEDIATE;", &local_err)) {
            return std::nullopt;
        }
        auto rollback = [&]() {
            (void)execSql(state_db_, "ROLLBACK;", nullptr);
        };
        if (!open_.load(std::memory_order_acquire) ||
            open_generation_.load(std::memory_order_acquire) != expected_gen) {
            local_err = "store lifecycle generation changed during orphan recovery";
            rollback();
            return std::nullopt;
        }
        if (!validateDispatchLock(held_lock, &local_err)) {
            rollback();
            return std::nullopt;
        }
        if (!execSql(
                state_db_,
                "UPDATE outbox_dispatches SET state = 'DELIVERY_UNKNOWN' WHERE state = 'SENDING';",
                &local_err)) {
            rollback();
            return std::nullopt;
        }
        const int64_t count = static_cast<int64_t>(sqlite3_changes(state_db_));
        if (!execSql(state_db_, "COMMIT;", &local_err)) {
            rollback();
            return std::nullopt;
        }
        return count;
    });

    if (!executed) {
        setError(error, "store is not open");
        return std::nullopt;
    }
    if (!recovered.has_value()) {
        setError(error, std::move(local_err));
    }
    return recovered;
}

std::optional<int64_t> Store::recoverOrphanedSendingOnStartup(std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return std::nullopt;
    }
    DispatchLock lock(dispatchLockPath());
    if (!lock.tryAcquire(error)) {
        return std::nullopt;
    }
    return recoverOrphanedSending(lock, error);
}

bool Store::updateMessageAnalysis(const core::MessageRecord& msg, std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return false;
    }
    std::string local_err;
    const bool ok = runOnStateLane([this, &msg, &local_err]() -> bool {
        auto stmt = prepareStmt(
            state_db_,
            "UPDATE messages SET state = ?1, cluster_id = ?2, arrived_at = ?3, "
            "subject_utf8 = ?4, injection_ip = ?5, auth_json = ?6, evidence_hash = ?7 "
            "WHERE id = ?8;",
            &local_err);
        if (!stmt) return false;
        const std::string_view st = core::toString(msg.state);
        const std::string safe_subj = core::sanitizeUtf8(msg.subject_utf8);
        const std::string safe_auth = core::sanitizeUtf8(msg.auth_json);
        sqlite3_bind_text(stmt.get(), 1, st.data(), static_cast<int>(st.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 2, msg.cluster_id.c_str(), static_cast<int>(msg.cluster_id.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt.get(), 3, msg.arrived_at);
        sqlite3_bind_text(stmt.get(), 4, safe_subj.c_str(), static_cast<int>(safe_subj.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 5, msg.injection_ip.c_str(), static_cast<int>(msg.injection_ip.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 6, safe_auth.c_str(), static_cast<int>(safe_auth.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 7, msg.evidence_hash.c_str(), static_cast<int>(msg.evidence_hash.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt.get(), 8, msg.id);
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(state_db_);
            return false;
        }
        return true;
    });
    if (!ok) setError(error, std::move(local_err));
    return ok;
}

std::optional<core::MessageRecord> Store::getMessageById(int64_t msg_id) {
    if (!isOpen()) return std::nullopt;
    return runOnStateLane([this, msg_id]() -> std::optional<core::MessageRecord> {
        auto stmt = prepareStmt(
            state_db_,
            "SELECT id, sha256, blob_sha256, ingest_source, ingest_origin_trust, state, cluster_id, "
            "arrived_at, subject_utf8, injection_ip, auth_json, evidence_hash, "
            "EXISTS(SELECT 1 FROM archived_messages a WHERE a.msg_id=messages.id) "
            "FROM messages WHERE id = ?1;",
            nullptr);
        if (!stmt) return std::nullopt;
        sqlite3_bind_int64(stmt.get(), 1, msg_id);
        if (sqlite3_step(stmt.get()) != SQLITE_ROW) return std::nullopt;
        return readMessageRow(stmt.get());
    });
}

std::vector<core::MessageRecord> Store::listMessages(int64_t limit) {
    if (!isOpen()) return {};
    return runOnStateLane([this, limit]() -> std::vector<core::MessageRecord> {
        std::vector<core::MessageRecord> out;
        auto stmt = prepareStmt(
            state_db_,
            "SELECT id, sha256, blob_sha256, ingest_source, ingest_origin_trust, state, cluster_id, "
            "arrived_at, subject_utf8, injection_ip, auth_json, evidence_hash, "
            "EXISTS(SELECT 1 FROM archived_messages a WHERE a.msg_id=messages.id) "
            "FROM messages ORDER BY id DESC LIMIT ?1;",
            nullptr);
        if (!stmt) return out;
        sqlite3_bind_int64(stmt.get(), 1, limit > 0 ? limit : 2000);
        while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
            out.push_back(readMessageRow(stmt.get()));
        }
        return out;
    });
}

// The triage window is limited. Read only the metadata needed for a full
// history scan, counting each message once even if several desks accepted it.
std::optional<std::vector<Store::StatisticsSource>> Store::statisticsSources() {
    if (!isOpen()) return std::nullopt;
    return runOnStateLane([this]() -> std::optional<std::vector<StatisticsSource>> {
        auto stmt = prepareStmt(state_db_,
            "SELECT m.id, m.blob_sha256, m.arrived_at, m.injection_ip, m.state='IGNORED', "
            "EXISTS(SELECT 1 FROM targets t WHERE t.msg_id=m.id AND t.decision_state='ACCEPTED') "
            "FROM messages m ORDER BY m.id DESC;", nullptr);
        if (!stmt) return std::nullopt;
        std::vector<StatisticsSource> out;
        auto* s = stmt.get();
        int rc;
        while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
            out.push_back({sqlite3_column_int64(s, 0), colText(s, 1), sqlite3_column_int64(s, 2),
                           colText(s, 3), sqlite3_column_int(s, 4) != 0, sqlite3_column_int(s, 5) != 0});
        }
        if (rc != SQLITE_DONE) return std::nullopt;
        return out;
    });
}

bool Store::replaceReceivedHops(
    int64_t msg_id,
    const std::vector<core::ReceivedHop>& hops,
    std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return false;
    }
    std::string local_err;
    const bool ok = runOnStateLane([this, msg_id, &hops, &local_err]() -> bool {
        if (!execSql(state_db_, "BEGIN IMMEDIATE;", &local_err)) return false;
        auto rollback = [&]() { (void)execSql(state_db_, "ROLLBACK;", nullptr); };
        {
            auto del = prepareStmt(state_db_, "DELETE FROM received_hops WHERE msg_id = ?1;", &local_err);
            if (!del) { rollback(); return false; }
            sqlite3_bind_int64(del.get(), 1, msg_id);
            if (sqlite3_step(del.get()) != SQLITE_DONE) {
                local_err = sqlite3_errmsg(state_db_);
                rollback();
                return false;
            }
        }
        auto ins = prepareStmt(
            state_db_,
            "INSERT INTO received_hops "
            "(msg_id, hop_index, from_ip, helo, rdns, by_host, timestamp_utc, queue_id, trust_class, anomaly_flags) "
            "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);",
            &local_err);
        if (!ins) { rollback(); return false; }
        for (const auto& h : hops) {
            sqlite3_reset(ins.get());
            sqlite3_clear_bindings(ins.get());
            const std::string_view tc = core::toString(h.trust_class);
            const std::string flags_json = encodeStringArrayJson(h.anomaly_flags);
            sqlite3_bind_int64(ins.get(), 1, msg_id);
            sqlite3_bind_int(ins.get(), 2, static_cast<int>(h.hop_index));
            sqlite3_bind_text(ins.get(), 3, h.from_ip.c_str(), static_cast<int>(h.from_ip.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(ins.get(), 4, h.helo.c_str(), static_cast<int>(h.helo.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(ins.get(), 5, h.rdns.c_str(), static_cast<int>(h.rdns.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(ins.get(), 6, h.by_host.c_str(), static_cast<int>(h.by_host.size()), SQLITE_TRANSIENT);
            sqlite3_bind_int64(ins.get(), 7, h.timestamp_utc);
            sqlite3_bind_text(ins.get(), 8, h.queue_id.c_str(), static_cast<int>(h.queue_id.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(ins.get(), 9, tc.data(), static_cast<int>(tc.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(ins.get(), 10, flags_json.c_str(), static_cast<int>(flags_json.size()), SQLITE_TRANSIENT);
            if (sqlite3_step(ins.get()) != SQLITE_DONE) {
                local_err = sqlite3_errmsg(state_db_);
                rollback();
                return false;
            }
        }
        if (!execSql(state_db_, "COMMIT;", &local_err)) {
            rollback();
            return false;
        }
        return true;
    });
    if (!ok) setError(error, std::move(local_err));
    return ok;
}

std::vector<core::ReceivedHop> Store::listReceivedHops(int64_t msg_id) {
    if (!isOpen()) return {};
    return runOnStateLane([this, msg_id]() -> std::vector<core::ReceivedHop> {
        std::vector<core::ReceivedHop> out;
        auto stmt = prepareStmt(
            state_db_,
            "SELECT hop_index, from_ip, helo, rdns, by_host, timestamp_utc, queue_id, trust_class, anomaly_flags "
            "FROM received_hops WHERE msg_id = ?1 ORDER BY hop_index ASC;",
            nullptr);
        if (!stmt) return out;
        sqlite3_bind_int64(stmt.get(), 1, msg_id);
        while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
            core::ReceivedHop h;
            h.hop_index = static_cast<uint32_t>(sqlite3_column_int(stmt.get(), 0));
            h.from_ip = colText(stmt.get(), 1);
            h.helo = colText(stmt.get(), 2);
            h.rdns = colText(stmt.get(), 3);
            h.by_host = colText(stmt.get(), 4);
            h.timestamp_utc = sqlite3_column_int64(stmt.get(), 5);
            h.queue_id = colText(stmt.get(), 6);
            h.trust_class = parseTrustClass(colText(stmt.get(), 7));
            h.anomaly_flags = decodeStringArrayJson(colText(stmt.get(), 8));
            out.push_back(std::move(h));
        }
        return out;
    });
}

bool Store::replaceArtifacts(
    int64_t msg_id,
    const std::vector<core::ArtifactRecord>& artifacts,
    std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return false;
    }
    std::string local_err;
    const bool ok = runOnStateLane([this, msg_id, &artifacts, &local_err]() -> bool {
        if (!execSql(state_db_, "BEGIN IMMEDIATE;", &local_err)) return false;
        auto rollback = [&]() { (void)execSql(state_db_, "ROLLBACK;", nullptr); };
        {
            auto del = prepareStmt(state_db_, "DELETE FROM artifacts WHERE msg_id = ?1;", &local_err);
            if (!del) { rollback(); return false; }
            sqlite3_bind_int64(del.get(), 1, msg_id);
            if (sqlite3_step(del.get()) != SQLITE_DONE) {
                local_err = sqlite3_errmsg(state_db_);
                rollback();
                return false;
            }
        }
        auto ins = prepareStmt(
            state_db_,
            "INSERT INTO artifacts (msg_id, kind, canonical_value, raw_value, provenance_class, provenance_detail) "
            "VALUES (?1, ?2, ?3, ?4, ?5, ?6);",
            &local_err);
        if (!ins) { rollback(); return false; }
        for (const auto& a : artifacts) {
            sqlite3_reset(ins.get());
            sqlite3_clear_bindings(ins.get());
            const std::string_view kind = core::toString(a.kind);
            const std::string_view ec = core::toString(a.provenance_class);
            const std::string safe_canon = core::sanitizeUtf8(a.canonical_value);
            const std::string safe_raw = core::sanitizeUtf8(a.raw_value);
            const std::string safe_detail = core::sanitizeUtf8(a.provenance_detail);
            sqlite3_bind_int64(ins.get(), 1, msg_id);
            sqlite3_bind_text(ins.get(), 2, kind.data(), static_cast<int>(kind.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(ins.get(), 3, safe_canon.c_str(), static_cast<int>(safe_canon.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(ins.get(), 4, safe_raw.c_str(), static_cast<int>(safe_raw.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(ins.get(), 5, ec.data(), static_cast<int>(ec.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(ins.get(), 6, safe_detail.c_str(), static_cast<int>(safe_detail.size()), SQLITE_TRANSIENT);
            if (sqlite3_step(ins.get()) != SQLITE_DONE) {
                local_err = sqlite3_errmsg(state_db_);
                rollback();
                return false;
            }
        }
        if (!execSql(state_db_, "COMMIT;", &local_err)) {
            rollback();
            return false;
        }
        return true;
    });
    if (!ok) setError(error, std::move(local_err));
    return ok;
}

std::vector<core::ArtifactRecord> Store::listArtifacts(int64_t msg_id) {
    if (!isOpen()) return {};
    return runOnStateLane([this, msg_id]() -> std::vector<core::ArtifactRecord> {
        std::vector<core::ArtifactRecord> out;
        auto stmt = prepareStmt(
            state_db_,
            "SELECT id, msg_id, kind, canonical_value, raw_value, provenance_class, provenance_detail "
            "FROM artifacts WHERE msg_id = ?1 ORDER BY id ASC;",
            nullptr);
        if (!stmt) return out;
        sqlite3_bind_int64(stmt.get(), 1, msg_id);
        while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
            core::ArtifactRecord a;
            a.id = sqlite3_column_int64(stmt.get(), 0);
            a.msg_id = sqlite3_column_int64(stmt.get(), 1);
            a.kind = parseArtifactKind(colText(stmt.get(), 2));
            a.canonical_value = colText(stmt.get(), 3);
            a.raw_value = colText(stmt.get(), 4);
            a.provenance_class = parseEvidenceClass(colText(stmt.get(), 5));
            a.provenance_detail = colText(stmt.get(), 6);
            out.push_back(std::move(a));
        }
        return out;
    });
}

bool Store::upsertCampaign(const core::CampaignSummary& summary, std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return false;
    }
    std::string local_err;
    const bool ok = runOnStateLane([this, &summary, &local_err]() -> bool {
        auto stmt = prepareStmt(
            state_db_,
            "INSERT INTO campaigns "
            "(cluster_id, canonical_cluster_id, simhash64, dom_hash64, primary_key, first_seen, last_seen, msg_count) "
            "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) "
            "ON CONFLICT(cluster_id) DO UPDATE SET "
            "canonical_cluster_id=excluded.canonical_cluster_id, simhash64=excluded.simhash64, "
            "dom_hash64=excluded.dom_hash64, primary_key=excluded.primary_key, "
            "first_seen=MIN(campaigns.first_seen, excluded.first_seen), "
            "last_seen=MAX(campaigns.last_seen, excluded.last_seen), "
            "msg_count=excluded.msg_count;",
            &local_err);
        if (!stmt) return false;
        const std::string canon = summary.canonical_cluster_id.empty()
            ? summary.cluster_id
            : summary.canonical_cluster_id;
        sqlite3_bind_text(stmt.get(), 1, summary.cluster_id.c_str(), static_cast<int>(summary.cluster_id.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 2, canon.c_str(), static_cast<int>(canon.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt.get(), 3, static_cast<int64_t>(summary.simhash64));
        sqlite3_bind_int64(stmt.get(), 4, static_cast<int64_t>(summary.dom_hash64));
        sqlite3_bind_text(stmt.get(), 5, summary.primary_key.c_str(), static_cast<int>(summary.primary_key.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt.get(), 6, summary.first_seen);
        sqlite3_bind_int64(stmt.get(), 7, summary.last_seen);
        sqlite3_bind_int(stmt.get(), 8, summary.msg_count);
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(state_db_);
            return false;
        }
        return true;
    });
    if (!ok) setError(error, std::move(local_err));
    return ok;
}

std::vector<core::CampaignSummary> Store::listCampaigns() {
    if (!isOpen()) return {};
    return runOnStateLane([this]() -> std::vector<core::CampaignSummary> {
        std::vector<core::CampaignSummary> out;
        auto stmt = prepareStmt(
            state_db_,
            "SELECT cluster_id, canonical_cluster_id, simhash64, dom_hash64, primary_key, first_seen, last_seen, msg_count "
            "FROM campaigns ORDER BY last_seen DESC;",
            nullptr);
        if (!stmt) return out;
        while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
            core::CampaignSummary c;
            c.cluster_id = colText(stmt.get(), 0);
            c.canonical_cluster_id = colText(stmt.get(), 1);
            c.simhash64 = static_cast<uint64_t>(sqlite3_column_int64(stmt.get(), 2));
            c.dom_hash64 = static_cast<uint64_t>(sqlite3_column_int64(stmt.get(), 3));
            c.primary_key = colText(stmt.get(), 4);
            c.first_seen = sqlite3_column_int64(stmt.get(), 5);
            c.last_seen = sqlite3_column_int64(stmt.get(), 6);
            c.msg_count = sqlite3_column_int(stmt.get(), 7);
            out.push_back(std::move(c));
        }
        return out;
    });
}

std::optional<core::TargetRecord> Store::getTargetById(int64_t target_id) {
    if (!isOpen()) return std::nullopt;
    return runOnStateLane([this, target_id]() -> std::optional<core::TargetRecord> {
        auto stmt =
            prepareStmt(state_db_,
                        "SELECT id, msg_id, cluster_id, role, operator_name, abuse_contact, contact_kind, "
                        "evidence_class, confidence, eligibility_flags, reasons_json, decision_state, "
                        "frozen_evidence_sha256, "
                        "EXISTS(SELECT 1 FROM submitted_forms f WHERE f.target_id=targets.id) "
                        "FROM targets WHERE id = ?1;",
                        nullptr);
        if (!stmt) return std::nullopt;
        sqlite3_bind_int64(stmt.get(), 1, target_id);
        if (sqlite3_step(stmt.get()) != SQLITE_ROW) return std::nullopt;
        return readTargetRow(stmt.get());
    });
}

std::vector<core::TargetRecord> Store::listTargetsForMessage(int64_t msg_id) {
    if (!isOpen()) return {};
    return runOnStateLane([this, msg_id]() -> std::vector<core::TargetRecord> {
        std::vector<core::TargetRecord> out;
        auto stmt =
            prepareStmt(state_db_,
                        "SELECT id, msg_id, cluster_id, role, operator_name, abuse_contact, contact_kind, "
                        "evidence_class, confidence, eligibility_flags, reasons_json, decision_state, "
                        "frozen_evidence_sha256, "
                        "EXISTS(SELECT 1 FROM submitted_forms f WHERE f.target_id=targets.id) "
                        "FROM targets WHERE msg_id = ?1 ORDER BY id ASC;",
                        nullptr);
        if (!stmt) return out;
        sqlite3_bind_int64(stmt.get(), 1, msg_id);
        while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
            out.push_back(readTargetRow(stmt.get()));
        }
        return out;
    });
}

std::vector<core::TargetRecord> Store::listTargetsByState(core::DecisionState state) {
    if (!isOpen()) return {};
    return runOnStateLane([this, state]() -> std::vector<core::TargetRecord> {
        std::vector<core::TargetRecord> out;
        auto stmt =
            prepareStmt(state_db_,
                        "SELECT id, msg_id, cluster_id, role, operator_name, abuse_contact, contact_kind, "
                        "evidence_class, confidence, eligibility_flags, reasons_json, decision_state, "
                        "frozen_evidence_sha256, "
                        "EXISTS(SELECT 1 FROM submitted_forms f WHERE f.target_id=targets.id) "
                        "FROM targets WHERE decision_state = ?1 ORDER BY id ASC;",
                        nullptr);
        if (!stmt) return out;
        const std::string_view ds = core::toString(state);
        sqlite3_bind_text(stmt.get(), 1, ds.data(), static_cast<int>(ds.size()), SQLITE_TRANSIENT);
        while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
            out.push_back(readTargetRow(stmt.get()));
        }
        return out;
    });
}

bool Store::updateTargetDecision(
    int64_t target_id,
    core::DecisionState new_state,
    std::optional<std::string_view> reasons_json_override,
    std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return false;
    }
    std::string local_err;
    const bool ok = runOnStateLane([this, target_id, new_state, &reasons_json_override, &local_err]() -> bool {
        const std::string_view ds = core::toString(new_state);
        if (reasons_json_override.has_value()) {
            auto stmt = prepareStmt(
                state_db_,
                "UPDATE targets SET decision_state = ?1, reasons_json = ?2 WHERE id = ?3;",
                &local_err);
            if (!stmt) return false;
            const std::string safe_reasons = core::sanitizeUtf8(*reasons_json_override);
            sqlite3_bind_text(stmt.get(), 1, ds.data(), static_cast<int>(ds.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt.get(), 2, safe_reasons.c_str(), static_cast<int>(safe_reasons.size()), SQLITE_TRANSIENT);
            sqlite3_bind_int64(stmt.get(), 3, target_id);
            if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
                local_err = sqlite3_errmsg(state_db_);
                return false;
            }
            return sqlite3_changes(state_db_) > 0;
        }
        auto stmt = prepareStmt(
            state_db_,
            "UPDATE targets SET decision_state = ?1 WHERE id = ?2;",
            &local_err);
        if (!stmt) return false;
        sqlite3_bind_text(stmt.get(), 1, ds.data(), static_cast<int>(ds.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt.get(), 2, target_id);
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(state_db_);
            return false;
        }
        return sqlite3_changes(state_db_) > 0;
    });
    if (!ok) setError(error, std::move(local_err));
    return ok;
}

std::size_t Store::migrateLegacyTargetContacts(
    const std::vector<std::pair<std::string, std::string>>& webforms,
    uint64_t auto_send_flag, std::string* error) {
    clearError(error);
    if (!isOpen()) {
        return 0U;
    }
    std::string local_err;
    const std::size_t migrated = runOnStateLane([this, &local_err, &webforms, auto_send_flag]() -> std::size_t {
        if (!execSql(state_db_, "BEGIN IMMEDIATE;", &local_err)) {
            return 0U;
        }
        auto rollback = [&]() {
            (void)execSql(state_db_, "ROLLBACK;", nullptr);
        };

        std::size_t targets_changed = 0U;
        auto runUpdate = [&](const char* sql, bool count_changes) -> bool {
            auto stmt = prepareStmt(state_db_, sql, &local_err);
            if (!stmt) {
                return false;
            }
            if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
                local_err = sqlite3_errmsg(state_db_);
                return false;
            }
            if (count_changes) {
                targets_changed += static_cast<std::size_t>(sqlite3_changes(state_db_));
            }
            return true;
        };

        // 1. Migrate legacy Microsoft contacts (abuse@messaging.microsoft.com and
        //    deprecated CDOC intake abuse@microsoft.com) to dedicated Microsoft desks
        //    for non-archived, non-protected targets:
        //    - Exchange Online / Microsoft 365 -> junk@office365.microsoft.com
        //    - Outlook Consumer -> abuse@outlook.com
        //    - Azure / generic Microsoft -> cert@microsoft.com
        if (!runUpdate(
                "UPDATE targets SET "
                "abuse_contact = 'junk@office365.microsoft.com', "
                "decision_state = CASE "
                "  WHEN decision_state IN ('REJECTED', 'DEFERRED') "
                "   AND EXISTS (SELECT 1 FROM messages m WHERE m.id = targets.msg_id AND m.state != 'IGNORED') "
                "   AND NOT EXISTS (SELECT 1 FROM suppressions s "
                "                   WHERE lower(s.contact_or_domain) IN ("
                "                     'junk@office365.microsoft.com', 'office365.microsoft.com', 'microsoft.com')) "
                "  THEN 'APPROVED' "
                "  ELSE decision_state "
                "END "
                "WHERE lower(abuse_contact) IN ('abuse@messaging.microsoft.com', 'abuse@microsoft.com') "
                "  AND (lower(operator_name) LIKE '%microsoft 365%' "
                "       OR lower(operator_name) LIKE '%exchange online%' "
                "       OR lower(operator_name) LIKE '%office 365%' "
                "       OR lower(reasons_json) LIKE '%\"m365:%') "
                "  AND NOT EXISTS (SELECT 1 FROM archived_messages a WHERE a.msg_id = targets.msg_id) "
                "  AND decision_state NOT IN ('ACCEPTED', 'QUEUED', 'SENDING', 'DELIVERY_UNKNOWN') "
                "  AND NOT EXISTS ("
                "    SELECT 1 FROM outbox_dispatches o WHERE o.target_id = targets.id "
                "    AND o.state IN ('ACCEPTED', 'QUEUED', 'SENDING', 'DELIVERY_UNKNOWN')"
                "  );",
                true)) {
            rollback();
            return 0U;
        }

        if (!runUpdate(
                "UPDATE targets SET "
                "abuse_contact = 'abuse@outlook.com', "
                "decision_state = CASE "
                "  WHEN decision_state IN ('REJECTED', 'DEFERRED') "
                "   AND EXISTS (SELECT 1 FROM messages m WHERE m.id = targets.msg_id AND m.state != 'IGNORED') "
                "   AND NOT EXISTS (SELECT 1 FROM suppressions s "
                "                   WHERE lower(s.contact_or_domain) IN ('abuse@outlook.com', 'outlook.com')) "
                "  THEN 'APPROVED' "
                "  ELSE decision_state "
                "END "
                "WHERE lower(abuse_contact) IN ('abuse@messaging.microsoft.com', 'abuse@microsoft.com') "
                "  AND lower(operator_name) LIKE '%outlook consumer%' "
                "  AND NOT EXISTS (SELECT 1 FROM archived_messages a WHERE a.msg_id = targets.msg_id) "
                "  AND decision_state NOT IN ('ACCEPTED', 'QUEUED', 'SENDING', 'DELIVERY_UNKNOWN') "
                "  AND NOT EXISTS ("
                "    SELECT 1 FROM outbox_dispatches o WHERE o.target_id = targets.id "
                "    AND o.state IN ('ACCEPTED', 'QUEUED', 'SENDING', 'DELIVERY_UNKNOWN')"
                "  );",
                true)) {
            rollback();
            return 0U;
        }

        if (!runUpdate(
                "UPDATE targets SET "
                "abuse_contact = 'cert@microsoft.com', "
                "decision_state = CASE "
                "  WHEN decision_state IN ('REJECTED', 'DEFERRED') "
                "   AND EXISTS (SELECT 1 FROM messages m WHERE m.id = targets.msg_id AND m.state != 'IGNORED') "
                "   AND NOT EXISTS (SELECT 1 FROM suppressions s "
                "                   WHERE lower(s.contact_or_domain) IN ('cert@microsoft.com', 'microsoft.com')) "
                "  THEN 'APPROVED' "
                "  ELSE decision_state "
                "END "
                "WHERE lower(abuse_contact) IN ('abuse@messaging.microsoft.com', 'abuse@microsoft.com') "
                "  AND NOT EXISTS (SELECT 1 FROM archived_messages a WHERE a.msg_id = targets.msg_id) "
                "  AND decision_state NOT IN ('ACCEPTED', 'QUEUED', 'SENDING', 'DELIVERY_UNKNOWN') "
                "  AND NOT EXISTS ("
                "    SELECT 1 FROM outbox_dispatches o WHERE o.target_id = targets.id "
                "    AND o.state IN ('ACCEPTED', 'QUEUED', 'SENDING', 'DELIVERY_UNKNOWN')"
                "  );",
                true)) {
            rollback();
            return 0U;
        }

        // Use the same curated routes as fresh analysis. Preserve delivery history and
        // anything already claimed by the outbox, including an uncertain SMTP handoff.
        auto convert = prepareStmt(state_db_,
            "UPDATE targets SET abuse_contact = ?2, contact_kind = 'webform_dossier', "
            "eligibility_flags = eligibility_flags & ~?3, "
            "decision_state = CASE WHEN decision_state IN ('APPROVED', 'REJECTED', 'DEFERRED') THEN 'DRAFT' ELSE decision_state END "
            "WHERE lower(abuse_contact) = ?1 "
            "AND NOT EXISTS (SELECT 1 FROM archived_messages a WHERE a.msg_id = targets.msg_id) "
            "AND decision_state NOT IN ('ACCEPTED', 'QUEUED', 'SENDING', 'DELIVERY_UNKNOWN') "
            "AND NOT EXISTS (SELECT 1 FROM outbox_dispatches o WHERE o.target_id = targets.id "
            "AND o.state IN ('ACCEPTED', 'QUEUED', 'SENDING', 'DELIVERY_UNKNOWN'));", &local_err);
        if (!convert) {
            rollback();
            return 0U;
        }
        for (const auto& [old_contact, portal] : webforms) {
            sqlite3_reset(convert.get());
            sqlite3_bind_text(convert.get(), 1, old_contact.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(convert.get(), 2, portal.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(convert.get(), 3, static_cast<int64_t>(auto_send_flag));
            if (sqlite3_step(convert.get()) != SQLITE_DONE) {
                local_err = sqlite3_errmsg(state_db_);
                rollback();
                return 0U;
            }
            targets_changed += static_cast<std::size_t>(sqlite3_changes(state_db_));
        }

        // 3. Reconcile parent message states when legacy targets migrated.
        if (targets_changed > 0U) {
            if (!runUpdate(
                    "UPDATE messages SET state = 'ANALYZED' WHERE state IN ('APPROVED', 'FAILED') "
                    "AND NOT EXISTS (SELECT 1 FROM archived_messages a WHERE a.msg_id=messages.id) "
                    "AND EXISTS (SELECT 1 FROM targets t WHERE t.msg_id = messages.id AND t.contact_kind = 'webform_dossier') "
                    "AND NOT EXISTS (SELECT 1 FROM targets t WHERE t.msg_id = messages.id AND t.contact_kind != 'webform_dossier');",
                    false)) {
                rollback();
                return 0U;
            }
            if (!runUpdate(
                    "UPDATE messages SET state = 'APPROVED' "
                    "WHERE state IN ('FAILED', 'HELD', 'ANALYZED') "
                    "  AND NOT EXISTS (SELECT 1 FROM archived_messages a WHERE a.msg_id=messages.id) "
                    "  AND EXISTS (SELECT 1 FROM targets t WHERE t.msg_id = messages.id "
                    "              AND t.contact_kind != 'webform_dossier' "
                    "              AND t.decision_state = 'APPROVED');",
                    false)) {
                rollback();
                return 0U;
            }
            if (!runUpdate(
                    "UPDATE messages SET state = 'REPORTED' "
                    "WHERE state IN ('APPROVED', 'FAILED', 'ANALYZED') "
                    "  AND NOT EXISTS (SELECT 1 FROM archived_messages a WHERE a.msg_id=messages.id) "
                    "  AND EXISTS (SELECT 1 FROM targets t WHERE t.msg_id = messages.id "
                    "              AND t.contact_kind != 'webform_dossier' "
                    "              AND t.decision_state = 'ACCEPTED') "
                    "  AND NOT EXISTS (SELECT 1 FROM targets t WHERE t.msg_id = messages.id "
                    "                  AND t.contact_kind != 'webform_dossier' "
                    "                  AND t.decision_state IN ('APPROVED', 'QUEUED', 'SENDING'));",
                    false)) {
                rollback();
                return 0U;
            }
        }

        if (!execSql(state_db_, "COMMIT;", &local_err)) {
            rollback();
            return 0U;
        }
        return targets_changed;
    });
    if (!local_err.empty()) {
        setError(error, std::move(local_err));
    }
    return migrated;
}

bool Store::updateProfile(const core::ProfileRecord& profile, std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return false;
    }
    std::string local_err;
    const bool ok = runOnStateLane([this, &profile, &local_err]() -> bool {
        auto stmt = prepareStmt(
            state_db_,
            "UPDATE profiles SET kind = ?1, label = ?2, host = ?3, port = ?4, tls_mode = ?5, "
            "username = ?6, secret_ref = ?7, rate_preset = ?8, canary_verified_at = ?9 WHERE id = ?10;",
            &local_err);
        if (!stmt) return false;
        const std::string_view kind = core::toString(profile.kind);
        const std::string_view tls = core::toString(profile.tls_mode);
        const std::string safe_label = core::sanitizeUtf8(profile.label);
        sqlite3_bind_text(stmt.get(), 1, kind.data(), static_cast<int>(kind.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 2, safe_label.c_str(), static_cast<int>(safe_label.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 3, profile.host.c_str(), static_cast<int>(profile.host.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt.get(), 4, static_cast<int>(profile.port));
        sqlite3_bind_text(stmt.get(), 5, tls.data(), static_cast<int>(tls.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 6, profile.username.c_str(), static_cast<int>(profile.username.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 7, profile.secret_ref.c_str(), static_cast<int>(profile.secret_ref.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt.get(), 8, profile.rate_preset.c_str(), static_cast<int>(profile.rate_preset.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt.get(), 9, profile.canary_verified_at);
        sqlite3_bind_int64(stmt.get(), 10, profile.id);
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(state_db_);
            return false;
        }
        return sqlite3_changes(state_db_) > 0;
    });
    if (!ok) setError(error, std::move(local_err));
    return ok;
}

bool Store::setProfileCanaryVerified(int64_t profile_id, int64_t verified_at_utc, std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return false;
    }
    std::string local_err;
    const bool ok = runOnStateLane([this, profile_id, verified_at_utc, &local_err]() -> bool {
        auto stmt = prepareStmt(
            state_db_,
            "UPDATE profiles SET canary_verified_at = ?1 WHERE id = ?2;",
            &local_err);
        if (!stmt) return false;
        sqlite3_bind_int64(stmt.get(), 1, verified_at_utc);
        sqlite3_bind_int64(stmt.get(), 2, profile_id);
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(state_db_);
            return false;
        }
        return sqlite3_changes(state_db_) > 0;
    });
    if (!ok) setError(error, std::move(local_err));
    return ok;
}

bool Store::deleteProfile(int64_t profile_id, std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return false;
    }
    std::string local_err;
    const bool ok = runOnStateLane([this, profile_id, &local_err]() -> bool {
        auto stmt = prepareStmt(state_db_, "DELETE FROM profiles WHERE id = ?1;", &local_err);
        if (!stmt) return false;
        sqlite3_bind_int64(stmt.get(), 1, profile_id);
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(state_db_);
            return false;
        }
        return true;
    });
    if (!ok) setError(error, std::move(local_err));
    return ok;
}

std::vector<core::ProfileRecord> Store::listProfiles(std::optional<core::ProfileKind> kind) {
    if (!isOpen()) return {};
    return runOnStateLane([this, kind]() -> std::vector<core::ProfileRecord> {
        std::vector<core::ProfileRecord> out;
        if (kind.has_value()) {
            auto stmt = prepareStmt(
                state_db_,
                "SELECT id, kind, label, host, port, tls_mode, username, secret_ref, rate_preset, canary_verified_at "
                "FROM profiles WHERE kind = ?1 ORDER BY id ASC;",
                nullptr);
            if (!stmt) return out;
            const std::string_view k = core::toString(*kind);
            sqlite3_bind_text(stmt.get(), 1, k.data(), static_cast<int>(k.size()), SQLITE_TRANSIENT);
            while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
                out.push_back(readProfileRow(stmt.get()));
            }
            return out;
        }
        auto stmt = prepareStmt(
            state_db_,
            "SELECT id, kind, label, host, port, tls_mode, username, secret_ref, rate_preset, canary_verified_at "
            "FROM profiles ORDER BY id ASC;",
            nullptr);
        if (!stmt) return out;
        while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
            out.push_back(readProfileRow(stmt.get()));
        }
        return out;
    });
}

bool Store::deleteMailhost(int64_t mailhost_id, std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return false;
    }
    std::string local_err;
    const bool ok = runOnStateLane([this, mailhost_id, &local_err]() -> bool {
        auto stmt = prepareStmt(state_db_, "DELETE FROM mailhosts WHERE id = ?1;", &local_err);
        if (!stmt) return false;
        sqlite3_bind_int64(stmt.get(), 1, mailhost_id);
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(state_db_);
            return false;
        }
        return true;
    });
    if (!ok) setError(error, std::move(local_err));
    return ok;
}

bool Store::deleteUserIdentity(int64_t identity_id, std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return false;
    }
    std::string local_err;
    const bool ok = runOnStateLane([this, identity_id, &local_err]() -> bool {
        auto stmt = prepareStmt(state_db_, "DELETE FROM user_identities WHERE id = ?1;", &local_err);
        if (!stmt) return false;
        sqlite3_bind_int64(stmt.get(), 1, identity_id);
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(state_db_);
            return false;
        }
        return true;
    });
    if (!ok) setError(error, std::move(local_err));
    return ok;
}

bool Store::removeSuppression(std::string_view contact_or_domain, std::string* error) {
    clearError(error);
    if (!isOpen()) {
        setError(error, "store is not open");
        return false;
    }
    const std::string key = core::toLowerAscii(contact_or_domain);
    std::string local_err;
    const bool ok = runOnStateLane([this, &key, &local_err]() -> bool {
        auto stmt = prepareStmt(state_db_, "DELETE FROM suppressions WHERE contact_or_domain = ?1;", &local_err);
        if (!stmt) return false;
        sqlite3_bind_text(stmt.get(), 1, key.c_str(), static_cast<int>(key.size()), SQLITE_TRANSIENT);
        if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
            local_err = sqlite3_errmsg(state_db_);
            return false;
        }
        return true;
    });
    if (!ok) setError(error, std::move(local_err));
    return ok;
}

std::vector<Store::SuppressionRecord> Store::listSuppressions() {
    if (!isOpen()) return {};
    return runOnStateLane([this]() -> std::vector<SuppressionRecord> {
        std::vector<SuppressionRecord> out;
        auto stmt = prepareStmt(
            state_db_,
            "SELECT contact_or_domain, kind, reason, created_at FROM suppressions ORDER BY created_at DESC;",
            nullptr);
        if (!stmt) return out;
        while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
            SuppressionRecord s;
            s.contact_or_domain = colText(stmt.get(), 0);
            s.kind = colText(stmt.get(), 1);
            s.reason = colText(stmt.get(), 2);
            s.created_at = sqlite3_column_int64(stmt.get(), 3);
            out.push_back(std::move(s));
        }
        return out;
    });
}

std::vector<core::OutboxDispatchRecord> Store::listOutboxForTarget(int64_t target_id) {
    if (!isOpen()) return {};
    return runOnStateLane([this, target_id]() -> std::vector<core::OutboxDispatchRecord> {
        std::vector<core::OutboxDispatchRecord> out;
        auto stmt = prepareStmt(
            state_db_,
            "SELECT id, target_id, profile_id, arf_message_id, dedup_key, state, attempts, "
            "last_smtp_code, redacted_transcript, created_at, sent_at "
            "FROM outbox_dispatches WHERE target_id = ?1 ORDER BY id DESC;",
            nullptr);
        if (!stmt) return out;
        sqlite3_bind_int64(stmt.get(), 1, target_id);
        while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
            out.push_back(readOutboxRow(stmt.get()));
        }
        return out;
    });
}

bool Store::hasRecentUrlReport(std::string_view url_set_sha256, int64_t since) {
    if (!isOpen() || url_set_sha256.empty()) return false;
    return runOnStateLane([this, url_set_sha256, since] {
        // A queued report or uncertain delivery is still outstanding. A rejected
        // or deferred attempt must leave the URL available for a real retry.
        auto stmt = prepareStmt(state_db_,
            "SELECT 1 FROM outbox_dispatches WHERE dedup_key GLOB ?1 "
            "AND state IN ('QUEUED','SENDING','ACCEPTED','DELIVERY_UNKNOWN') "
            "AND (state != 'ACCEPTED' OR max(sent_at, created_at) > ?2) LIMIT 1;", nullptr);
        if (!stmt) return false;
        const std::string pattern = "urls:" + std::string(url_set_sha256) + ":*";
        sqlite3_bind_text(stmt.get(), 1, pattern.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt.get(), 2, since);
        return sqlite3_step(stmt.get()) == SQLITE_ROW;
    });
}

std::vector<core::OutboxDispatchRecord> Store::listRecentOutbox(int64_t limit) {
    if (!isOpen()) return {};
    return runOnStateLane([this, limit]() -> std::vector<core::OutboxDispatchRecord> {
        std::vector<core::OutboxDispatchRecord> out;
        auto stmt = prepareStmt(
            state_db_,
            "SELECT id, target_id, profile_id, arf_message_id, dedup_key, state, attempts, "
            "last_smtp_code, redacted_transcript, created_at, sent_at "
            "FROM outbox_dispatches ORDER BY id DESC LIMIT ?1;",
            nullptr);
        if (!stmt) return out;
        sqlite3_bind_int64(stmt.get(), 1, limit > 0 ? limit : 200);
        while (sqlite3_step(stmt.get()) == SQLITE_ROW) {
            out.push_back(readOutboxRow(stmt.get()));
        }
        return out;
    });
}

namespace {
void bindValue(sqlite3_stmt* s, int i, int64_t n) {
    sqlite3_bind_int64(s, i, n);
}
void bindValue(sqlite3_stmt* s, int i, std::string_view v) {
    sqlite3_bind_text(s, i, v.empty() ? "" : v.data(), static_cast<int>(v.size()), SQLITE_TRANSIENT);
}
template <class... Args> bool change(sqlite3* db, const char* sql, const Args&... args) {
    auto stmt = prepareStmt(db, sql, nullptr);
    if (!stmt) return false;
    int i = 1;
    (bindValue(stmt.get(), i++, args), ...);
    return finishWrite(db, stmt.get(), nullptr) && sqlite3_changes(db) == 1;
}
} // namespace

std::string Store::preference(std::string_view key) {
    return runOnStateLane([&] {
        auto stmt = prepareStmt(state_db_, "SELECT value FROM preferences WHERE name=?1", nullptr);
        if (!stmt) return std::string{};
        bindValue(stmt.get(), 1, key);
        return sqlite3_step(stmt.get()) == SQLITE_ROW ? colText(stmt.get(), 0) : std::string{};
    });
}
bool Store::setPreference(std::string_view key, std::string_view value) {
    return runOnStateLane([&] {
        return change(state_db_, "INSERT OR REPLACE INTO preferences(name,value) VALUES(?1,?2)", key, value);
    });
}
bool Store::linkDigest(int64_t outbox, const std::vector<core::TargetRecord>& members) {
    return runOnStateLane([&] {
        for (const auto& t : members)
            if (!change(state_db_, "INSERT INTO digest_members VALUES(?1,?2)", outbox, t.id)) return false;
        return true;
    });
}

bool Store::stageImport(std::string_view hash) {
    return runOnStateLane(
        [&] { return change(state_db_, "INSERT OR REPLACE INTO pending_imports VALUES(?1)", hash); });
}
void Store::finishImport(std::string_view hash) {
    runOnStateLane([&] { (void)change(state_db_, "DELETE FROM pending_imports WHERE sha256=?1", hash); });
}
std::vector<std::string> Store::pendingImports() {
    return runOnStateLane([&] {
        std::vector<std::string> result;
        auto stmt = prepareStmt(state_db_, "SELECT sha256 FROM pending_imports", nullptr);
        while (stmt && sqlite3_step(stmt.get()) == SQLITE_ROW)
            result.push_back(colText(stmt.get(), 0));
        return result;
    });
}
bool Store::queueReply(const cases::Reply& r, bool allow_duplicate) {
    return runOnStateLane([&] {
        if (allow_duplicate) {
            auto found = prepareStmt(state_db_, "SELECT 1 FROM case_replies WHERE fingerprint=?1", nullptr);
            if (!found) return false;
            bindValue(found.get(), 1, r.fingerprint);
            if (sqlite3_step(found.get()) == SQLITE_ROW) return true;
        }
        return change(state_db_,
                      "INSERT OR IGNORE INTO case_replies(fingerprint,sender,subject,refs,excerpt,bounce)"
                      " VALUES(?1,?2,?3,?4,?5,?6)",
                      r.fingerprint, r.sender, r.subject, r.references, r.excerpt, r.bounce);
    });
}
bool Store::discardReply(int64_t id) {
    return runOnStateLane(
        [&] { return change(state_db_, "DELETE FROM case_replies WHERE id=?1 AND target_id IS NULL", id); });
}
std::vector<cases::Reply> Store::pendingReplies() {
    return runOnStateLane([&] {
        std::vector<cases::Reply> result;
        auto s = prepareStmt(state_db_,
                             "SELECT id,fingerprint,subject,sender,refs,excerpt,bounce "
                             "FROM case_replies WHERE target_id IS NULL ORDER BY id LIMIT 500",
                             nullptr);
        while (s && sqlite3_step(s.get()) == SQLITE_ROW) {
            result.push_back({sqlite3_column_int64(s.get(), 0), colText(s.get(), 1), colText(s.get(), 2),
                              colText(s.get(), 3), colText(s.get(), 4), colText(s.get(), 5),
                              sqlite3_column_int(s.get(), 6) != 0});
        }
        return result;
    });
}

bool Store::logCase(int64_t target, const cases::Event& event, int64_t reply_id) {
    using cases::Action;
    if (event.ticket.size() > 128 || event.note.size() > 4096 || event.at <= 0) return false;
    return stateTransaction([&] {
        if (event.action == Action::Submitted || event.action == Action::Reopened) {
            if (reply_id) return false;
            if (event.action == Action::Submitted) {
                if (!change(state_db_,
                            "INSERT INTO submitted_forms SELECT t.id FROM targets t JOIN messages m "
                            "ON t.msg_id=m.id WHERE t.id=?1 AND m.state!='IGNORED' AND NOT EXISTS "
                            "(SELECT 1 FROM archived_messages WHERE msg_id=m.id) AND t.decision_state NOT IN "
                            "('QUEUED','SENDING','ACCEPTED','DELIVERY_UNKNOWN','SKIPPED') AND NOT EXISTS "
                            "(SELECT 1 FROM outbox_dispatches WHERE target_id=t.id AND state IN "
                            "('QUEUED','SENDING','ACCEPTED','DELIVERY_UNKNOWN'))",
                            target))
                    return false;
            } else if (!change(state_db_, "DELETE FROM submitted_forms WHERE target_id=?1", target))
                return false;
        }
        if (reply_id &&
            !change(state_db_, "UPDATE case_replies SET target_id=?1 WHERE id=?2 AND target_id IS NULL", target,
                    reply_id))
            return false;
        return change(state_db_,
                      "INSERT INTO case_events(target_id,occurred_at,action,ticket,note,reply_id)"
                      " VALUES(?1,?2,?3,?4,?5,NULLIF(?6,0))",
                      target, event.at, static_cast<int64_t>(event.action), cases::safeText(event.ticket, 128),
                      cases::safeText(event.note, 4096, true), reply_id);
    });
}

bool Store::matchesReply(const cases::Reply& reply) {
    // On the intake path, check indexed report IDs and current tickets without loading
    // every provider, domain and reply excerpt in the mailbox.
    return runOnStateLane([&] {
        auto stmt = prepareStmt(state_db_, "SELECT 1 FROM outbox_dispatches WHERE arf_message_id=?1", nullptr);
        std::string_view refs = reply.references;
        while (stmt && !refs.empty()) {
            const auto start = refs.find('<');
            const auto end = refs.find('>', start);
            if (end == refs.npos) break;
            sqlite3_reset(stmt.get());
            bindValue(stmt.get(), 1, refs.substr(start, end - start + 1));
            if (sqlite3_step(stmt.get()) == SQLITE_ROW) return true;
            refs.remove_prefix(end + 1);
        }
        auto tickets = prepareStmt(state_db_,
                                   "SELECT target_id,ticket FROM case_events WHERE id IN "
                                   "(SELECT MAX(id) FROM case_events WHERE ticket!='' GROUP BY target_id)",
                                   nullptr);
        std::vector<cases::Record> keys;
        while (tickets && sqlite3_step(tickets.get()) == SQLITE_ROW) {
            auto& key = keys.emplace_back();
            key.target = sqlite3_column_int64(tickets.get(), 0);
            key.ticket = colText(tickets.get(), 1);
        }
        if (!reply.candidates(keys).empty()) return true;

        // Fallback for responders (e.g. Microsoft CDOC SIR* emails) that strip In-Reply-To / References
        // and echo the reported message subject from a sibling domain in the same provider family.
        auto sent = prepareStmt(
            state_db_,
            "SELECT t.id, t.abuse_contact, m.subject_utf8, t.decision_state, "
            "EXISTS(SELECT 1 FROM submitted_forms f WHERE f.target_id = t.id) "
            "FROM targets t JOIN messages m ON m.id = t.msg_id "
            "WHERE t.decision_state IN ('ACCEPTED', 'QUEUED', 'SENDING', 'DELIVERY_UNKNOWN') "
            "   OR EXISTS(SELECT 1 FROM submitted_forms f WHERE f.target_id = t.id) "
            "   OR EXISTS(SELECT 1 FROM outbox_dispatches o WHERE o.target_id = t.id "
            "             AND o.state IN ('ACCEPTED', 'QUEUED', 'SENDING', 'DELIVERY_UNKNOWN'))",
            nullptr);
        std::vector<cases::Record> sent_keys;
        while (sent && sqlite3_step(sent.get()) == SQLITE_ROW) {
            auto& rec = sent_keys.emplace_back();
            rec.target = sqlite3_column_int64(sent.get(), 0);
            rec.address = colText(sent.get(), 1);
            rec.subject = colText(sent.get(), 2);
            rec.delivery = colText(sent.get(), 3);
            rec.submitted = sqlite3_column_int(sent.get(), 4) != 0;
            if (rec.delivery == "REJECTED" || rec.delivery == "DEFERRED" || rec.delivery == "DRAFT" ||
                rec.delivery == "APPROVED" || rec.delivery == "REVIEW_HOLD") {
                if (!rec.submitted) rec.sent = 1;
            }
        }
        return !reply.candidates(sent_keys).empty();
    });
}

std::vector<cases::Record> Store::listCases(bool include_history) {
    return runOnStateLane([&] {
        std::vector<cases::Record> rows;
        std::unordered_map<int64_t, size_t> index;
        auto targets = prepareStmt(
            state_db_,
            "SELECT t.id,m.id,m.arrived_at,t.operator_name,t.abuse_contact,"
            "m.subject_utf8,m.cluster_id,m.injection_ip,t.decision_state,a.msg_id,f.target_id "
            "FROM targets t JOIN messages m ON m.id=t.msg_id LEFT JOIN archived_messages a ON a.msg_id=m.id "
            "LEFT JOIN submitted_forms f ON f.target_id=t.id ORDER BY t.id DESC",
            nullptr);
        while (targets && sqlite3_step(targets.get()) == SQLITE_ROW) {
            auto* s = targets.get();
            auto& r = rows.emplace_back();
            r.target = sqlite3_column_int64(s, 0);
            index.emplace(r.target, rows.size() - 1);
            r.message = sqlite3_column_int64(s, 1);
            r.arrived = sqlite3_column_int64(s, 2);
            r.provider = colText(s, 3);
            r.address = colText(s, 4);
            if (r.provider.empty()) r.provider = r.address;
            r.subject = colText(s, 5);
            r.campaign = colText(s, 6);
            r.ip = colText(s, 7);
            r.delivery = colText(s, 8);
            r.archived = sqlite3_column_int64(s, 9) != 0;
            r.submitted = sqlite3_column_int64(s, 10) != 0;
        }
        if (!include_history) {
            auto tickets = prepareStmt(
                state_db_, "SELECT target_id,ticket FROM case_events WHERE ticket!='' ORDER BY id", nullptr);
            while (tickets && sqlite3_step(tickets.get()) == SQLITE_ROW) {
                auto it = index.find(sqlite3_column_int64(tickets.get(), 0));
                if (it != index.end()) rows[it->second].ticket = colText(tickets.get(), 1);
            }
            return rows;
        }
        std::unordered_map<int64_t, std::string> domains;
        auto sites = prepareStmt(state_db_,
                                 "SELECT DISTINCT msg_id,canonical_value FROM artifacts WHERE kind='domain' "
                                 "ORDER BY msg_id,canonical_value",
                                 nullptr);
        while (sites && sqlite3_step(sites.get()) == SQLITE_ROW) {
            auto& list = domains[sqlite3_column_int64(sites.get(), 0)];
            if (list.size() < 2048) list += (list.empty() ? "" : ", ") + colText(sites.get(), 1);
        }
        for (auto& r : rows)
            if (auto it = domains.find(r.message); it != domains.end()) r.domains = it->second;
        auto sent =
            prepareStmt(state_db_,
                        "SELECT COALESCE(d.target_id,o.target_id),o.arf_message_id,o.sent_at "
                        "FROM outbox_dispatches o LEFT JOIN digest_members d ON d.outbox_id=o.id ORDER BY o.id",
                        nullptr);
        while (sent && sqlite3_step(sent.get()) == SQLITE_ROW) {
            auto it = index.find(sqlite3_column_int64(sent.get(), 0));
            if (it == index.end()) continue;
            auto& r = rows[it->second];
            r.references.push_back(colText(sent.get(), 1));
            if (!r.sent) r.sent = sqlite3_column_int64(sent.get(), 2);
        }
        auto events = prepareStmt(
            state_db_,
            "SELECT e.target_id,e.occurred_at,e.action,e.ticket,e.note,r.sender,"
            "r.subject,r.excerpt FROM case_events e LEFT JOIN case_replies r ON r.id=e.reply_id ORDER BY e.id",
            nullptr);
        while (events && sqlite3_step(events.get()) == SQLITE_ROW) {
            auto* s = events.get();
            auto it = index.find(sqlite3_column_int64(s, 0));
            if (it == index.end()) continue;
            auto& r = rows[it->second];
            auto& e = r.history.emplace_back();
            e.at = sqlite3_column_int64(s, 1);
            e.action = static_cast<cases::Action>(sqlite3_column_int(s, 2));
            e.ticket = colText(s, 3);
            e.note = colText(s, 4);
            if (!e.ticket.empty()) r.ticket = e.ticket;
            if (sqlite3_column_type(s, 5) != SQLITE_NULL)
                e.reply = colText(s, 5) + " / " + colText(s, 6) + "\n" + colText(s, 7);
        }
        return rows;
    });
}
} // namespace spamsheriff::store
