#include "store/db.h"

#include "core/paths.h"
#include "core/sanitize.h"
#include "store/schema.h"

#include <nuski/core/json.h>

#include <cerrno>
#include <charconv>
#include <cstring>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#include <utility>

namespace spamkiller::store {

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
            return false;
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
    : lock_path_(normalizeCanonicalPath(lock_path)),
      data_dir_(normalizeCanonicalPath(lock_path_.parent_path())) {}

DispatchLock::~DispatchLock() {
    release();
}

DispatchLock::DispatchLock(DispatchLock&& other) noexcept
    : lock_path_(std::move(other.lock_path_)),
      data_dir_(std::move(other.data_dir_)),
      fd_(std::exchange(other.fd_, -1)),
      locked_(std::exchange(other.locked_, false)) {}

DispatchLock& DispatchLock::operator=(DispatchLock&& other) noexcept {
    if (this != &other) {
        release();
        lock_path_ = std::move(other.lock_path_);
        data_dir_ = std::move(other.data_dir_);
        fd_ = std::exchange(other.fd_, -1);
        locked_ = std::exchange(other.locked_, false);
    }
    return *this;
}

bool DispatchLock::tryAcquire(std::string* error) {
    clearError(error);
    if (locked_) {
        return true;
    }
    const auto parent = lock_path_.parent_path();
    if (!parent.empty() && !core::ensureSecureDir(parent, 0700U)) {
        setError(error, "failed to secure dispatch lock directory");
        return false;
    }

    if (fd_ < 0) {
        fd_ = ::open(
            lock_path_.c_str(),
            O_CREAT | O_RDWR | O_CLOEXEC,
            static_cast<mode_t>(0600));
        if (fd_ < 0) {
            setError(error, "failed to open dispatch.lock: " + std::string(std::strerror(errno)));
            return false;
        }
        (void)::fchmod(fd_, static_cast<mode_t>(0600));
    }

    int rc = -1;
    do {
        rc = ::flock(fd_, LOCK_EX | LOCK_NB);
    } while (rc != 0 && errno == EINTR);

    if (rc != 0) {
        setError(error, "dispatch.lock is held by another dispatcher");
        ::close(fd_);
        fd_ = -1;
        return false;
    }

    lock_path_ = normalizeCanonicalPath(lock_path_);
    data_dir_ = normalizeCanonicalPath(lock_path_.parent_path());
    locked_ = true;
    return true;
}

bool DispatchLock::acquire(std::string* error) {
    clearError(error);
    if (locked_) {
        return true;
    }
    const auto parent = lock_path_.parent_path();
    if (!parent.empty() && !core::ensureSecureDir(parent, 0700U)) {
        setError(error, "failed to secure dispatch lock directory");
        return false;
    }

    if (fd_ < 0) {
        fd_ = ::open(
            lock_path_.c_str(),
            O_CREAT | O_RDWR | O_CLOEXEC,
            static_cast<mode_t>(0600));
        if (fd_ < 0) {
            setError(error, "failed to open dispatch.lock: " + std::string(std::strerror(errno)));
            return false;
        }
        (void)::fchmod(fd_, static_cast<mode_t>(0600));
    }

    int rc = -1;
    do {
        rc = ::flock(fd_, LOCK_EX);
    } while (rc != 0 && errno == EINTR);

    if (rc != 0) {
        setError(error, "flock failed on dispatch.lock: " + std::string(std::strerror(errno)));
        ::close(fd_);
        fd_ = -1;
        return false;
    }

    lock_path_ = normalizeCanonicalPath(lock_path_);
    data_dir_ = normalizeCanonicalPath(lock_path_.parent_path());
    locked_ = true;
    return true;
}

void DispatchLock::release() noexcept {
    if (fd_ >= 0) {
        if (locked_) {
            (void)::flock(fd_, LOCK_UN);
            locked_ = false;
        }
        ::close(fd_);
        fd_ = -1;
    }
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
        setError(error, "failed to secure data directory: " + data_dir.string());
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
        const int rc = sqlite3_open_v2(
            cache_path.c_str(),
            &cache_db_,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
            nullptr);
        if (rc != SQLITE_OK || cache_db_ == nullptr) {
            cache_err = (cache_db_ != nullptr) ? sqlite3_errmsg(cache_db_) : "sqlite3_open_v2 failed";
            return false;
        }
        (void)::chmod(cache_path.c_str(), static_cast<mode_t>(0600));
        if (!execSql(
                cache_db_,
                "PRAGMA journal_mode = WAL;"
                "PRAGMA synchronous = NORMAL;"
                "PRAGMA busy_timeout = 5000;",
                &cache_err)) {
            return false;
        }
        return execSql(cache_db_, kCacheSchemaSql, &cache_err);
    }).get();

    if (!cache_ok) {
        setError(error, "cache.db init failed: " + cache_err);
        closeLocked();
        return false;
    }

    // Initialize state.db permanently as WAL + synchronous=FULL + foreign_keys=ON
    std::string state_err;
    const bool state_ok = submitStateTask([this, &state_path, &state_err]() -> bool {
        const int rc = sqlite3_open_v2(
            state_path.c_str(),
            &state_db_,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
            nullptr);
        if (rc != SQLITE_OK || state_db_ == nullptr) {
            state_err = (state_db_ != nullptr) ? sqlite3_errmsg(state_db_) : "sqlite3_open_v2 failed";
            return false;
        }
        (void)::chmod(state_path.c_str(), static_cast<mode_t>(0600));
        if (!execSql(
                state_db_,
                "PRAGMA journal_mode = WAL;"
                "PRAGMA synchronous = FULL;"
                "PRAGMA foreign_keys = ON;"
                "PRAGMA busy_timeout = 5000;",
                &state_err)) {
            return false;
        }
        return execSql(state_db_, kStateSchemaSql, &state_err);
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
    if (!lock.isLocked() || lock.fd() < 0) {
        setError(error, "dispatch.lock must be acquired before this operation");
        return false;
    }
    std::filesystem::path expected_dir;
    if (detail::isOnSerialLane(cacheLaneToken()) ||
        detail::isOnSerialLane(stateLaneToken())) {
        expected_dir = normalizeCanonicalPath(data_dir_);
    } else {
        std::lock_guard<std::mutex> g(lifecycle_mu_);
        expected_dir = normalizeCanonicalPath(data_dir_);
    }
    const std::filesystem::path expected_lock = normalizeCanonicalPath(expected_dir / "dispatch.lock");
    const std::filesystem::path actual_dir = normalizeCanonicalPath(lock.dataDir());
    const std::filesystem::path actual_lock = normalizeCanonicalPath(lock.path());
    if (actual_dir != expected_dir || actual_lock != expected_lock) {
        setError(
            error,
            "dispatch.lock does not match store data directory: expected " +
                expected_lock.string() + ", got " + actual_lock.string());
        return false;
    }

    struct stat fd_st{};
    if (::fstat(lock.fd(), &fd_st) != 0) {
        setError(
            error,
            "fstat failed on dispatch.lock descriptor: " + std::string(std::strerror(errno)));
        return false;
    }
    if (!S_ISREG(fd_st.st_mode)) {
        setError(error, "dispatch.lock descriptor is not a regular file");
        return false;
    }

    struct stat path_st{};
    if (::lstat(lock.path().c_str(), &path_st) != 0) {
        setError(
            error,
            "lstat failed on dispatch.lock path: " + std::string(std::strerror(errno)));
        return false;
    }
    if (!S_ISREG(path_st.st_mode)) {
        setError(error, "dispatch.lock path is not a regular file");
        return false;
    }

    if (fd_st.st_dev != path_st.st_dev || fd_st.st_ino != path_st.st_ino) {
        setError(error, "dispatch.lock descriptor is stale (device/inode mismatch with lock path)");
        return false;
    }

    return true;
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
            "arrived_at, subject_utf8, injection_ip, auth_json, evidence_hash "
            "FROM messages WHERE sha256 = ?1;",
            nullptr);
        if (!stmt) {
            return std::nullopt;
        }
        sqlite3_bind_text(stmt.get(), 1, key.c_str(), static_cast<int>(key.size()), SQLITE_TRANSIENT);
        if (sqlite3_step(stmt.get()) != SQLITE_ROW) {
            return std::nullopt;
        }
        core::MessageRecord m;
        m.id = sqlite3_column_int64(stmt.get(), 0);
        m.sha256 = colText(stmt.get(), 1);
        m.blob_sha256 = colText(stmt.get(), 2);
        m.ingest_source = parseIngestSource(colText(stmt.get(), 3));
        m.ingest_origin_trust = parseIngestOriginTrust(colText(stmt.get(), 4));
        m.state = parseMessageState(colText(stmt.get(), 5));
        m.cluster_id = colText(stmt.get(), 6);
        m.arrived_at = sqlite3_column_int64(stmt.get(), 7);
        m.subject_utf8 = colText(stmt.get(), 8);
        m.injection_ip = colText(stmt.get(), 9);
        m.auth_json = colText(stmt.get(), 10);
        m.evidence_hash = colText(stmt.get(), 11);
        return m;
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
            "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);",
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
        return sqlite3_last_insert_rowid(state_db_);
    });

    if (!res.has_value()) {
        setError(error, std::move(local_err));
    }
    return res;
}

std::optional<core::OutboxDispatchRecord> Store::claimNextOutbox(
    int64_t profile_id,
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
    auto res = runOnStateLane([this, profile_id, &held_lock, expected_gen, &local_err, &executed]() -> std::optional<core::OutboxDispatchRecord> {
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

        auto sel = prepareStmt(
            state_db_,
            "SELECT id, target_id, profile_id, arf_message_id, dedup_key, state, attempts, "
            "last_smtp_code, redacted_transcript, created_at, sent_at "
            "FROM outbox_dispatches "
            "WHERE profile_id = ?1 AND state = 'QUEUED' "
            "ORDER BY created_at ASC, id ASC LIMIT 1;",
            &local_err);
        if (!sel) {
            rollback();
            return std::nullopt;
        }
        sqlite3_bind_int64(sel.get(), 1, profile_id);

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

} // namespace spamkiller::store
