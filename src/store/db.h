#pragma once

#include "core/platform_file.h"
#include "core/types.h"
#include "core/cases.h"

#include <nuski/core/thread_pool.h>
#include <sqlite3.h>

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace spamsheriff::store {

namespace detail {

class ActiveLaneGuard {
public:
    explicit ActiveLaneGuard(const void* lane_token) noexcept;
    ~ActiveLaneGuard();

    ActiveLaneGuard(const ActiveLaneGuard&) = delete;
    ActiveLaneGuard& operator=(const ActiveLaneGuard&) = delete;

private:
    const void* prev_ = nullptr;
};

[[nodiscard]] bool isOnSerialLane(const void* lane_token) noexcept;

} // namespace detail

// Native file lock bound to a canonical <data_dir>/dispatch.lock path.
// Ensures multi-process at-most-once SMTP dispatch and safe startup recovery.
class DispatchLock {
public:
    explicit DispatchLock(std::filesystem::path lock_path);

    DispatchLock(const DispatchLock&) = delete;
    DispatchLock& operator=(const DispatchLock&) = delete;

    DispatchLock(DispatchLock&& other) noexcept = default;
    DispatchLock& operator=(DispatchLock&& other) noexcept = default;

    [[nodiscard]] bool tryAcquire(std::string* error = nullptr);
    [[nodiscard]] bool acquire(std::string* error = nullptr);
    void release() noexcept;

    [[nodiscard]] bool isLocked() const noexcept { return lock_.isLocked(); }
    [[nodiscard]] bool verifyPathIdentity(std::string* error = nullptr) const {
        return lock_.verifyPathIdentity(lock_path_, error);
    }
    [[nodiscard]] const std::filesystem::path& path() const noexcept { return lock_path_; }
    [[nodiscard]] const std::filesystem::path& dataDir() const noexcept { return data_dir_; }

private:
    [[nodiscard]] bool acquireImpl(bool blocking, std::string* error);

    std::filesystem::path lock_path_;
    std::filesystem::path data_dir_;
    core::NativeFileLock lock_;
};

// Split SQLite WAL Store:
//   - cache.db: WAL + synchronous=NORMAL on dedicated nuski::SerialLane(4096)
//   - state.db: WAL + synchronous=FULL + foreign_keys=ON on dedicated nuski::SerialLane(4096)
//   - Zero runtime PRAGMA toggling after open()
class Store {
public:
    static constexpr std::size_t kLaneQueueCapacity = 4096;

    Store() = default;
    ~Store();

    Store(const Store&) = delete;
    Store& operator=(const Store&) = delete;

    [[nodiscard]] bool open(
        const std::filesystem::path& data_dir,
        std::string* error = nullptr);

    void close();

    [[nodiscard]] bool isOpen() const noexcept;

    [[nodiscard]] const std::filesystem::path& dataDir() const noexcept { return data_dir_; }
    [[nodiscard]] std::filesystem::path dispatchLockPath() const { return data_dir_ / "dispatch.lock"; }

    // PRAGMA inspection helpers (read-only; never mutates PRAGMAs at runtime)
    [[nodiscard]] std::optional<std::string> queryCachePragma(std::string_view pragma_name);
    [[nodiscard]] std::optional<std::string> queryStatePragma(std::string_view pragma_name);

    // --- cache.db operations (executed on cache_lane_) ---
    [[nodiscard]] bool putIntelCache(
        const core::IntelCacheEntry& entry,
        std::string* error = nullptr);
    [[nodiscard]] std::optional<core::IntelCacheEntry> getIntelCache(std::string_view cache_key);

    [[nodiscard]] bool putCidrCache(
        const core::CidrCacheEntry& entry,
        std::string* error = nullptr);
    [[nodiscard]] std::optional<core::CidrCacheEntry> getCidrCache(
        const std::vector<uint8_t>& prefix_bytes,
        uint8_t prefix_len);
    [[nodiscard]] std::vector<core::CidrCacheEntry> listCidrCache();

    // --- state.db operations (executed on state_lane_) ---
    [[nodiscard]] std::optional<int64_t> insertMessage(
        const core::MessageRecord& msg,
        std::string* error = nullptr);
    [[nodiscard]] bool updateMessageAnalysis(
        const core::MessageRecord& msg,
        std::string* error = nullptr);
    [[nodiscard]] std::optional<core::MessageRecord> getMessageById(int64_t msg_id);
    [[nodiscard]] std::optional<core::MessageRecord> getMessageBySha256(std::string_view sha256);
    [[nodiscard]] std::vector<core::MessageRecord> listMessages(int64_t limit = 2000);

    struct StatisticsSource {
        int64_t id;
        std::string blob;
        int64_t timestamp;
        std::string sending_ip;
        bool ignored;
        bool reported;
    };
    [[nodiscard]] std::optional<std::vector<StatisticsSource>> statisticsSources();

    [[nodiscard]] bool replaceReceivedHops(
        int64_t msg_id,
        const std::vector<core::ReceivedHop>& hops,
        std::string* error = nullptr);
    [[nodiscard]] std::vector<core::ReceivedHop> listReceivedHops(int64_t msg_id);

    [[nodiscard]] bool replaceArtifacts(
        int64_t msg_id,
        const std::vector<core::ArtifactRecord>& artifacts,
        std::string* error = nullptr);
    [[nodiscard]] std::vector<core::ArtifactRecord> listArtifacts(int64_t msg_id);

    [[nodiscard]] bool upsertCampaign(
        const core::CampaignSummary& summary,
        std::string* error = nullptr);
    [[nodiscard]] std::vector<core::CampaignSummary> listCampaigns();

    [[nodiscard]] std::optional<int64_t> insertTarget(
        const core::TargetRecord& target,
        std::string* error = nullptr);
    [[nodiscard]] std::optional<core::TargetRecord> getTargetById(int64_t target_id);
    [[nodiscard]] std::vector<core::TargetRecord> listTargetsForMessage(int64_t msg_id);
    [[nodiscard]] std::vector<core::TargetRecord> listTargetsByState(core::DecisionState state);
    [[nodiscard]] bool updateTargetDecision(
        int64_t target_id,
        core::DecisionState new_state,
        std::optional<std::string_view> reasons_json_override = std::nullopt,
        std::string* error = nullptr);
    [[nodiscard]] std::size_t migrateLegacyTargetContacts(
        const std::vector<std::pair<std::string, std::string>>& webforms,
        uint64_t auto_send_flag, std::string* error = nullptr);

    [[nodiscard]] std::optional<int64_t> insertProfile(
        const core::ProfileRecord& profile,
        std::string* error = nullptr);
    [[nodiscard]] bool updateProfile(
        const core::ProfileRecord& profile,
        std::string* error = nullptr);
    [[nodiscard]] bool setProfileCanaryVerified(
        int64_t profile_id,
        int64_t verified_at_utc,
        std::string* error = nullptr);
    [[nodiscard]] bool deleteProfile(int64_t profile_id, std::string* error = nullptr);
    [[nodiscard]] std::optional<core::ProfileRecord> getProfile(int64_t profile_id);
    [[nodiscard]] std::vector<core::ProfileRecord> listProfiles(
        std::optional<core::ProfileKind> kind = std::nullopt);

    [[nodiscard]] bool upsertImapCursor(
        const core::ImapCursorRecord& cursor,
        std::string* error = nullptr);
    [[nodiscard]] std::optional<core::ImapCursorRecord> getImapCursor(
        int64_t profile_id,
        std::string_view folder_name);

    [[nodiscard]] std::optional<int64_t> insertMailhost(
        const core::MailhostRecord& mh,
        std::string* error = nullptr);
    [[nodiscard]] bool deleteMailhost(int64_t mailhost_id, std::string* error = nullptr);
    [[nodiscard]] std::vector<core::MailhostRecord> listMailhosts();

    [[nodiscard]] std::optional<int64_t> insertUserIdentity(
        const core::UserIdentityRecord& identity,
        std::string* error = nullptr);
    [[nodiscard]] bool deleteUserIdentity(int64_t identity_id, std::string* error = nullptr);
    [[nodiscard]] std::vector<core::UserIdentityRecord> listUserIdentities();

    struct WhitelistRecord {
        std::string entry;
        std::string kind;
        std::string reason;
        int64_t created_at = 0;
    };

    [[nodiscard]] bool addWhitelist(std::string_view entry, std::string_view kind, std::string_view reason,
                                    int64_t created_at, std::string* error = nullptr);
    [[nodiscard]] bool removeWhitelist(std::string_view entry, std::string* error = nullptr);
    [[nodiscard]] bool isWhitelistedEntry(std::string_view entry);
    [[nodiscard]] std::vector<WhitelistRecord> listWhitelist();
    [[nodiscard]] bool updateMessageState(int64_t msg_id, core::MessageState state, std::string* error = nullptr);
    [[nodiscard]] std::vector<cases::Record> listCases(bool include_history = true);
    [[nodiscard]] bool matchesReply(const cases::Reply& reply);
    [[nodiscard]] std::vector<cases::Reply> pendingReplies();
    [[nodiscard]] bool queueReply(const cases::Reply& reply, bool allow_duplicate = false);
    [[nodiscard]] bool stageImport(std::string_view hash);
    void finishImport(std::string_view hash);
    [[nodiscard]] std::vector<std::string> pendingImports();
    [[nodiscard]] bool discardReply(int64_t id);
    [[nodiscard]] bool logCase(int64_t target, const cases::Event& event, int64_t reply_id = 0);
    [[nodiscard]] bool linkDigest(int64_t outbox, const std::vector<core::TargetRecord>& members);
    [[nodiscard]] std::string preference(std::string_view key);
    [[nodiscard]] bool setPreference(std::string_view key, std::string_view value);
    [[nodiscard]] bool setMessagesArchived(const std::vector<int64_t>& ids, bool archived,
                                           std::string* error = nullptr);
    [[nodiscard]] bool deleteMessage(int64_t msg_id, std::string* error = nullptr);

    // Non-reentrant. The callback may use synchronous state-lane operations, but must
    // neither start another transaction nor acquire application locks.
    [[nodiscard]] bool stateTransaction(const std::function<bool()>& operation, std::string* error = nullptr);

    struct SuppressionRecord {
        std::string contact_or_domain;
        std::string kind;
        std::string reason;
        int64_t created_at = 0;
    };

    [[nodiscard]] bool addSuppression(
        std::string_view contact_or_domain,
        std::string_view kind,
        std::string_view reason,
        int64_t created_at,
        std::string* error = nullptr);
    [[nodiscard]] bool removeSuppression(
        std::string_view contact_or_domain,
        std::string* error = nullptr);
    [[nodiscard]] bool isSuppressed(std::string_view contact_or_domain);
    [[nodiscard]] std::vector<SuppressionRecord> listSuppressions();

    [[nodiscard]] std::vector<core::OutboxDispatchRecord> listOutboxForTarget(int64_t target_id);
    [[nodiscard]] bool hasRecentUrlReport(std::string_view url_set_sha256, int64_t since);
    [[nodiscard]] std::vector<core::OutboxDispatchRecord> listRecentOutbox(int64_t limit = 200);

    [[nodiscard]] bool incrementSmtpQuota(
        int64_t profile_id,
        std::string_view window_kind,
        int64_t bucket_start,
        int64_t delta = 1,
        std::string* error = nullptr);
    [[nodiscard]] int64_t getSmtpQuota(
        int64_t profile_id,
        std::string_view window_kind,
        int64_t bucket_start);

    // Outbox lifecycle (guarded by partial unique index idx_outbox_active_dedup + BEGIN IMMEDIATE
    // + matching acquired DispatchLock + strict state transition guards)
    [[nodiscard]] std::optional<int64_t> enqueueOutbox(
        const core::OutboxDispatchRecord& rec,
        std::string* error = nullptr);

    [[nodiscard]] std::optional<core::OutboxDispatchRecord> claimNextOutbox(int64_t profile_id,
                                                                            DispatchLock& held_lock,
                                                                            std::string* error = nullptr,
                                                                            int64_t expected_id = 0);

    [[nodiscard]] bool deferQueuedOutboxForProfile(
        int64_t profile_id,
        DispatchLock& held_lock,
        std::string_view reason,
        std::vector<int64_t>* deferred_target_ids = nullptr,
        std::string* error = nullptr);

    [[nodiscard]] bool updateOutboxState(
        int64_t outbox_id,
        core::DecisionState new_state,
        int32_t smtp_code,
        std::string_view redacted_transcript,
        int64_t sent_at,
        std::string* error = nullptr);

    // Explicit manual override strictly for terminal source states
    // (Accepted, DeliveryUnknown, Rejected) after out-of-band operator verification.
    // Requires a non-empty audit reason and never allows entering Sending.
    [[nodiscard]] bool manualOverrideOutboxState(
        int64_t outbox_id,
        core::DecisionState new_state,
        std::string_view operator_reason,
        std::string* error = nullptr);

    [[nodiscard]] std::optional<core::OutboxDispatchRecord> getOutboxById(int64_t outbox_id);

    // Transitions any crash-orphaned SENDING rows -> DELIVERY_UNKNOWN while holding a matching dispatch.lock.
    [[nodiscard]] std::optional<int64_t> recoverOrphanedSending(
        DispatchLock& held_lock,
        std::string* error = nullptr);

    // Convenience startup recovery that acquires dispatch.lock briefly.
    [[nodiscard]] std::optional<int64_t> recoverOrphanedSendingOnStartup(
        std::string* error = nullptr);

    // Safe re-entrancy-aware async wrappers for downstream callers (Plane 2 / Plane 3A).
    // Synchronous calls on the same lane run inline. Calls to the other lane
    // fail immediately to avoid circular waits.
    template <typename Fn>
    [[nodiscard]] auto submitCacheTask(Fn&& fn) {
        std::lock_guard<std::mutex> lock(lifecycle_mu_);
        if (closing_ || !cache_lane_) {
            throw std::runtime_error("store cache lane is not open");
        }
        const void* token = cacheLaneToken();
        return cache_lane_->submit([token, func = std::forward<Fn>(fn)]() mutable {
            detail::ActiveLaneGuard guard(token);
            return func();
        });
    }

    template <typename Fn>
    [[nodiscard]] auto submitStateTask(Fn&& fn) {
        std::lock_guard<std::mutex> lock(lifecycle_mu_);
        if (closing_ || !state_lane_) {
            throw std::runtime_error("store state lane is not open");
        }
        const void* token = stateLaneToken();
        return state_lane_->submit([token, func = std::forward<Fn>(fn)]() mutable {
            detail::ActiveLaneGuard guard(token);
            return func();
        });
    }

private:
    [[nodiscard]] const void* cacheLaneToken() const noexcept {
        return static_cast<const void*>(&cache_lane_);
    }

    [[nodiscard]] const void* stateLaneToken() const noexcept {
        return static_cast<const void*>(&state_lane_);
    }

    void closeLocked();

    [[nodiscard]] std::optional<uint64_t> activeOpenGeneration() const noexcept;

    [[nodiscard]] bool validateDispatchLock(
        const DispatchLock& lock,
        std::string* error) const;

    template <typename Fn>
    auto runOnLane(const std::unique_ptr<nuski::SerialLane>& lane, Fn&& fn,
                   std::string* error = nullptr) {
        using Ret = std::invoke_result_t<Fn>;
        const void* token = &lane;
        if (detail::isOnSerialLane(token)) {
            // closeLocked() drains this lane before replacing its handles.
            return fn();
        }
        if (detail::isOnSerialLane(cacheLaneToken()) || detail::isOnSerialLane(stateLaneToken())) {
            if (error) {
                *error = "synchronous cross-lane store call rejected";
            }
            return Ret{};
        }

        const auto generation = activeOpenGeneration();
        if (!generation) {
            if (error) {
                *error = "store is not open";
            }
            return Ret{};
        }
        std::future<Ret> fut;
        {
            std::lock_guard<std::mutex> lock(lifecycle_mu_);
            if (closing_ || !lane || open_generation_.load(std::memory_order_acquire) != *generation) {
                if (error) {
                    *error = "store closed before submission";
                }
                return Ret{};
            }
            fut = lane->submit([this, token, expected = *generation, &fn, error]() {
                detail::ActiveLaneGuard guard(token);
                if (open_generation_.load(std::memory_order_acquire) != expected) {
                    if (error) {
                        *error = "store closed before execution";
                    }
                    return Ret{};
                }
                return fn();
            });
        }
        return fut.get();
    }

    template <typename Fn>
    auto runOnCacheLane(Fn&& fn) {
        return runOnLane(cache_lane_, std::forward<Fn>(fn));
    }

    template <typename Fn>
    auto runOnStateLane(Fn&& fn, std::string* error = nullptr) {
        return runOnLane(state_lane_, std::forward<Fn>(fn), error);
    }

    std::filesystem::path data_dir_;

    mutable std::mutex open_close_mu_;
    mutable std::mutex lifecycle_mu_;
    std::atomic<bool> open_{false};
    std::atomic<uint64_t> open_generation_{0};
    bool closing_ = false;

    // Declared BEFORE lanes so lanes are destroyed (joined) before DB handles close.
    sqlite3* cache_db_ = nullptr;
    sqlite3* state_db_ = nullptr;

    std::unique_ptr<nuski::SerialLane> cache_lane_;
    std::unique_ptr<nuski::SerialLane> state_lane_;
};

} // namespace spamsheriff::store
