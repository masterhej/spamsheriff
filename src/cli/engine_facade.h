#pragma once

#include "cli/dir_watcher.h"
#include "core/interfaces.h"
#include "core/mail_statistics.h"
#include "core/psl.h"
#include "core/types.h"
#include "core/vault.h"
#include "dispatch/arf_builder.h"
#include "dispatch/imap_client.h"
#include "dispatch/smtp_pool.h"
#include "dispatch/unroller.h"
#include "forensics/dkim_arc.h"
#include "forensics/received_chain.h"
#include "forensics/spf_dmarc.h"
#include "forensics/target_policy.h"
#include "net/cidr_trie.h"
#include "net/dns_ares.h"
#include "net/reactor.h"
#include "net/whodis_client.h"
#include "parser/cluster.h"
#include "parser/esp_rules.h"
#include "parser/mime_parser.h"
#include "parser/url_extract.h"
#include "store/blob_store.h"
#include "store/db.h"

#include <nuski/core/thread_pool.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <stop_token>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace spamsheriff::cli {

struct EngineOptions {
    std::filesystem::path data_dir;
    core::OpSecMode initial_opsec_mode = core::OpSecMode::Passive;
    std::size_t worker_threads = 0; // 0 => clamp(cores - 2, 2, 6)
    std::size_t thread_pool_queue_capacity = 4096U;
    std::filesystem::path whodis_engine_path;
    bool auto_start_whodis = true;
    bool include_chain = false;
    bool enable_whodis_cli_fallback = true;
    std::vector<std::string> dns_servers;
    std::string unroller_proxy_url;
    bool allow_loopback_unroller_for_test = false;

    // Optional non-owning overrides (for deterministic tests / benchmarks)
    core::IDnsResolver* dns_override = nullptr;
    core::IWhodisClient* whodis_override = nullptr;
    std::optional<dispatch::TlsClientConfig> smtp_tls_override;
    std::optional<dispatch::TlsClientConfig> imap_tls_override;
    std::optional<int64_t> evaluation_time_override;
};

struct WhitelistMessageResult {
    bool ok = false;
    std::string entry;
    std::string kind;
    std::vector<int64_t> ignored_msg_ids;
    std::string error;
};

struct BatchDispatchSummary {
    enum class Failure { None, MissingProfile, Credentials, DispatchLock, Internal };
    int64_t profile_id = 0;
    std::size_t sent_count = 0;
    std::size_t deferred_count = 0;
    std::size_t rejected_count = 0;
    std::size_t delivery_unknown_count = 0;
    std::size_t skipped_count = 0;
    bool quota_exceeded = false;
    bool profile_paused = false;
    int64_t retry_after_seconds = 0;
    std::string pause_or_quota_detail;
    Failure failure = Failure::None;
};

// Lifetime counters. A mailbox counts as one pending reader while its
// individual messages are discovered, so pending is not a percentage.
struct IntakeProgress {
    uint64_t pending = 0;
    uint64_t added = 0;
    uint64_t duplicates = 0;
    uint64_t skipped = 0;
    uint64_t replies = 0;
};

// A digest emits one update per covered target, just like the batch totals.
// No SMTP transcript, credentials or message bodies travel through this channel.
struct ReportProgress {
    int64_t target_id;
    int64_t msg_id;
    std::string recipient;
    core::TargetRole role;
    core::ReportStage stage;
    bool digest;
};

struct EngineObservers {
    std::function<void(std::vector<core::RowSummary>)> on_rows_changed;
    std::function<void(std::string)> on_transcript_line;
    std::function<void(int64_t target_id, dispatch::SmtpSendResult)> on_dispatch_complete;
    std::function<void(const BatchDispatchSummary&)> on_batch_complete{};
    std::function<void()> on_intake_idle{};
    std::function<void(ReportProgress)> on_report_progress{};
};

struct WhodisMetrics {
    uint64_t total_ip_lookups = 0;
    uint64_t cidr_cache_hits = 0;
    uint64_t whodis_batches_sent = 0;
    uint64_t whodis_targets_queried = 0;
};

struct DispatchItemResult {
    int64_t target_id = 0;
    int64_t msg_id = 0;
    int64_t outbox_id = 0;
    std::string abuse_contact;
    bool dry_run = false;
    dispatch::SmtpSendResult smtp_result;
};

// Concrete 3-phase async SpamSheriff EngineFacade with zero UI dependencies:
//   - Plane 3A: bounded credit-fed nuski::ThreadPool for Phase A (parse/walk/prehash)
//               and Phase C (crypto verify / 10-point policy / cluster / persist)
//   - Plane 2:  dedicated net::NetReactor driving non-blocking Phase B async DNS,
//               CidrTrie LPM + singleflight /24 micro-batched Whodis, MX validation,
//               opt-in Active-only RedirectUnroller, pooled SMTP/IMAP, and DirectoryWatcher
//   - Plane 3B: split WAL SQLite Store (cache.db + state.db) + atomic BlobStore + SecretVault
class EngineFacade final : public core::IEngineFacade {
public:
    static constexpr std::string_view kVaultPasswordField = "password";

    explicit EngineFacade(EngineOptions options = {});
    ~EngineFacade() override;

    EngineFacade(const EngineFacade&) = delete;
    EngineFacade& operator=(const EngineFacade&) = delete;

    [[nodiscard]] bool initialize(std::string* error = nullptr);
    [[nodiscard]] bool isInitialized() const noexcept { return initialized_.load(std::memory_order_acquire); }
    [[nodiscard]] bool waitUntilIdle(std::chrono::milliseconds timeout = std::chrono::seconds(30));
    [[nodiscard]] IntakeProgress intakeProgress() const noexcept;

    void setObservers(EngineObservers observers);

    [[nodiscard]] bool setMessagesArchived(const std::vector<int64_t>& ids, bool archived,
                                           std::string* error = nullptr);
    [[nodiscard]] bool ignoreMessage(int64_t msg_id, std::string_view reason = "Marked OK",
                                     std::string* error = nullptr);
    [[nodiscard]] bool unignoreMessage(int64_t msg_id, std::string* error = nullptr);
    [[nodiscard]] bool deleteMessage(int64_t msg_id, std::string* error = nullptr);
    [[nodiscard]] bool addWhitelist(std::string_view entry, std::string_view kind, std::string_view reason = {},
                                    std::string* error = nullptr);
    [[nodiscard]] bool removeWhitelist(std::string_view entry, std::string* error = nullptr);
    [[nodiscard]] std::vector<store::Store::WhitelistRecord> listWhitelist() const;
    [[nodiscard]] bool isSenderWhitelisted(std::string_view from_address, std::string_view from_domain) const;
    [[nodiscard]] WhitelistMessageResult resolveWhitelistTargetForMessage(int64_t msg_id) const;
    [[nodiscard]] WhitelistMessageResult whitelistMessage(int64_t msg_id,
                                                          std::string_view reason = "Trusted sender");

    // core::IEngineFacade implementation
    void ingestFiles(std::vector<std::filesystem::path> paths, core::IngestSource source) override;
    void ingestRawBytes(std::string raw_bytes, core::IngestSource source) override;
    void setOpSecMode(core::OpSecMode mode) override;
    void approveTarget(int64_t target_id) override;
    void holdTarget(int64_t target_id, std::string reason) override;
    void suppressContact(
        std::string contact_or_domain,
        std::string kind,
        std::string reason) override;
    using Selection = std::shared_ptr<const std::unordered_set<int64_t>>;
    [[nodiscard]] bool recordCase(int64_t target, cases::Action action, std::string ticket = {},
                                  std::string note = {}, int64_t reply_id = 0);
    void sendReviewed(int64_t profile_id, bool resume, Selection selected);
    [[nodiscard]] std::vector<core::TargetRecord> reviewBatch(bool retry,
                                                              std::optional<int64_t> message = {}) const;
    void sendApprovedBatch(int64_t smtp_profile_id, bool dry_run) override;
    void sendApprovedForMessage(int64_t msg_id, int64_t smtp_profile_id, bool dry_run);

    [[nodiscard]] std::vector<core::RowSummary> listRowSummaries() const override;
    [[nodiscard]] std::optional<core::MessageDetail> getMessageDetail(int64_t msg_id) const override;
    [[nodiscard]] core::EngineStatus status() const override;
    // The completion runs on an engine worker. Post it back to the UI loop.
    [[nodiscard]] bool requestStatistics(std::stop_token stop, std::function<void(stats::Snapshot)> done);

    void shutdown() override;

    // Extended ingest with explicit IngestOriginTrust
    void ingestFilesWithTrust(
        std::vector<std::filesystem::path> paths,
        core::IngestSource source,
        core::IngestOriginTrust trust);
    void ingestRawBytesWithTrust(
        std::string raw_bytes,
        core::IngestSource source,
        core::IngestOriginTrust trust);

    // ARF & Synchronous Batch Dispatch
    [[nodiscard]] dispatch::ArfBuildResult buildArfForTarget(
        int64_t target_id,
        std::optional<core::MungeMode> requested_munge = std::nullopt,
        bool relay_supports_8bitmime = true,
        bool force_headers_only = false,
        int64_t smtp_profile_id = 0) const;

    [[nodiscard]] std::string buildDossierForTarget(
        int64_t target_id,
        std::optional<core::MungeMode> requested_munge = std::nullopt,
        int64_t smtp_profile_id = 0) const;

    [[nodiscard]] dispatch::AbuseForm buildFormForTarget(int64_t target_id) const;
    [[nodiscard]] const forensics::VerifiedOperatorEntry* reportOperator(const core::TargetRecord& target) const;

    [[nodiscard]] std::size_t writeArfDraftsToDir(
        const std::filesystem::path& out_dir,
        std::optional<core::MungeMode> requested_munge = std::nullopt,
        std::string* error = nullptr) const;

    [[nodiscard]] bool sendApprovedBatchSync(
        int64_t profile_id,
        bool dry_run,
        std::vector<DispatchItemResult>* results_out = nullptr,
        std::string* error = nullptr,
        std::optional<int64_t> filter_msg_id = std::nullopt);

    [[nodiscard]] bool isSmtpProfilePaused(int64_t profile_id) const;
    [[nodiscard]] dispatch::SmtpRateLimit effectiveSmtpRateLimit(int64_t profile_id) const;
    [[nodiscard]] bool isContactPermanentlySuppressed(std::string_view contact) const;
    [[nodiscard]] std::size_t resumableTargetCount(std::optional<int64_t> filter_msg_id = std::nullopt) const;
    void resumeFailedBatch(int64_t smtp_profile_id, bool dry_run = false, bool include_rejected = true);
    void resumeFailedForMessage(int64_t msg_id, int64_t smtp_profile_id, bool dry_run = false,
                                bool include_rejected = true);
    [[nodiscard]] bool resumeFailedBatchSync(
        int64_t profile_id, bool dry_run, bool include_rejected = true,
        std::vector<DispatchItemResult>* results_out = nullptr,
        std::string* error = nullptr,
        std::optional<int64_t> filter_msg_id = std::nullopt);

    // Mailhost Calibration, IMAP Pull & Watch Folder
    [[nodiscard]] forensics::MailhostCalibrationResult calibrateMailhostsFromDir(
        const std::filesystem::path& dir,
        bool persist = true);

    [[nodiscard]] dispatch::ImapPullResult pullImapFolderSync(
        int64_t imap_profile_id,
        std::string folder_name,
        bool manual_curated_folder = false,
        bool ingest_pulled = true,
        std::string* error = nullptr);

    [[nodiscard]] bool startWatchFolder(
        const std::filesystem::path& watch_dir,
        std::string* error = nullptr);
    void stopWatchFolder();
    [[nodiscard]] bool isWatchingFolder() const noexcept;

    // Profile / Mailhost / Identity / Suppression / Campaign CRUD wrappers
    [[nodiscard]] std::optional<int64_t> saveProfile(
        core::ProfileRecord profile,
        std::optional<std::string_view> secret_plaintext = std::nullopt,
        std::string* error = nullptr);
    [[nodiscard]] bool updateProfile(
        core::ProfileRecord profile,
        std::optional<std::string_view> secret_plaintext = std::nullopt,
        std::string* error = nullptr);
    [[nodiscard]] bool deleteProfile(int64_t profile_id, std::string* error = nullptr);
    [[nodiscard]] std::optional<core::ProfileRecord> getProfile(int64_t profile_id) const;
    [[nodiscard]] std::vector<core::ProfileRecord> listProfiles(
        std::optional<core::ProfileKind> kind = std::nullopt) const;

    [[nodiscard]] std::optional<int64_t> addMailhost(
        const core::MailhostRecord& mh,
        std::string* error = nullptr);
    [[nodiscard]] std::optional<int64_t> trustMailhostDomain(
        std::string_view hostname,
        std::string* error = nullptr);
    [[nodiscard]] bool deleteMailhost(int64_t mailhost_id, std::string* error = nullptr);
    [[nodiscard]] std::vector<core::MailhostRecord> listMailhosts() const;

    [[nodiscard]] std::optional<int64_t> addUserIdentity(
        const core::UserIdentityRecord& identity,
        std::string* error = nullptr);
    [[nodiscard]] bool deleteUserIdentity(int64_t identity_id, std::string* error = nullptr);
    [[nodiscard]] std::vector<core::UserIdentityRecord> listUserIdentities() const;

    [[nodiscard]] bool removeSuppression(
        std::string_view contact_or_domain,
        std::string* error = nullptr);
    [[nodiscard]] std::vector<store::Store::SuppressionRecord> listSuppressions() const;

    [[nodiscard]] std::vector<core::CampaignSummary> listCampaigns() const;
    [[nodiscard]] std::vector<core::TargetRecord> listTargetsForMessage(int64_t msg_id) const;
    [[nodiscard]] std::vector<core::TargetRecord> listTargetsByState(core::DecisionState state) const;
    [[nodiscard]] std::vector<core::OutboxDispatchRecord> listRecentOutbox(int64_t limit = 200) const;

    // SMTP Connectivity & Authentication Verification (no message sent, no policy/quota impact)
    void syncMailbox(int64_t profile_id, std::string folder, bool replies,
                     std::function<void(bool, std::string)> done);
    void
    testMailProfileAsync(core::ProfileRecord profile, std::optional<std::string_view> secret_plaintext,
                         std::function<void(bool ok, dispatch::SmtpSendResult result, std::string summary)> cb);

    // CanaryGate & Auto-Send helpers
    [[nodiscard]] bool sendCanaryChallenge(
        int64_t smtp_profile_id,
        std::string_view sender_email,
        std::string_view test_mailbox_email,
        std::string* challenge_token_out = nullptr,
        dispatch::SmtpSendResult* result_out = nullptr,
        std::string* error = nullptr);

    void sendCanaryChallengeAsync(
        int64_t smtp_profile_id,
        std::string sender_email,
        std::string test_mailbox_email,
        std::function<void(bool ok, std::string challenge_token, dispatch::SmtpSendResult result, std::string error)> cb);

    [[nodiscard]] bool confirmCanaryChallenge(
        int64_t smtp_profile_id,
        std::string_view received_text);

    [[nodiscard]] bool setAutoSendEnabled(
        bool enabled,
        int64_t smtp_profile_id = 0,
        std::string* error = nullptr);

    [[nodiscard]] bool canEnableAutoSend(int64_t smtp_profile_id = 0) const;
    [[nodiscard]] bool isAutoSendEnabled() const noexcept { return auto_send_enabled_.load(std::memory_order_acquire); }

    void setActiveSmtpProfileId(int64_t profile_id);
    [[nodiscard]] int64_t activeSmtpProfileId() const noexcept {
        return active_smtp_profile_id_.load(std::memory_order_acquire);
    }

    [[nodiscard]] const auto& providerDirectory() const noexcept { return policy_engine_.operators(); }
    [[nodiscard]] const auto& manualChannels() const noexcept { return policy_engine_.manualChannels(); }
    [[nodiscard]] std::string reportPortal(const core::TargetRecord& target) const;
    [[nodiscard]] bool needsReportForm(const core::TargetRecord& target) const;
    void setMessageChainEnabled(int64_t msg_id, bool enabled);
    [[nodiscard]] bool messageChainEnabled(int64_t msg_id) const;
    void setTargetMungeMode(int64_t target_id, core::MungeMode mode);
    [[nodiscard]] std::optional<core::MungeMode> targetMungeMode(int64_t target_id) const;

    void setUnrollerProxyUrl(std::string proxy_url);
    [[nodiscard]] std::string unrollerProxyUrl() const;

    // Metrics & subsystem accessors
    [[nodiscard]] WhodisMetrics whodisMetrics() const;
    [[nodiscard]] const core::PslLookup& psl() const noexcept { return psl_; }
    [[nodiscard]] net::NetReactor& reactor() noexcept { return reactor_; }
    [[nodiscard]] store::Store& store() noexcept { return store_; }
    [[nodiscard]] core::SecretVault& vault() noexcept { return vault_; }

private:
    [[nodiscard]] bool hasProtectedOutbox(int64_t target_id) const;
    [[nodiscard]] std::vector<core::TargetRecord> resumableTargets(
        std::optional<int64_t> filter_msg_id, bool include_rejected) const;
    void scheduleBatch(int64_t profile_id, bool dry_run, std::optional<int64_t> filter_msg_id, bool resume,
                       bool include_rejected, Selection selected = {});
    void notifyReportProgress(const core::TargetRecord& target, core::ReportStage stage, bool digest = false);
    void notifyBatchComplete(const BatchDispatchSummary& summary);
    bool dispatchBatchSync(int64_t profile_id, bool dry_run, std::vector<DispatchItemResult>* results_out,
                           std::string* error, std::optional<int64_t> filter_msg_id, bool resume,
                           bool include_rejected, Selection selected = {});
    bool runBatch(BatchDispatchSummary& summary, bool dry_run, std::vector<DispatchItemResult>* results_out,
                  std::string* error, std::optional<int64_t> filter_msg_id, bool resume, bool include_rejected,
                  Selection selected = {});

    struct PendingIntakeItem {
        enum class Kind { EmlFile, MboxFile, RawBytes };
        Kind kind = Kind::RawBytes;
        std::filesystem::path file_path;
        std::string raw_bytes;
        core::IngestSource source = core::IngestSource::Cli;
        core::IngestOriginTrust trust = core::IngestOriginTrust::UserConfirmed;
    };

    struct MessageWorkContext;

    struct IpSingleflightWaiter {
        std::string ip;
        std::function<void(core::WhodisResult)> cb;
    };

    struct QueuedWhodisIp {
        std::string ip;
        std::string sf_key;
        core::OpSecMode mode = core::OpSecMode::Passive;
    };

    struct QueuedWhodisDomain {
        std::string domain;
        core::OpSecMode mode = core::OpSecMode::Passive;
    };

    struct CachedAuthMeta {
        core::AuthSummary auth;
        std::string from_address;
        std::string from_domain;
        uint32_t origin_asn = 0;
        std::string queue_id;
    };

    void enqueueIntakeItem(PendingIntakeItem item);
    void pumpPhaseA();
    void runPhaseAItem(PendingIntakeItem item);
    void runPhaseARawMessage(
        std::string raw_bytes,
        core::IngestSource source,
        core::IngestOriginTrust trust);

    void startPhaseBOnReactor(std::shared_ptr<MessageWorkContext> ctx);
    void startPhaseBStage2MxOnReactor(std::shared_ptr<MessageWorkContext> ctx);
    void submitPhaseC(std::shared_ptr<MessageWorkContext> ctx);
    void enqueuePhaseCRetry(std::shared_ptr<MessageWorkContext> ctx);
    void schedulePhaseCRetryDrain();
    void drainPhaseCRetryQueue();
    void completePendingPhaseCRetries() noexcept;
    void runPhaseC(std::shared_ptr<MessageWorkContext> ctx);
    void completeMessageWork(const std::string& sha256);

    // Plane 2 async enrichment helpers (called strictly on reactor_ thread)
    void resolveIpRegistrationOnReactor(
        const std::string& ip,
        core::OpSecMode mode,
        std::function<void(core::WhodisResult)> cb,
        bool exact_ip_only = false);
    void scheduleWhodisIpFlushOnReactor();
    void flushWhodisIpBatchOnReactor();

    void resolveDomainRegistrationOnReactor(
        const std::string& domain,
        core::OpSecMode mode,
        std::function<void(core::WhodisResult)> cb);
    void scheduleWhodisDomainFlushOnReactor();
    void flushWhodisDomainBatchOnReactor();

    void resolveContactMxOnReactor(
        const std::string& domain,
        core::OpSecMode mode,
        std::function<void(forensics::MxValidationInfo)> cb);

    [[nodiscard]] core::IDnsResolver* activeDns() const noexcept;
    [[nodiscard]] core::IWhodisClient* activeWhodis() const noexcept;

    [[nodiscard]] std::vector<core::MailhostRecord> snapshotMailhosts() const;
    [[nodiscard]] std::vector<core::UserIdentityRecord> snapshotUserIdentities() const;
    [[nodiscard]] std::vector<std::string> snapshotUserIdentityStrings() const;
    [[nodiscard]] std::unordered_set<std::string> snapshotSuppressionSet() const;
    void refreshConfigCachesFromStore();
    bool ignoreMessageImpl(int64_t msg_id, std::string_view reason, std::string* error,
                           const WhitelistMessageResult* whitelist);
    [[nodiscard]] CachedAuthMeta senderFor(const core::MessageRecord& msg) const;
    [[nodiscard]] bool canDispatchMessage(int64_t msg_id) const;
    [[nodiscard]] bool isFreemail(std::string_view domain) const;
    void hydrateStateFromStore();

    void appendReportForm(std::vector<core::ReportFormLink>& forms, const core::TargetRecord& target) const;
    void updateRowSummaryForMessage(int64_t msg_id);
    void notifyRowsChanged();
    void emitTranscriptLine(std::string line);

    [[nodiscard]] int64_t effectiveNowUtc() const noexcept;
    [[nodiscard]] std::string resolveReporterFromEmail(int64_t smtp_profile_id = 0) const;
    [[nodiscard]] std::optional<dispatch::ArfRequest> buildArfRequestForTarget(
        int64_t target_id,
        std::optional<core::MungeMode> requested_munge,
        bool relay_supports_8bitmime,
        bool force_headers_only,
        int64_t smtp_profile_id,
        std::string* error = nullptr) const;
    void persistMessageStateAfterDispatch(int64_t msg_id);

    EngineOptions options_;
    std::filesystem::path data_dir_;
    std::size_t worker_count_ = 2U;
    std::size_t max_phase_a_credits_ = 4U;
    std::size_t max_in_flight_limit_ = 8U;
    std::size_t max_phase_c_retry_queue_ = 4096U;

    std::atomic<bool> initialized_{false};
    std::atomic<bool> shutting_down_{false};
    std::atomic<bool> shutdown_done_{false};
    std::atomic<core::OpSecMode> opsec_mode_{core::OpSecMode::Passive};
    std::atomic<bool> auto_send_enabled_{false};
    std::atomic<int64_t> active_smtp_profile_id_{0};
    std::shared_ptr<std::atomic<bool>> alive_flag_ = std::make_shared<std::atomic<bool>>(true);

    // Core / parser / forensics static engines (immutable after initialize())
    core::PslLookup psl_;
    parser::UrlExtractor url_extractor_;
    parser::EspRuleEngine esp_engine_;
    parser::MimeParser mime_parser_;
    forensics::TargetPolicyEngine policy_engine_;
    std::vector<std::string> curated_portals_;

    // Plane 3B storage & vault
    mutable store::Store store_;
    std::unique_ptr<store::BlobStore> blob_store_;
    core::SecretVault vault_;

    // Plane 2 reactor & network / dispatch subsystems
    net::NetReactor reactor_;
    std::unique_ptr<net::CidrTrie> cidr_trie_;
    std::unique_ptr<net::DnsAresClient> owned_dns_;
    std::unique_ptr<net::WhodisClient> owned_whodis_;
    std::unique_ptr<dispatch::SmtpPool> smtp_pool_;
    std::unique_ptr<dispatch::ImapClient> imap_client_;
    std::unique_ptr<dispatch::RedirectUnroller> unroller_;
    std::unique_ptr<DirectoryWatcher> dir_watcher_;
    dispatch::CanaryGate canary_gate_;

    // Plane 3A CPU thread pool & bounded intake credit feeder
    std::unique_ptr<nuski::ThreadPool> thread_pool_;
    std::unique_ptr<nuski::SerialLane> dispatch_lane_;
    mutable std::mutex intake_mu_;
    std::deque<PendingIntakeItem> intake_queue_;
    std::size_t in_flight_phase_a_ = 0;

    std::atomic<uint64_t> in_flight_messages_{0};
    std::atomic<uint64_t> intake_added_{0}, intake_duplicates_{0}, intake_skipped_{0}, intake_replies_{0};
    std::atomic<uint32_t> dns_in_flight_{0};
    mutable std::mutex phase_c_retry_mu_;
    std::deque<std::shared_ptr<MessageWorkContext>> phase_c_retry_queue_;
    net::NetReactor::TimerId phase_c_retry_timer_ = 0;
    mutable std::mutex idle_mu_;
    std::condition_variable idle_cv_;

    // Active dedup & clustering state
    mutable std::mutex dedup_mu_;
    std::unordered_set<std::string> known_sha256s_;
    std::unordered_set<std::string> known_canonical_sha256s_;
    std::unordered_set<std::string> active_sha256s_;
    std::unordered_set<std::string> active_canonical_sha256s_;
    std::unordered_map<std::string, std::string> active_sha256_to_canonical_;
    std::unordered_map<int64_t, std::string> msg_canonical_sha256s_;

    mutable std::mutex cluster_mu_;
    parser::CampaignClusterer clusterer_;

    mutable std::mutex cooldown_mu_;
    dispatch::CooldownCoalescer cooldown_;
    std::unordered_set<int64_t> retry_targets_;

    // Cached config snapshots (updated by CRUD methods)
    mutable std::mutex config_mu_;
    std::vector<core::MailhostRecord> cached_mailhosts_;
    std::vector<core::UserIdentityRecord> cached_identities_;
    std::unordered_set<std::string> cached_suppressions_;
    std::unordered_set<std::string> bounced_mailboxes_;
    std::unordered_set<int64_t> chain_messages_;
    std::unordered_map<int64_t, core::MungeMode> target_munge_overrides_;
    std::string active_unroller_proxy_url_;

    // Lightweight UI RowSummary snapshot & compact per-message auth cache
    mutable std::mutex rows_mu_;
    std::unordered_map<int64_t, core::RowSummary> row_summaries_;
    std::unordered_map<int64_t, CachedAuthMeta> auth_meta_cache_;

    // Observers
    mutable std::mutex observers_mu_;
    EngineObservers observers_;

    // Plane 2 reactor-thread-only singleflight, cache, and micro-batching state
    std::unordered_map<std::string, std::vector<IpSingleflightWaiter>> inflight_ip_sf_;
    std::vector<QueuedWhodisIp> whodis_ip_batch_queue_;
    net::NetReactor::TimerId whodis_ip_flush_timer_ = 0;

    std::unordered_map<std::string, core::WhodisResult> domain_whodis_cache_;
    std::unordered_map<std::string, std::vector<std::function<void(core::WhodisResult)>>> inflight_domain_sf_;
    std::vector<QueuedWhodisDomain> whodis_domain_batch_queue_;
    net::NetReactor::TimerId whodis_domain_flush_timer_ = 0;

    std::unordered_map<std::string, forensics::MxValidationInfo> mx_cache_;
    std::unordered_map<std::string, std::vector<std::function<void(forensics::MxValidationInfo)>>> inflight_mx_sf_;

    // Atomic Whodis / CIDR coalescing metrics
    std::atomic<uint64_t> metric_total_ip_lookups_{0};
    std::atomic<uint64_t> metric_cidr_cache_hits_{0};
    std::atomic<uint64_t> metric_whodis_batches_sent_{0};
    std::atomic<uint64_t> metric_whodis_targets_queried_{0};
};

} // namespace spamsheriff::cli
