#pragma once

#include "core/interfaces.h"
#include "core/types.h"
#include "net/reactor.h"
#include "store/db.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace spamsheriff::dispatch {

// RFC 4616 SASL AUTH PLAIN implementation (ISmtpAuth seam).
class SmtpAuthPlain final : public core::ISmtpAuth {
public:
    [[nodiscard]] std::string_view mechanismName() const noexcept override { return "PLAIN"; }

    [[nodiscard]] core::SmtpAuthResult buildInitialResponse(
        std::string_view username,
        std::string_view secret) const override;

    [[nodiscard]] std::optional<std::string> handleChallenge(
        std::string_view server_challenge_b64,
        std::string_view username,
        std::string_view secret) const override;
};

// RFC 4954 / legacy SASL AUTH LOGIN implementation (ISmtpAuth seam).
class SmtpAuthLogin final : public core::ISmtpAuth {
public:
    [[nodiscard]] std::string_view mechanismName() const noexcept override { return "LOGIN"; }

    [[nodiscard]] core::SmtpAuthResult buildInitialResponse(
        std::string_view username,
        std::string_view secret) const override;

    [[nodiscard]] std::optional<std::string> handleChallenge(
        std::string_view server_challenge_b64,
        std::string_view username,
        std::string_view secret) const override;
};

struct SmtpReply {
    int32_t code = 0;
    std::string enhanced_code; // RFC 3463 X.Y.Z when present
    std::vector<std::string> lines;
    bool complete = false;
};

// Parses a single or multi-line SMTP reply buffer and extracts any RFC 3463 enhanced status code.
// On complete reply, consumes the reply bytes from `buffer` and returns SmtpReply with complete=true.
[[nodiscard]] SmtpReply tryParseSmtpReply(std::string& buffer);

struct SmtpRateLimit {
    int64_t per_minute = 20;
    int64_t per_hour = 150;
    int64_t per_day = 600;
};

[[nodiscard]] SmtpRateLimit rateLimitForPreset(std::string_view preset) noexcept;

struct TlsClientConfig {
    // Optional PEM-encoded trusted CA certificate(s) in memory (used by loopback tests or custom CAs).
    std::string ca_pem;
    // Optional path to a PEM CA bundle file.
    std::string ca_file;
    // When both ca_pem and ca_file are empty, OpenSSL default verify paths are used.
    bool use_default_verify_paths = true;
    // Expected peer hostname for SSL_set1_host (defaults to profile.host if empty).
    std::string verify_hostname;
    bool operator==(const TlsClientConfig&) const = default;
};

struct SmtpPoolOptions {
    std::string ehlo_domain = "spamsheriff.local";
    uint32_t max_messages_per_connection = 20U;
    std::chrono::milliseconds connect_timeout{10000};
    std::chrono::milliseconds command_timeout{30000};
    // Default >= 60s post-DATA timeout per specification.
    std::chrono::milliseconds post_data_timeout{60000};
    std::chrono::milliseconds idle_timeout{60000};
    TlsClientConfig tls{};
    // Optional custom clock for deterministic quota window tests (returns Unix epoch seconds).
    std::function<int64_t()> now_fn;
    // Only for short, deterministic loopback timeout tests.
    bool allow_short_timeout_for_test = false;
};

struct SmtpSendRequest {
    core::ProfileRecord profile;
    std::string secret;
    // Preferred auth mechanism ("PLAIN", "LOGIN", or empty for auto).
    std::string preferred_auth;
    std::string mail_from;
    std::string rcpt_to;
    // Complete RFC 5322 message (dot-stuffed automatically by SmtpPool).
    std::string rfc5322_message;
    bool requires_8bitmime = false;
    // When true, connects, negotiates TLS + AUTH (if username non-empty), issues NOOP, and closes
    // without sending any message or affecting profile quota/pause policy.
    bool verify_only = false;
    // Optional per-request TLS config override.
    std::optional<TlsClientConfig> tls_override;
    // Optional live redacted transcript observer.
    std::function<void(std::string_view)> on_transcript_line;
    std::function<void(core::ReportStage)> on_stage{};
};

struct SmtpSendResult {
    core::DecisionState final_state = core::DecisionState::Deferred;
    int32_t smtp_code = 0;
    std::string enhanced_code;
    std::string redacted_transcript;
    std::string error_detail;
    std::string tls_protocol_version;
    bool reused_connection = false;
    bool negotiated_8bitmime = false;
    bool data_terminator_sent = false;
    bool delivery_unknown = false;
    bool rate_halved = false;
    bool suppress_recipient = false;
    bool profile_paused = false;
    bool suggest_headers_only_fallback = false;
    std::size_t discarded_pre_tls_bytes = 0;
    bool quota_exceeded = false;
    int64_t retry_after_seconds = 0;
};

// Non-blocking OpenSSL TLS 1.2+/1.3 pooled SMTP client driven strictly on net::NetReactor.
class SmtpPool final {
public:
    SmtpPool(net::NetReactor& reactor, SmtpPoolOptions options = {});
    ~SmtpPool();

    SmtpPool(const SmtpPool&) = delete;
    SmtpPool& operator=(const SmtpPool&) = delete;

    // Sends a single message using a pooled TLS connection for req.profile.
    void sendMessage(
        SmtpSendRequest req,
        std::function<void(SmtpSendResult)> cb,
        store::Store* store = nullptr);

    // Verifies TCP + TLS (STARTTLS or Implicit TLS) + SASL AUTH (if username set) + NOOP
    // on an isolated non-pooled connection without sending any email or mutating profile policy/quota.
    void verifyConnection(
        SmtpSendRequest req,
        std::function<void(SmtpSendResult)> cb);

    // Claims the next QUEUED outbox record via DispatchLock-guarded Store::claimNextOutbox(),
    // checks persistent smtp_quota, dispatches over pooled TLS SMTP, and transitions
    // the outbox row atomically (strictly to DELIVERY_UNKNOWN on post-DATA disconnect/timeout).
    using PayloadBuilder = std::function<std::optional<SmtpSendRequest>(const core::OutboxDispatchRecord&)>;
    void dispatchNextOutbox(store::Store& store, store::DispatchLock& held_lock,
                            const core::ProfileRecord& profile, PayloadBuilder builder,
                            std::function<void(std::optional<int64_t> outbox_id, SmtpSendResult)> cb,
                            int64_t expected_id = 0);

    // Profile pause & adaptive rate-halving state inspection / management.
    [[nodiscard]] bool isProfilePaused(int64_t profile_id) const;
    void resumeProfile(int64_t profile_id, bool reset_rate_backoff = false);
    [[nodiscard]] SmtpRateLimit effectiveRateLimit(int64_t profile_id, std::string_view preset) const;
    [[nodiscard]] std::chrono::milliseconds postDataTimeout() const noexcept;

    // Closes all pooled connections cleanly.
    void closeAll();

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

// Benign random-challenge Canary Gate:
//   - Generates 1 benign synthetic ARF with a random verification challenge token (NEVER GTUBE).
//   - Unlocks Auto-Send only after challenge confirmation AND >= 1 direct_ingress mailhost.
class CanaryGate final {
public:
    struct CanaryMessage {
        std::string challenge_token;
        std::string arf_message_id;
        std::string rfc5322_message;
    };

    [[nodiscard]] static CanaryMessage buildBenignCanaryArf(
        std::string_view sender_email,
        std::string_view test_mailbox_email,
        int64_t now_utc = 0);

    // Sends 1 benign synthetic Canary ARF via SmtpPool and registers its challenge for profile_id.
    void sendCanary(
        SmtpPool& pool,
        const core::ProfileRecord& profile,
        std::string_view secret,
        std::string_view sender_email,
        std::string_view test_mailbox_email,
        std::function<void(bool ok, std::string challenge_token, SmtpSendResult)> cb,
        const std::optional<TlsClientConfig>& tls_override = std::nullopt);

    // Confirms receipt of the exact challenge token (via pasted text or IMAP fetch).
    // When `store` is supplied and open, persists `canary_verified_at` into `state.db`.
    [[nodiscard]] bool confirmChallenge(
        int64_t profile_id,
        std::string_view received_text,
        store::Store* store = nullptr);

    [[nodiscard]] bool isProfileCanaryVerified(int64_t profile_id) const;

    // Invalidates cached in-memory verification/pending challenge for profile_id
    // (e.g. after SMTP host/port/TLS/credentials are modified).
    void invalidateProfile(int64_t profile_id);

    // Auto-Send fail-closed gate: requires >= 1 DirectIngress mailhost AND verified Canary Gate.
    [[nodiscard]] bool canEnableAutoSend(store::Store& store, int64_t profile_id) const;

private:
    struct State {
        std::mutex mu;
        struct Challenge {
            std::string token;
            bool accepted = false;
        };
        std::unordered_map<int64_t, Challenge> pending;
        std::unordered_map<int64_t, int64_t> verified_at;
    };
    std::shared_ptr<State> state_ = std::make_shared<State>();
};

} // namespace spamsheriff::dispatch
