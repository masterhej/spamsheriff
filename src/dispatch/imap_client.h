#pragma once

#include "core/types.h"
#include "dispatch/smtp_pool.h"
#include "net/reactor.h"
#include "store/db.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace spamsheriff::dispatch {

struct ImapFetchedMessage {
    uint32_t uid = 0;
    std::size_t declared_size = 0;
    std::string raw_rfc5322;
};

struct ImapClientOptions {
    std::size_t max_message_bytes = 25U * 1024U * 1024U; // 25 MiB literal & RFC822.SIZE cap
    std::chrono::milliseconds connect_timeout{10000};
    std::chrono::milliseconds command_timeout{30000};
    TlsClientConfig tls{};
};

struct ImapPullRequest {
    core::ProfileRecord profile;
    std::string secret;
    std::string folder_name = "INBOX";
    bool use_authenticate_plain = false;
    bool manual_curated_folder = false;
    bool verify_only = false;
    bool defer_cursor = false;
    std::optional<TlsClientConfig> tls_override;
    std::function<void(std::string_view)> on_transcript_line;
};

struct ImapPullResult {
    bool ok = false;
    std::string error_detail;
    std::string tls_protocol_version;
    std::string redacted_transcript;
    uint32_t uidvalidity = 0;
    uint32_t previous_last_uid = 0;
    uint32_t new_last_uid = 0;
    bool uidvalidity_reset = false;
    bool supports_move = false;
    bool supports_uidplus = false;
    bool literal_cap_exceeded = false;
    std::size_t discarded_pre_tls_bytes = 0;
    std::vector<uint32_t> skipped_oversized_uids;
    std::vector<ImapFetchedMessage> messages;
};

struct ImapCleanupRequest {
    core::ProfileRecord profile;
    std::string secret;
    std::string folder_name = "INBOX";
    // Target folder for MOVE or UIDPLUS COPY+STORE+UID EXPUNGE (empty = delete only via UIDPLUS).
    std::string destination_folder = "Trash";
    std::vector<uint32_t> uids;
    bool use_authenticate_plain = false;
    std::optional<TlsClientConfig> tls_override;
    std::function<void(std::string_view)> on_transcript_line;
};

struct ImapCleanupResult {
    bool ok = false;
    std::string error_detail;
    std::string method_used; // "MOVE", "UIDPLUS", or ""
    bool refused_no_capability = false;
    bool supports_move = false;
    bool supports_uidplus = false;
    std::string redacted_transcript;
};

// Non-blocking OpenSSL IMAPS / STARTTLS client driven strictly on net::NetReactor.
//   - TLS 1.2+ (preferring TLS 1.3), SSL_VERIFY_PEER, SSL_set1_host, NO_PARTIAL_WILDCARDS
//   - Pre-STARTTLS buffered plaintext discard + post-TLS CAPABILITY reissue
//   - Complete LOGIN & AUTHENTICATE PLAIN credential redaction
//   - Per-folder imap_cursors(profile_id, folder_name) with UIDVALIDITY reset
//   - Two-phase fetch: UID FETCH <last+1>:* (UID RFC822.SIZE) -> filter uid > last_uid
//     && size <= 25 MiB -> UID FETCH <set> (UID BODY.PEEK[]) with 25 MiB literal cap
//   - Opt-in cleanup probing MOVE (RFC 6851) / UIDPLUS (RFC 4315); never bare EXPUNGE
class ImapClient final {
public:
    ImapClient(net::NetReactor& reactor, ImapClientOptions options = {});
    ~ImapClient();

    ImapClient(const ImapClient&) = delete;
    ImapClient& operator=(const ImapClient&) = delete;

    void pullFolder(
        ImapPullRequest req,
        store::Store& store,
        std::function<void(ImapPullResult)> cb);

    void cleanupMessages(
        ImapCleanupRequest req,
        std::function<void(ImapCleanupResult)> cb);

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

} // namespace spamsheriff::dispatch
