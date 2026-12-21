#pragma once

#include "core/types.h"
#include "net/reactor.h"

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

// Strict globally-routable unicast SSRF allowlist:
// Blocks 0.0.0.0/8, 127/8, 10/8, 172.16/12, 192.168/16, 100.64/10, 169.254/16,
// 192.0.0/24, 198.18/15, 224/4, 240/4, ::, ::1, fe80::/10, fc00::/7, ff00::/8,
// 64:ff9b::/96, 64:ff9b:1::/48, 2002::/16, 2001::/32, and IPv4-mapped IPv6.
[[nodiscard]] bool isGlobalUnicastIp(std::string_view ip_text) noexcept;

// Returns true iff ip_text is an IPv4/IPv6 loopback address (127.0.0.0/8 or ::1).
[[nodiscard]] bool isLoopbackIp(std::string_view ip_text) noexcept;

// Extracts target URL from an HTML <meta http-equiv="refresh" content="...; url=..."> tag.
[[nodiscard]] std::optional<std::string> extractMetaRefreshUrl(std::string_view html);

struct CanaryScrubResult {
    bool ok = false;
    bool canary_in_path = false;
    bool query_scrubbed = false;
    std::string scrubbed_url;
    std::string warning;
    std::string error;
};

// Scrubs tracking/canary query parameters and aborts if user_identities encodings
// appear inside the URL path segments.
[[nodiscard]] CanaryScrubResult scrubUrlCanaries(
    std::string_view url,
    const std::vector<core::UserIdentityRecord>& user_identities);

enum class UnrollStatus {
    Completed,
    RefusedPassiveMode,
    InvalidUrl,
    BlockedSsrf,
    AbortedCanaryInPath,
    BodyCapExceeded,
    HeaderCapExceeded,
    MaxHopsReached,
    Timeout,
    ProxyError,
    NetworkError,
};

struct UnrollHop {
    uint32_t hop_index = 0;
    std::string request_url;
    std::string pinned_ip;
    long http_status = 0;
    std::string redirect_kind; // "location", "meta_refresh", or ""
    std::string next_url;
    std::size_t body_bytes = 0;
    std::size_t header_bytes = 0;
};

struct UnrollResult {
    UnrollStatus status = UnrollStatus::NetworkError;
    std::string initial_url;
    std::string final_url;
    std::vector<UnrollHop> hops;
    std::vector<std::string> warnings;
    std::string error_detail;
    bool body_cap_exceeded = false;
    bool header_cap_exceeded = false;
    bool query_was_scrubbed = false;
};

struct RedirectUnrollerOptions {
    uint32_t max_hops = 5U;
    std::chrono::milliseconds total_timeout{10000};
    std::chrono::milliseconds connect_timeout{5000};
    std::size_t max_body_bytes = 64U * 1024U;   // 64 KiB callback cap
    std::size_t max_header_bytes = 32U * 1024U; // 32 KiB callback cap
    std::string user_agent =
        "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0";
    // Optional fail-closed proxy URL (e.g. "socks5h://127.0.0.1:9050" or "http://...").
    std::string proxy_url;
    // Optional CA file for HTTPS verification (used in tests or private CAs).
    std::string ca_file;
    // TEST-ONLY opt-in allowing 127.0.0.1/::1 loopback targets and ephemeral ports.
    // MUST remain false in production.
    bool allow_loopback_for_test = false;
    // Optional custom host->IP resolver hook for deterministic tests.
    std::function<std::vector<std::string>(std::string_view host)> resolver_override;
};

// Opt-in libcurl CURLM RedirectUnroller driven strictly on net::NetReactor
// with non-reentrant socket/timer callbacks, strict global-unicast SSRF allowlist,
// fresh CURL* + CURLOPT_RESOLVE per hop, 64 KiB body / 32 KiB header callback caps,
// HTTP Location + <meta refresh>, canary scrubbing, and fail-closed socks5h:// proxy.
class RedirectUnroller final {
public:
    RedirectUnroller(net::NetReactor& reactor, RedirectUnrollerOptions options = {});
    ~RedirectUnroller();

    RedirectUnroller(const RedirectUnroller&) = delete;
    RedirectUnroller& operator=(const RedirectUnroller&) = delete;

    void unroll(
        std::string url,
        core::OpSecMode mode,
        std::vector<core::UserIdentityRecord> user_identities,
        std::function<void(UnrollResult)> cb);

    void cancelAll();

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

} // namespace spamsheriff::dispatch
