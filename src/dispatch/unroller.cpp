#include "dispatch/unroller.h"

#include "core/paths.h"
#include "core/sanitize.h"
#include "dispatch/address_lookup.h"
#include "net/cidr_trie.h"
#include "net/platform_socket.h"
#include "parser/url_extract.h"

#include <curl/curl.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cstdlib>
#include <future>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace spamsheriff::dispatch {

namespace {

void ensureCurlGlobalInit() {
    static std::once_flag once;
    std::call_once(once, []() {
        (void)curl_global_init(CURL_GLOBAL_DEFAULT);
        std::atexit([]() { curl_global_cleanup(); });
    });
}

bool isAsciiSpace(unsigned char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

std::string_view trimAscii(std::string_view s) noexcept {
    while (!s.empty() && isAsciiSpace(static_cast<unsigned char>(s.front()))) {
        s.remove_prefix(1);
    }
    while (!s.empty() && isAsciiSpace(static_cast<unsigned char>(s.back()))) {
        s.remove_suffix(1);
    }
    return s;
}

bool startsWithIgnoreCase(std::string_view s, std::string_view prefix) noexcept {
    if (s.size() < prefix.size()) {
        return false;
    }
    for (std::size_t i = 0; i < prefix.size(); ++i) {
        unsigned char a = static_cast<unsigned char>(s[i]);
        unsigned char b = static_cast<unsigned char>(prefix[i]);
        if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b - 'A' + 'a');
        if (a != b) {
            return false;
        }
    }
    return true;
}

std::string stripBrackets(std::string_view ip) {
    ip = trimAscii(ip);
    if (ip.size() >= 2U && ip.front() == '[' && ip.back() == ']') {
        ip = ip.substr(1U, ip.size() - 2U);
    }
    return std::string(ip);
}

bool isTrackingQueryParamName(std::string_view key_lower) noexcept {
    if (key_lower.rfind("utm_", 0) == 0) {
        return true;
    }
    static constexpr std::array<std::string_view, 25> kNames = {
        "email", "e", "mail", "to", "recipient", "rcpt", "recipient_id",
        "user", "uid", "userid", "user_id", "subscriber", "sub_id",
        "token", "t", "track", "trk", "cid", "rid", "mid",
        "fbclid", "gclid", "mc_eid", "mc_cid", "vero_id",
    };
    for (const auto n : kNames) {
        if (key_lower == n) {
            return true;
        }
    }
    return false;
}

std::vector<std::string> buildCanaryIdentityNeedles(const std::vector<core::UserIdentityRecord>& identities) {
    std::vector<std::string> needles;
    auto pushUnique = [&](std::string s) {
        if (s.size() >= 3U && std::find(needles.begin(), needles.end(), s) == needles.end()) {
            needles.push_back(std::move(s));
        }
    };
    auto addForms = [&](std::string_view raw) {
        const std::string lower = core::toLowerAscii(trimAscii(raw));
        if (lower.size() < 3U) {
            return;
        }
        pushUnique(lower);
        const auto bytes = std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(lower.data()), lower.size());
        std::string b64 = core::toLowerAscii(core::base64Encode(bytes));
        while (!b64.empty() && b64.back() == '=') {
            b64.pop_back();
        }
        pushUnique(b64);
        pushUnique(core::toLowerAscii(core::base64UrlEncode(bytes)));
        pushUnique(core::md5Hex(lower));
        pushUnique(core::sha1Hex(lower));
        pushUnique(core::sha256Hex(lower));

        const std::size_t at = lower.find('@');
        if (at != std::string::npos && at > 0U) {
            std::string verp = lower;
            verp[at] = '=';
            pushUnique(verp);
        }
    };

    for (const auto& id : identities) {
        addForms(id.email_lower);
        const std::string lower = core::toLowerAscii(trimAscii(id.email_lower));
        const std::size_t at = lower.find('@');
        if (at != std::string::npos && at >= 3U) {
            addForms(std::string_view(lower).substr(0, at));
        }
        for (const auto& alias : id.aliases) {
            addForms(alias);
            const std::string al = core::toLowerAscii(trimAscii(alias));
            const std::size_t a_at = al.find('@');
            if (a_at != std::string::npos && a_at >= 3U) {
                addForms(std::string_view(al).substr(0, a_at));
            }
        }
    }
    return needles;
}

bool containsIdentityNeedle(std::string_view text, const std::vector<std::string>& needles) {
    if (text.empty() || needles.empty()) {
        return false;
    }
    const std::string lower_raw = core::toLowerAscii(text);
    const std::string lower_dec = core::toLowerAscii(parser::percentDecodeBounded(text));
    for (const auto& n : needles) {
        if (lower_raw.find(n) != std::string::npos || lower_dec.find(n) != std::string::npos) {
            return true;
        }
    }
    return false;
}

struct ParsedUrlParts {
    bool valid = false;
    std::string scheme;
    std::string host;
    uint16_t port = 0;
    std::string path;
    std::string query;
    std::string normalized_url;
    std::string error;
};

ParsedUrlParts parseUrlWithCurl(std::string_view url_str) {
    ParsedUrlParts out;
    CURLU* h = curl_url();
    if (h == nullptr) {
        out.error = "curl_url() allocation failed";
        return out;
    }

    const std::string clean = core::stripCrLf(trimAscii(url_str));
    if (clean.empty()) {
        curl_url_cleanup(h);
        out.error = "empty URL";
        return out;
    }

    const CURLUcode set_rc = curl_url_set(h, CURLUPART_URL, clean.c_str(), 0);
    if (set_rc != CURLUE_OK) {
        curl_url_cleanup(h);
        out.error = "invalid URL syntax";
        return out;
    }

    // Reject embedded userinfo credentials (phishing/SSRF decoy).
    char* user = nullptr;
    if (curl_url_get(h, CURLUPART_USER, &user, 0) == CURLUE_OK && user != nullptr) {
        curl_free(user);
        curl_url_cleanup(h);
        out.error = "URL with embedded userinfo rejected";
        return out;
    }

    char* scheme = nullptr;
    char* host = nullptr;
    char* port = nullptr;
    char* path = nullptr;
    char* query = nullptr;
    char* full = nullptr;

    const bool ok_scheme = (curl_url_get(h, CURLUPART_SCHEME, &scheme, 0) == CURLUE_OK && scheme != nullptr);
    const bool ok_host = (curl_url_get(h, CURLUPART_HOST, &host, 0) == CURLUE_OK && host != nullptr);
    const bool ok_port = (curl_url_get(h, CURLUPART_PORT, &port, CURLU_DEFAULT_PORT) == CURLUE_OK && port != nullptr);
    (void)curl_url_get(h, CURLUPART_PATH, &path, 0);
    (void)curl_url_get(h, CURLUPART_QUERY, &query, 0);
    (void)curl_url_get(h, CURLUPART_URL, &full, 0);

    if (ok_scheme) out.scheme = core::toLowerAscii(scheme);
    if (ok_host) out.host = core::toLowerAscii(stripBrackets(host));
    if (ok_port) {
        unsigned int p = 0;
        const std::string_view psv(port);
        const auto rc = std::from_chars(psv.data(), psv.data() + psv.size(), p);
        if (rc.ec == std::errc{} && p > 0U && p <= 65535U) {
            out.port = static_cast<uint16_t>(p);
        }
    }
    if (path != nullptr) out.path = path;
    if (query != nullptr) out.query = query;
    if (full != nullptr) out.normalized_url = full;

    if (scheme) curl_free(scheme);
    if (host) curl_free(host);
    if (port) curl_free(port);
    if (path) curl_free(path);
    if (query) curl_free(query);
    if (full) curl_free(full);
    curl_url_cleanup(h);

    if (out.scheme != "http" && out.scheme != "https") {
        out.error = "disallowed URL scheme (only http/https permitted)";
        return out;
    }
    if (out.host.empty() || out.port == 0U) {
        out.error = "missing host or invalid port";
        return out;
    }
    out.valid = true;
    return out;
}

std::optional<std::string> resolveRelativeUrl(std::string_view base_url, std::string_view target_ref) {
    CURLU* h = curl_url();
    if (h == nullptr) {
        return std::nullopt;
    }
    const std::string base_clean = core::stripCrLf(trimAscii(base_url));
    const std::string ref_clean = core::stripCrLf(trimAscii(target_ref));
    if (curl_url_set(h, CURLUPART_URL, base_clean.c_str(), 0) != CURLUE_OK) {
        curl_url_cleanup(h);
        return std::nullopt;
    }
    if (curl_url_set(h, CURLUPART_URL, ref_clean.c_str(), 0) != CURLUE_OK) {
        curl_url_cleanup(h);
        return std::nullopt;
    }
    char* resolved = nullptr;
    std::optional<std::string> out;
    if (curl_url_get(h, CURLUPART_URL, &resolved, 0) == CURLUE_OK && resolved != nullptr) {
        out = std::string(resolved);
        curl_free(resolved);
    }
    curl_url_cleanup(h);
    return out;
}

std::string formatCurlResolveEntry(std::string_view host, uint16_t port, std::string_view ip) {
    std::string out(host);
    out.push_back(':');
    out.append(std::to_string(port));
    out.push_back(':');
    if (ip.find(':') != std::string_view::npos && (ip.empty() || ip.front() != '[')) {
        out.push_back('[');
        out.append(ip);
        out.push_back(']');
    } else {
        out.append(ip);
    }
    return out;
}

} // namespace

// --- Global-Unicast SSRF Allowlist ---

bool isLoopbackIp(std::string_view ip_text) noexcept {
    std::vector<uint8_t> bytes;
    if (!net::CidrTrie::parseIp(stripBrackets(ip_text), bytes)) {
        return false;
    }
    if (bytes.size() == 4U) {
        return bytes[0] == 127U;
    }
    if (bytes.size() == 16U) {
        for (std::size_t i = 0; i < 15U; ++i) {
            if (bytes[i] != 0U) return false;
        }
        return bytes[15] == 1U;
    }
    return false;
}

bool isGlobalUnicastIp(std::string_view ip_text) noexcept {
    std::vector<uint8_t> bytes;
    if (!net::CidrTrie::parseIp(stripBrackets(ip_text), bytes)) {
        return false;
    }
    if (bytes.size() == 4U) {
        const uint8_t b0 = bytes[0];
        const uint8_t b1 = bytes[1];
        const uint8_t b2 = bytes[2];
        if (b0 == 0U) return false;                                     // 0.0.0.0/8
        if (b0 == 10U) return false;                                    // 10.0.0.0/8
        if (b0 == 100U && (b1 & 0xC0U) == 64U) return false;            // 100.64.0.0/10 (CGNAT)
        if (b0 == 127U) return false;                                   // 127.0.0.0/8 (loopback)
        if (b0 == 169U && b1 == 254U) return false;                     // 169.254.0.0/16 (link-local/metadata)
        if (b0 == 172U && (b1 & 0xF0U) == 16U) return false;            // 172.16.0.0/12
        if (b0 == 192U && b1 == 0U && b2 == 0U) return false;           // 192.0.0.0/24
        if (b0 == 192U && b1 == 0U && b2 == 2U) return false;
        if (b0 == 192U && b1 == 88U && b2 == 99U) return false;
        if (b0 == 198U && b1 == 51U && b2 == 100U) return false;
        if (b0 == 203U && b1 == 0U && b2 == 113U) return false;
        if (b0 == 192U && b1 == 168U) return false;                     // 192.168.0.0/16
        if (b0 == 198U && (b1 & 0xFEU) == 18U) return false;            // 198.18.0.0/15
        if ((b0 & 0xF0U) == 224U) return false;                         // 224.0.0.0/4 (multicast)
        if (b0 >= 240U) return false;                                   // 240.0.0.0/4 (reserved/broadcast)
        return true;
    }
    if (bytes.size() == 16U) {
        // Strict allowlist: ONLY global unicast 2000::/3 is permitted.
        // Automatically blocks ::, ::1, ::ffff:0:0/96 (IPv4-mapped IPv6), 64:ff9b::/96 (NAT64),
        // 64:ff9b:1::/48, 100::/64, fc00::/7 (ULA), fe80::/10 (link-local), ff00::/8 (multicast).
        if ((bytes[0] & 0xE0U) != 0x20U) {
            return false;
        }
        // Block 6to4 (2002::/16) — can embed private IPv4
        if (bytes[0] == 0x20U && bytes[1] == 0x02U) {
            return false;
        }
        if (bytes[0] == 0x20 && bytes[1] == 1 && bytes[2] == 0x0d && bytes[3] == 0xb8) return false;
        if (bytes[0] == 0x3f && bytes[1] == 0xff && bytes[2] < 0x10) return false;
        // Block Teredo (2001::/32)
        if (bytes[0] == 0x20U && bytes[1] == 0x01U && bytes[2] == 0x00U && bytes[3] == 0x00U) {
            return false;
        }
        // Block Benchmarking (2001:2::/48)
        if (bytes[0] == 0x20U && bytes[1] == 0x01U && bytes[2] == 0x00U &&
            bytes[3] == 0x02U && bytes[4] == 0x00U && bytes[5] == 0x00U) {
            return false;
        }
        // Block ORCHID (2001:10::/28) and ORCHIDv2 (2001:20::/28)
        if (bytes[0] == 0x20U && bytes[1] == 0x01U && bytes[2] == 0x00U &&
            ((bytes[3] & 0xF0U) == 0x10U || (bytes[3] & 0xF0U) == 0x20U)) {
            return false;
        }
        return true;
    }
    return false;
}

// --- <meta http-equiv="refresh"> Extractor ---

std::optional<std::string> extractMetaRefreshUrl(std::string_view html) {
    const std::string lower = core::toLowerAscii(html);
    std::size_t pos = 0;

    while ((pos = lower.find("<meta", pos)) != std::string::npos) {
        const std::size_t after_name = pos + 5U;
        if (after_name < lower.size() && !isAsciiSpace(static_cast<unsigned char>(lower[after_name]))) {
            pos = after_name;
            continue;
        }
        const std::size_t tag_end = html.find('>', after_name);
        if (tag_end == std::string_view::npos) {
            break;
        }
        const std::string_view tag_orig = html.substr(after_name, tag_end - after_name);
        const std::string_view tag_low = std::string_view(lower).substr(after_name, tag_end - after_name);

        // Parse attributes inside <meta ...>
        bool is_refresh = false;
        std::string content_val;

        std::size_t ap = 0;
        while (ap < tag_orig.size()) {
            while (ap < tag_orig.size() && (isAsciiSpace(static_cast<unsigned char>(tag_orig[ap])) || tag_orig[ap] == '/')) {
                ++ap;
            }
            const std::size_t kstart = ap;
            while (ap < tag_orig.size() && tag_orig[ap] != '=' &&
                   !isAsciiSpace(static_cast<unsigned char>(tag_orig[ap])) && tag_orig[ap] != '/') {
                ++ap;
            }
            const std::string_view key = tag_low.substr(kstart, ap - kstart);
            while (ap < tag_orig.size() && isAsciiSpace(static_cast<unsigned char>(tag_orig[ap]))) {
                ++ap;
            }
            std::string_view val;
            if (ap < tag_orig.size() && tag_orig[ap] == '=') {
                ++ap;
                while (ap < tag_orig.size() && isAsciiSpace(static_cast<unsigned char>(tag_orig[ap]))) {
                    ++ap;
                }
                if (ap < tag_orig.size() && (tag_orig[ap] == '"' || tag_orig[ap] == '\'')) {
                    const char quote = tag_orig[ap++];
                    const std::size_t vstart = ap;
                    while (ap < tag_orig.size() && tag_orig[ap] != quote) {
                        ++ap;
                    }
                    val = tag_orig.substr(vstart, ap - vstart);
                    if (ap < tag_orig.size()) ++ap;
                } else {
                    const std::size_t vstart = ap;
                    while (ap < tag_orig.size() && !isAsciiSpace(static_cast<unsigned char>(tag_orig[ap]))) {
                        ++ap;
                    }
                    val = tag_orig.substr(vstart, ap - vstart);
                }
            }

            if (key == "http-equiv" && core::toLowerAscii(trimAscii(val)) == "refresh") {
                is_refresh = true;
            } else if (key == "content") {
                content_val = parser::decodeHtmlEntities(val);
            }
        }

        if (is_refresh && !content_val.empty()) {
            const std::string clow = core::toLowerAscii(content_val);
            std::size_t up = clow.find("url=");
            if (up != std::string::npos) {
                std::string_view target = trimAscii(std::string_view(content_val).substr(up + 4U));
                if (target.size() >= 2U &&
                    ((target.front() == '\'' && target.back() == '\'') ||
                     (target.front() == '"' && target.back() == '"'))) {
                    target = target.substr(1U, target.size() - 2U);
                }
                target = trimAscii(target);
                if (!target.empty()) {
                    return std::string(target);
                }
            }
        }
        pos = tag_end + 1U;
    }

    return std::nullopt;
}

// --- Canary Query & Path Scrubbing ---

CanaryScrubResult scrubUrlCanaries(
    std::string_view url,
    const std::vector<core::UserIdentityRecord>& user_identities) {
    CanaryScrubResult res;
    const ParsedUrlParts parsed = parseUrlWithCurl(url);
    if (!parsed.valid) {
        res.error = parsed.error;
        return res;
    }

    const auto needles = buildCanaryIdentityNeedles(user_identities);

    // 1. Check URL path segments for user_identities encodings (abort if present!).
    if (!parsed.path.empty() && !needles.empty()) {
        if (containsIdentityNeedle(parsed.path, needles)) {
            res.ok = false;
            res.canary_in_path = true;
            res.warning = "Aborted redirect unroll: user identity canary detected inside URL path";
            res.error = res.warning;
            return res;
        }
    }

    // 2. Scrub tracking & identity-bearing query parameters.
    if (parsed.query.empty()) {
        res.ok = true;
        res.scrubbed_url = parsed.normalized_url;
        return res;
    }

    std::vector<std::string> kept_pairs;
    std::size_t pos = 0;
    while (pos <= parsed.query.size()) {
        const std::size_t amp = parsed.query.find('&', pos);
        const std::string_view pair = (amp == std::string::npos)
            ? std::string_view(parsed.query).substr(pos)
            : std::string_view(parsed.query).substr(pos, amp - pos);

        if (!pair.empty()) {
            const std::size_t eq = pair.find('=');
            const std::string_view k = (eq == std::string_view::npos) ? pair : pair.substr(0, eq);
            const std::string_view v = (eq == std::string_view::npos) ? std::string_view{} : pair.substr(eq + 1U);
            const std::string k_lower = core::toLowerAscii(parser::percentDecodeBounded(k));

            if (isTrackingQueryParamName(k_lower) ||
                containsIdentityNeedle(v, needles) ||
                containsIdentityNeedle(k, needles)) {
                res.query_scrubbed = true;
            } else {
                kept_pairs.emplace_back(pair);
            }
        }
        if (amp == std::string::npos) {
            break;
        }
        pos = amp + 1U;
    }

    if (!res.query_scrubbed) {
        res.ok = true;
        res.scrubbed_url = parsed.normalized_url;
        return res;
    }

    CURLU* h = curl_url();
    if (h == nullptr) {
        res.error = "curl_url() allocation failed";
        return res;
    }
    (void)curl_url_set(h, CURLUPART_URL, parsed.normalized_url.c_str(), 0);
    if (kept_pairs.empty()) {
        (void)curl_url_set(h, CURLUPART_QUERY, nullptr, 0);
    } else {
        std::string new_q;
        for (std::size_t i = 0; i < kept_pairs.size(); ++i) {
            if (i > 0U) new_q.push_back('&');
            new_q.append(kept_pairs[i]);
        }
        (void)curl_url_set(h, CURLUPART_QUERY, new_q.c_str(), 0);
    }
    char* rebuilt = nullptr;
    if (curl_url_get(h, CURLUPART_URL, &rebuilt, 0) == CURLUE_OK && rebuilt != nullptr) {
        res.scrubbed_url = rebuilt;
        curl_free(rebuilt);
        res.ok = true;
    } else {
        res.error = "failed to rebuild scrubbed URL";
    }
    curl_url_cleanup(h);
    return res;
}

// --- RedirectUnroller Implementation (CURLM on NetReactor) ---

struct RedirectUnroller::Impl : public std::enable_shared_from_this<RedirectUnroller::Impl> {
    struct ActiveUnroll;

    struct HopContext {
        std::shared_ptr<ActiveUnroll> unroll;
        CURL* easy = nullptr;
        curl_slist* resolve_list = nullptr;
        curl_slist* header_list = nullptr;
        std::string request_url;
        std::string pinned_ip;
        std::string location_header;
        std::string body_buf;
        std::size_t header_bytes = 0;
        bool body_cap_exceeded = false;
        bool header_cap_exceeded = false;
        std::size_t max_body_bytes = 64U * 1024U;
        std::size_t max_header_bytes = 32U * 1024U;

        ~HopContext() {
            if (easy != nullptr) {
                curl_easy_cleanup(easy);
                easy = nullptr;
            }
            if (resolve_list != nullptr) {
                curl_slist_free_all(resolve_list);
                resolve_list = nullptr;
            }
            if (header_list != nullptr) {
                curl_slist_free_all(header_list);
                header_list = nullptr;
            }
        }
    };

    struct ActiveUnroll : public std::enable_shared_from_this<ActiveUnroll> {
        std::vector<core::UserIdentityRecord> user_identities;
        std::function<void(UnrollResult)> cb;
        UnrollResult result;
        std::chrono::steady_clock::time_point deadline;
        net::NetReactor::TimerId total_timer_id = 0;
        uint32_t hop_count = 0;
        std::shared_ptr<HopContext> current_hop;
        bool finished = false;
    };

    struct SockWatch {
        net::NetReactor::WatchId watch_id = 0;
        uint64_t generation = 0;
    };

    detail::AddressLookup lookup;
    net::NetReactor& reactor;
    RedirectUnrollerOptions options;

    // Owned strictly by the reactor thread.
    CURLM* multi = nullptr;
    bool initialized = false;
    bool shutdown_requested = false;
    net::NetReactor::TimerId curl_timer_id = 0;
    uint64_t sock_gen_seq = 1;
    std::unordered_map<curl_socket_t, SockWatch> sock_watches;
    std::unordered_map<CURL*, std::shared_ptr<HopContext>> active_hops;
    std::unordered_set<std::shared_ptr<ActiveUnroll>> active_unrolls;

    Impl(net::NetReactor& r, RedirectUnrollerOptions opts)
        : reactor(r), options(std::move(opts)) {
        core::initProcessRuntime();
        ensureCurlGlobalInit();
        options.max_hops = std::min(options.max_hops, 5U);
        options.total_timeout = std::min(options.total_timeout, std::chrono::milliseconds(10000));
        options.max_body_bytes = std::min<std::size_t>(options.max_body_bytes, 65536U);
        options.max_header_bytes = std::min<std::size_t>(options.max_header_bytes, 32768U);
    }

    static std::size_t curlWriteCallback(char* ptr, std::size_t size, std::size_t nmemb, void* userdata) {
        auto* ctx = static_cast<HopContext*>(userdata);
        if (ctx == nullptr) {
            return 0;
        }
        const std::size_t incoming = size * nmemb;
        if (incoming == 0U) {
            return 0;
        }
        // Strictly enforce 64 KiB body cap inside write callback (defeats chunked bombs!).
        if (ctx->body_buf.size() + incoming > ctx->max_body_bytes) {
            ctx->body_cap_exceeded = true;
            return 0; // Forces libcurl to abort immediately with CURLE_WRITE_ERROR.
        }
        ctx->body_buf.append(ptr, incoming);
        return incoming;
    }

    static std::size_t curlHeaderCallback(char* ptr, std::size_t size, std::size_t nmemb, void* userdata) {
        auto* ctx = static_cast<HopContext*>(userdata);
        if (ctx == nullptr) {
            return 0;
        }
        const std::size_t incoming = size * nmemb;
        if (incoming == 0U) {
            return 0;
        }
        // Strictly enforce 32 KiB header cap inside header callback (defeats header bombs!).
        if (ctx->header_bytes + incoming > ctx->max_header_bytes) {
            ctx->header_cap_exceeded = true;
            return 0;
        }
        ctx->header_bytes += incoming;

        const std::string_view line(ptr, incoming);
        if (startsWithIgnoreCase(line, "location:")) {
            ctx->location_header = std::string(trimAscii(line.substr(9U)));
        }
        return incoming;
    }

    // Non-reentrant CURLMOPT_SOCKETFUNCTION: only mutates deferred NetReactor watches.
    static int onCurlSocket(CURL* /*easy*/, curl_socket_t s, int what, void* userp, void* /*socketp*/) {
        auto* self = static_cast<Impl*>(userp);
        if (self == nullptr || self->shutdown_requested) {
            return 0;
        }

        auto it = self->sock_watches.find(s);
        if (what == CURL_POLL_REMOVE) {
            if (it != self->sock_watches.end()) {
                self->reactor.removeWatch(it->second.watch_id);
                self->sock_watches.erase(it);
            }
            return 0;
        }

        short events = 0;
        if (what == CURL_POLL_IN || what == CURL_POLL_INOUT) {
            events |= net::NetReactor::kEventRead;
        }
        if (what == CURL_POLL_OUT || what == CURL_POLL_INOUT) {
            events |= net::NetReactor::kEventWrite;
        }

        if (it != self->sock_watches.end()) {
            self->reactor.updateWatch(it->second.watch_id, events);
        } else {
            const uint64_t gen = self->sock_gen_seq++;
            std::weak_ptr<Impl> weak_self = self->shared_from_this();
            const auto wid =
                self->reactor.addWatch(s, events, [weak_self, gen](net::NativeSocket fd, short revents) {
                    auto locked = weak_self.lock();
                    if (!locked || locked->shutdown_requested || locked->multi == nullptr) {
                        return;
                    }
                    const auto wit = locked->sock_watches.find(fd);
                    if (wit == locked->sock_watches.end() || wit->second.generation != gen) {
                        return;
                    }
                    int ev_mask = 0;
                    if ((revents & net::NetReactor::kEventRead) != 0) ev_mask |= CURL_CSELECT_IN;
                    if ((revents & net::NetReactor::kEventWrite) != 0) ev_mask |= CURL_CSELECT_OUT;
                    int running = 0;
                    (void)curl_multi_socket_action(locked->multi, fd, ev_mask, &running);
                    locked->drainMultiInfo();
                });
            self->sock_watches.emplace(s, SockWatch{wid, gen});
        }
        return 0;
    }

    // Non-reentrant CURLMOPT_TIMERFUNCTION: schedules deferred reactor timer, never calls curl_multi_socket_action inline.
    static int onCurlTimer(CURLM* /*multi*/, long timeout_ms, void* userp) {
        auto* self = static_cast<Impl*>(userp);
        if (self == nullptr || self->shutdown_requested) {
            return 0;
        }
        if (self->curl_timer_id != 0) {
            self->reactor.cancelTimer(self->curl_timer_id);
            self->curl_timer_id = 0;
        }
        if (timeout_ms < 0) {
            return 0;
        }
        std::weak_ptr<Impl> weak_self = self->shared_from_this();
        self->curl_timer_id = self->reactor.callAfter(
            std::chrono::milliseconds(timeout_ms),
            [weak_self]() {
                auto locked = weak_self.lock();
                if (!locked || locked->shutdown_requested || locked->multi == nullptr) {
                    return;
                }
                locked->curl_timer_id = 0;
                int running = 0;
                (void)curl_multi_socket_action(locked->multi, CURL_SOCKET_TIMEOUT, 0, &running);
                locked->drainMultiInfo();
            });
        return 0;
    }

    bool ensureMultiOnReactor() {
        if (initialized) {
            return multi != nullptr;
        }
        initialized = true;
        multi = curl_multi_init();
        if (multi == nullptr) {
            return false;
        }
        (void)curl_multi_setopt(multi, CURLMOPT_SOCKETFUNCTION, &Impl::onCurlSocket);
        (void)curl_multi_setopt(multi, CURLMOPT_SOCKETDATA, this);
        (void)curl_multi_setopt(multi, CURLMOPT_TIMERFUNCTION, &Impl::onCurlTimer);
        (void)curl_multi_setopt(multi, CURLMOPT_TIMERDATA, this);
        return true;
    }

    void finishUnroll(const std::shared_ptr<ActiveUnroll>& u, UnrollStatus status, std::string detail = {}) {
        if (u->finished) {
            return;
        }
        u->finished = true;
        if (u->total_timer_id != 0) {
            reactor.cancelTimer(u->total_timer_id);
            u->total_timer_id = 0;
        }
        if (u->current_hop && u->current_hop->easy != nullptr) {
            if (multi != nullptr) {
                (void)curl_multi_remove_handle(multi, u->current_hop->easy);
            }
            active_hops.erase(u->current_hop->easy);
            u->current_hop.reset();
        }
        active_unrolls.erase(u);

        u->result.status = status;
        if (!detail.empty()) {
            u->result.error_detail = std::move(detail);
        }
        if (u->result.final_url.empty()) {
            u->result.final_url = u->result.initial_url;
        }
        if (u->cb) {
            auto cb = std::move(u->cb);
            cb(std::move(u->result));
        }
    }

    void startHop(const std::shared_ptr<ActiveUnroll>& u, std::string target_url,
                  std::optional<detail::AddressLookup::Addresses> resolved = std::nullopt) {
        if (u->finished || shutdown_requested) {
            return;
        }
        if (u->hop_count >= options.max_hops) {
            finishUnroll(u, UnrollStatus::MaxHopsReached, "maximum redirect hops reached");
            return;
        }

        const auto now = std::chrono::steady_clock::now();
        if (now >= u->deadline) {
            finishUnroll(u, UnrollStatus::Timeout, "total redirect unroll timeout exceeded");
            return;
        }

        // Step 1: Canary scrubbing (aborts if user_identities appear in URL path).
        const CanaryScrubResult scrub = scrubUrlCanaries(target_url, u->user_identities);
        if (scrub.canary_in_path) {
            u->result.warnings.push_back(scrub.warning);
            finishUnroll(u, UnrollStatus::AbortedCanaryInPath, scrub.error);
            return;
        }
        if (!scrub.ok) {
            finishUnroll(u, UnrollStatus::InvalidUrl, scrub.error);
            return;
        }
        if (scrub.query_scrubbed) {
            u->result.query_was_scrubbed = true;
        }
        target_url = scrub.scrubbed_url;
        if (u->hop_count == 0U) {
            u->result.initial_url = target_url;
        }
        u->result.final_url = target_url;

        // Step 2: Parse via curl_url() and enforce http/https + ports 80/443 strictly.
        const ParsedUrlParts parsed = parseUrlWithCurl(target_url);
        if (!parsed.valid) {
            finishUnroll(u, UnrollStatus::InvalidUrl, parsed.error);
            return;
        }

        const bool port_is_standard = (parsed.port == 80U || parsed.port == 443U);
        const bool host_is_loopback =
            (parsed.host == "localhost" || isLoopbackIp(parsed.host));
        if (!port_is_standard && !options.allow_loopback_for_test) {
            finishUnroll(u, UnrollStatus::BlockedSsrf,
                         "disallowed port " + std::to_string(parsed.port) + " (only 80/443 allowed)");
            return;
        }

        // Step 3: Proxy vs direct SSRF pinning.
        const bool using_proxy = !options.proxy_url.empty();
        std::string pinned_ip;
        long proxy_type = CURLPROXY_SOCKS5_HOSTNAME;
        std::vector<uint8_t> host_literal_bytes;
        const bool host_is_ip_literal = net::CidrTrie::parseIp(parsed.host, host_literal_bytes);

        if (using_proxy) {
            if (!port_is_standard && !(options.allow_loopback_for_test && host_is_loopback)) {
                finishUnroll(u, UnrollStatus::BlockedSsrf,
                             "disallowed port " + std::to_string(parsed.port) + " (only 80/443 allowed)");
                return;
            }
            if (startsWithIgnoreCase(options.proxy_url, "socks5h://")) {
                proxy_type = static_cast<long>(CURLPROXY_SOCKS5_HOSTNAME);
            } else if (startsWithIgnoreCase(options.proxy_url, "http://") ||
                       startsWithIgnoreCase(options.proxy_url, "https://")) {
                proxy_type = static_cast<long>(CURLPROXY_HTTP);
            } else {
                finishUnroll(u, UnrollStatus::ProxyError, "unsupported proxy scheme (require socks5h:// or http://)");
                return;
            }
            if (u->hop_count == 0U) {
                u->result.warnings.push_back(
                    "Remote proxy configured: proxy exit IPs bypass local global-unicast SSRF checks");
            }
            // Still block explicit non-global-unicast IP literals in the URL itself!
            if (host_is_ip_literal) {
                const bool allowed = isGlobalUnicastIp(parsed.host) ||
                                     (options.allow_loopback_for_test && isLoopbackIp(parsed.host));
                if (!allowed) {
                    finishUnroll(u, UnrollStatus::BlockedSsrf,
                                 "SSRF blocked non-global-unicast IP literal: " + parsed.host);
                    return;
                }
            }
        } else {
            // Direct mode: resolve host and verify EVERY returned IP against global-unicast allowlist.
            if (host_is_ip_literal) {
                resolved = detail::AddressLookup::Addresses{parsed.host};
            } else if (options.resolver_override) {
                resolved = options.resolver_override(parsed.host);
            } else if (!resolved) {
                lookup.resolve(reactor, parsed.host, [weak = weak_from_this(), u, target_url](auto ips) {
                    if (auto self = weak.lock()) self->startHop(u, target_url, std::move(ips));
                });
                return;
            }
            const auto& ips = *resolved;
            if (ips.empty()) {
                finishUnroll(u, UnrollStatus::NetworkError, "DNS resolution returned no addresses for " + parsed.host);
                return;
            }
            for (const auto& ip : ips) {
                const bool ok_ip = isGlobalUnicastIp(ip) ||
                                   (options.allow_loopback_for_test && isLoopbackIp(ip));
                if (!ok_ip) {
                    finishUnroll(u, UnrollStatus::BlockedSsrf,
                                 "SSRF blocked non-global-unicast target IP: " + ip);
                    return;
                }
            }
            pinned_ip = ips.front();
            if (!port_is_standard && !(options.allow_loopback_for_test && isLoopbackIp(pinned_ip))) {
                finishUnroll(u, UnrollStatus::BlockedSsrf,
                             "disallowed port " + std::to_string(parsed.port) + " (only 80/443 allowed)");
                return;
            }
        }

        if (!ensureMultiOnReactor()) {
            finishUnroll(u, UnrollStatus::NetworkError, "curl_multi_init failed");
            return;
        }

        // Step 4: Fresh CURL* handle per hop + CURLOPT_RESOLVE pinning.
        auto hop = std::make_shared<HopContext>();
        hop->unroll = u;
        hop->request_url = target_url;
        hop->pinned_ip = pinned_ip;
        hop->max_body_bytes = options.max_body_bytes;
        hop->max_header_bytes = options.max_header_bytes;
        hop->easy = curl_easy_init();
        if (hop->easy == nullptr) {
            finishUnroll(u, UnrollStatus::NetworkError, "curl_easy_init failed");
            return;
        }

        const auto rem_ms = std::max<int64_t>(
            100,
            std::chrono::duration_cast<std::chrono::milliseconds>(u->deadline - now).count());
        const auto conn_ms = std::min<int64_t>(rem_ms, options.connect_timeout.count());

        (void)curl_easy_setopt(hop->easy, CURLOPT_URL, target_url.c_str());
        (void)curl_easy_setopt(hop->easy, CURLOPT_FOLLOWLOCATION, 0L);
        (void)curl_easy_setopt(hop->easy, CURLOPT_PROTOCOLS_STR, "http,https");
        (void)curl_easy_setopt(hop->easy, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
        (void)curl_easy_setopt(hop->easy, CURLOPT_USERAGENT, options.user_agent.c_str());
        (void)curl_easy_setopt(hop->easy, CURLOPT_REFERER, static_cast<const char*>(nullptr));
        (void)curl_easy_setopt(hop->easy, CURLOPT_COOKIEFILE, static_cast<const char*>(nullptr));
        (void)curl_easy_setopt(hop->easy, CURLOPT_NOSIGNAL, 1L);
        (void)curl_easy_setopt(hop->easy, CURLOPT_TIMEOUT_MS, static_cast<long>(rem_ms));
        (void)curl_easy_setopt(hop->easy, CURLOPT_CONNECTTIMEOUT_MS, static_cast<long>(conn_ms));
        (void)curl_easy_setopt(hop->easy, CURLOPT_WRITEFUNCTION, &Impl::curlWriteCallback);
        (void)curl_easy_setopt(hop->easy, CURLOPT_WRITEDATA, hop.get());
        (void)curl_easy_setopt(hop->easy, CURLOPT_HEADERFUNCTION, &Impl::curlHeaderCallback);
        (void)curl_easy_setopt(hop->easy, CURLOPT_HEADERDATA, hop.get());
        (void)curl_easy_setopt(hop->easy, CURLOPT_SSL_VERIFYPEER, 1L);
        (void)curl_easy_setopt(hop->easy, CURLOPT_SSL_VERIFYHOST, 2L);
        (void)curl_easy_setopt(hop->easy, CURLOPT_SSLVERSION, static_cast<long>(CURL_SSLVERSION_TLSv1_2));
        std::string ca_file = options.ca_file;
        if (ca_file.empty()) {
            if (const auto bundle = core::resolveAssetPath("data/cacert.pem")) {
                ca_file = core::pathToUtf8(*bundle);
            }
#ifdef CURLSSLOPT_NATIVE_CA
            (void)curl_easy_setopt(hop->easy, CURLOPT_SSL_OPTIONS, static_cast<long>(CURLSSLOPT_NATIVE_CA));
#endif
        }
        if (!ca_file.empty() && (ca_file.find('\0') != ca_file.npos ||
                                 curl_easy_setopt(hop->easy, CURLOPT_CAINFO, ca_file.c_str()) != CURLE_OK)) {
            finishUnroll(u, UnrollStatus::NetworkError, "Cannot configure TLS CA file");
            return;
        }

        hop->header_list = curl_slist_append(hop->header_list, "Accept: text/html,application/xhtml+xml,*/*;q=0.8");
        hop->header_list = curl_slist_append(hop->header_list, "Accept-Language: en-US,en;q=0.5");
        (void)curl_easy_setopt(hop->easy, CURLOPT_HTTPHEADER, hop->header_list);

        // A multi handle shares a connection cache. Each hop must use its own
        // validated route even when a prior connection to that origin is idle.
        if (curl_easy_setopt(hop->easy, CURLOPT_FRESH_CONNECT, 1L) != CURLE_OK ||
            curl_easy_setopt(hop->easy, CURLOPT_FORBID_REUSE, 1L) != CURLE_OK ||
            curl_easy_setopt(hop->easy, CURLOPT_PROXY, options.proxy_url.c_str()) != CURLE_OK) {
            finishUnroll(u, UnrollStatus::NetworkError, "Cannot enforce HTTP route");
            return;
        }
        if (using_proxy) {
            // Ignore NO_PROXY even for loopback tests. Never retry directly.
            if (curl_easy_setopt(hop->easy, CURLOPT_NOPROXY, "") != CURLE_OK ||
                curl_easy_setopt(hop->easy, CURLOPT_PROXYTYPE, proxy_type) != CURLE_OK) {
                finishUnroll(u, UnrollStatus::ProxyError, "Cannot enforce proxy configuration");
                return;
            }
        } else if (!host_is_ip_literal) {
            const std::string entry = formatCurlResolveEntry(parsed.host, parsed.port, pinned_ip);
            hop->resolve_list = curl_slist_append(nullptr, entry.c_str());
            if (!hop->resolve_list ||
                curl_easy_setopt(hop->easy, CURLOPT_RESOLVE, hop->resolve_list) != CURLE_OK) {
                finishUnroll(u, UnrollStatus::BlockedSsrf, "Cannot pin validated address");
                return;
            }
        }

        u->current_hop = hop;
        active_hops.emplace(hop->easy, hop);

        const CURLMcode mrc = curl_multi_add_handle(multi, hop->easy);
        if (mrc != CURLM_OK) {
            active_hops.erase(hop->easy);
            u->current_hop.reset();
            finishUnroll(u, UnrollStatus::NetworkError, std::string("curl_multi_add_handle: ") + curl_multi_strerror(mrc));
            return;
        }

        // Kick CURLM asynchronously on next reactor turn (strictly non-reentrant).
        std::weak_ptr<Impl> weak_self = shared_from_this();
        reactor.post([weak_self]() {
            auto self = weak_self.lock();
            if (!self || self->shutdown_requested || self->multi == nullptr) {
                return;
            }
            int running = 0;
            (void)curl_multi_socket_action(self->multi, CURL_SOCKET_TIMEOUT, 0, &running);
            self->drainMultiInfo();
        });
    }

    void drainMultiInfo() {
        if (multi == nullptr) {
            return;
        }
        struct DoneTransfer {
            std::shared_ptr<HopContext> hop;
            CURLcode curl_rc = CURLE_OK;
            long http_code = 0;
        };
        std::vector<DoneTransfer> completed;

        int msgs_left = 0;
        while (CURLMsg* msg = curl_multi_info_read(multi, &msgs_left)) {
            if (msg->msg != CURLMSG_DONE) {
                continue;
            }
            CURL* easy = msg->easy_handle;
            const CURLcode curl_rc = msg->data.result;

            long http_code = 0;
            (void)curl_easy_getinfo(easy, CURLINFO_RESPONSE_CODE, &http_code);
            (void)curl_multi_remove_handle(multi, easy);

            auto it = active_hops.find(easy);
            if (it == active_hops.end()) {
                curl_easy_cleanup(easy);
                continue;
            }
            DoneTransfer dt;
            dt.hop = std::move(it->second);
            dt.curl_rc = curl_rc;
            dt.http_code = http_code;
            active_hops.erase(it);
            completed.push_back(std::move(dt));
        }

        for (auto& dt : completed) {
            auto& hop = dt.hop;
            const CURLcode curl_rc = dt.curl_rc;
            const long http_code = dt.http_code;

            auto u = hop->unroll;
            if (!u || u->finished) {
                continue;
            }
            u->current_hop.reset();

            UnrollHop hop_rec;
            hop_rec.hop_index = u->hop_count;
            hop_rec.request_url = hop->request_url;
            hop_rec.pinned_ip = hop->pinned_ip;
            hop_rec.http_status = http_code;
            hop_rec.body_bytes = hop->body_buf.size();
            hop_rec.header_bytes = hop->header_bytes;

            if (hop->header_cap_exceeded) {
                u->result.header_cap_exceeded = true;
                u->result.hops.push_back(std::move(hop_rec));
                finishUnroll(u, UnrollStatus::HeaderCapExceeded, "HTTP response headers exceeded 32 KiB cap");
                continue;
            }
            if (hop->body_cap_exceeded) {
                u->result.body_cap_exceeded = true;
                u->result.hops.push_back(std::move(hop_rec));
                finishUnroll(u, UnrollStatus::BodyCapExceeded, "HTTP response body exceeded 64 KiB cap");
                continue;
            }
            if (curl_rc != CURLE_OK) {
                u->result.hops.push_back(std::move(hop_rec));
                if (!options.proxy_url.empty()) {
                    finishUnroll(u, UnrollStatus::ProxyError,
                                 std::string("Fail-closed proxy error (no direct fallback): ") +
                                     curl_easy_strerror(curl_rc));
                } else if (curl_rc == CURLE_OPERATION_TIMEDOUT) {
                    finishUnroll(u, UnrollStatus::Timeout, curl_easy_strerror(curl_rc));
                } else {
                    finishUnroll(u, UnrollStatus::NetworkError, curl_easy_strerror(curl_rc));
                }
                continue;
            }

            // Check HTTP 3xx Location redirect or 2xx <meta http-equiv="refresh">
            std::optional<std::string> next_target;
            const bool is_http_redirect =
                (http_code == 301 || http_code == 302 || http_code == 303 ||
                 http_code == 307 || http_code == 308);
            if (is_http_redirect && !hop->location_header.empty()) {
                next_target = resolveRelativeUrl(hop->request_url, hop->location_header);
                hop_rec.redirect_kind = "location";
            } else if (http_code >= 200 && http_code < 300) {
                if (const auto meta_ref = extractMetaRefreshUrl(hop->body_buf)) {
                    next_target = resolveRelativeUrl(hop->request_url, *meta_ref);
                    hop_rec.redirect_kind = "meta_refresh";
                }
            }

            if (next_target.has_value() && !next_target->empty()) {
                hop_rec.next_url = *next_target;
                u->result.hops.push_back(std::move(hop_rec));
                u->hop_count += 1U;
                startHop(u, std::move(*next_target));
            } else {
                u->result.hops.push_back(std::move(hop_rec));
                u->result.final_url = hop->request_url;
                finishUnroll(u, UnrollStatus::Completed);
            }
        }
    }

    void cleanupOnReactor() {
        shutdown_requested = true;
        if (curl_timer_id != 0) {
            reactor.cancelTimer(curl_timer_id);
            curl_timer_id = 0;
        }
        auto unrolls_copy = std::move(active_unrolls);
        active_unrolls.clear();
        for (const auto& u : unrolls_copy) {
            if (u) {
                finishUnroll(u, UnrollStatus::NetworkError, "RedirectUnroller cancelled");
            }
        }
        active_hops.clear();
        for (auto& [s, sw] : sock_watches) {
            (void)s;
            reactor.removeWatch(sw.watch_id);
        }
        sock_watches.clear();
        if (multi != nullptr) {
            curl_multi_cleanup(multi);
            multi = nullptr;
        }
    }
};

RedirectUnroller::RedirectUnroller(net::NetReactor& reactor, RedirectUnrollerOptions options)
    : impl_(std::make_shared<Impl>(reactor, std::move(options))) {}

RedirectUnroller::~RedirectUnroller() {
    cancelAll();
}

void RedirectUnroller::unroll(
    std::string url,
    core::OpSecMode mode,
    std::vector<core::UserIdentityRecord> user_identities,
    std::function<void(UnrollResult)> cb) {
    // Strictly refuse to perform any active HTTP unrolling in Passive OpSec mode!
    if (mode == core::OpSecMode::Passive) {
        UnrollResult res;
        res.status = UnrollStatus::RefusedPassiveMode;
        res.initial_url = std::move(url);
        res.final_url = res.initial_url;
        res.error_detail = "RedirectUnroller refused: OpSecMode::Passive forbids outbound HTTP probes";
        if (cb) cb(std::move(res));
        return;
    }

    auto impl = impl_;
    impl->reactor.post([impl, url = std::move(url), user_identities = std::move(user_identities), cb = std::move(cb)]() mutable {
        if (impl->shutdown_requested) {
            UnrollResult res;
            res.status = UnrollStatus::NetworkError;
            res.initial_url = std::move(url);
            res.final_url = res.initial_url;
            res.error_detail = "RedirectUnroller is shutting down";
            if (cb) cb(std::move(res));
            return;
        }

        auto u = std::make_shared<Impl::ActiveUnroll>();
        u->user_identities = std::move(user_identities);
        u->cb = std::move(cb);
        u->result.initial_url = url;
        u->result.final_url = url;
        u->deadline = std::chrono::steady_clock::now() + impl->options.total_timeout;
        impl->active_unrolls.insert(u);

        std::weak_ptr<Impl> weak_impl = impl;
        std::weak_ptr<Impl::ActiveUnroll> weak_u = u;
        u->total_timer_id = impl->reactor.callAfter(impl->options.total_timeout, [weak_impl, weak_u]() {
            auto self = weak_impl.lock();
            auto active = weak_u.lock();
            if (self && active && !active->finished) {
                active->total_timer_id = 0;
                self->finishUnroll(active, UnrollStatus::Timeout, "total redirect unroll timeout exceeded");
            }
        });

        impl->startHop(u, std::move(url));
    });
}

void RedirectUnroller::cancelAll() {
    if (!impl_) {
        return;
    }
    if (!impl_->reactor.isRunning() || impl_->reactor.isReactorThread()) {
        impl_->cleanupOnReactor();
        return;
    }
    auto done = std::make_shared<std::promise<void>>();
    auto fut = done->get_future();
    auto impl = impl_;
    impl->reactor.post([impl, done]() {
        impl->cleanupOnReactor();
        done->set_value();
    });
    (void)fut.wait_for(std::chrono::seconds(2));
}

} // namespace spamsheriff::dispatch
