#include "dispatch/smtp_pool.h"

#include "core/paths.h"
#include "dispatch/address_lookup.h"
#include "core/sanitize.h"
#include "core/vault.h"
#include "dispatch/arf_builder.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <ctime>
#include <deque>
#include <future>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace spamsheriff::dispatch {

namespace {

bool isIpLiteral(std::string_view host) noexcept {
    std::string s(host);
    if (!s.empty() && s.front() == '[' && s.back() == ']') {
        s = s.substr(1, s.size() - 2);
    }
    in_addr v4{};
    in6_addr v6{};
    return ::inet_pton(AF_INET, s.c_str(), &v4) == 1 ||
           ::inet_pton(AF_INET6, s.c_str(), &v6) == 1;
}

std::string formatOpenSslError(std::string_view context) {
    unsigned long err = ERR_get_error();
    if (err == 0UL) {
        return std::string(context);
    }
    char buf[256];
    ERR_error_string_n(err, buf, sizeof(buf));
    return std::string(context) + ": " + std::string(buf);
}

bool loadCaPemIntoCtx(SSL_CTX* ctx, std::string_view ca_pem, std::string* error) {
    BIO* bio = BIO_new_mem_buf(ca_pem.data(), static_cast<int>(ca_pem.size()));
    if (bio == nullptr) {
        if (error != nullptr) *error = "BIO_new_mem_buf failed";
        return false;
    }
    X509_STORE* store = SSL_CTX_get_cert_store(ctx);
    if (store == nullptr) {
        BIO_free(bio);
        if (error != nullptr) *error = "SSL_CTX_get_cert_store returned null";
        return false;
    }
    int loaded = 0;
    while (X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr)) {
        if (X509_STORE_add_cert(store, cert) == 1) {
            ++loaded;
        }
        X509_free(cert);
    }
    ERR_clear_error();
    BIO_free(bio);
    if (loaded == 0) {
        if (error != nullptr) *error = "no valid X509 certificates parsed from ca_pem";
        return false;
    }
    return true;
}

SSL_CTX* createTlsClientCtx(const TlsClientConfig& cfg, std::string* error) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == nullptr) {
        if (error != nullptr) *error = formatOpenSslError("SSL_CTX_new");
        return nullptr;
    }
    // Enforce TLS 1.2 minimum while preferring TLS 1.3 (OpenSSL default max).
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        if (error != nullptr) *error = formatOpenSslError("SSL_CTX_set_min_proto_version");
        SSL_CTX_free(ctx);
        return nullptr;
    }
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);

    if (!cfg.ca_pem.empty()) {
        if (!loadCaPemIntoCtx(ctx, cfg.ca_pem, error)) {
            SSL_CTX_free(ctx);
            return nullptr;
        }
    } else if (!cfg.ca_file.empty()) {
        if (SSL_CTX_load_verify_file(ctx, cfg.ca_file.c_str()) != 1) {
            if (error != nullptr) *error = formatOpenSslError("SSL_CTX_load_verify_file");
            SSL_CTX_free(ctx);
            return nullptr;
        }
    } else if (cfg.use_default_verify_paths) {
        if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
            if (error != nullptr) *error = formatOpenSslError("SSL_CTX_set_default_verify_paths");
            SSL_CTX_free(ctx);
            return nullptr;
        }
    }

    return ctx;
}

bool configureSslHostnameVerify(SSL* ssl, std::string_view verify_host, std::string* error) {
    const std::string host = core::stripCrLf(verify_host);
    if (host.empty()) {
        if (error != nullptr) *error = "empty TLS verification hostname";
        return false;
    }
    if (isIpLiteral(host)) {
        std::string bare = host;
        if (!bare.empty() && bare.front() == '[' && bare.back() == ']') {
            bare = bare.substr(1, bare.size() - 2);
        }
        X509_VERIFY_PARAM* param = SSL_get0_param(ssl);
        if (param == nullptr || X509_VERIFY_PARAM_set1_ip_asc(param, bare.c_str()) != 1) {
            if (error != nullptr) *error = formatOpenSslError("X509_VERIFY_PARAM_set1_ip_asc");
            return false;
        }
    } else {
        SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
#if OPENSSL_VERSION_NUMBER >= 0x40000000L
        if (SSL_set1_dnsname(ssl, host.c_str()) != 1) {
            if (error != nullptr) *error = formatOpenSslError("SSL_set1_dnsname");
            return false;
        }
#else
        if (SSL_set1_host(ssl, host.c_str()) != 1) {
            if (error != nullptr) *error = formatOpenSslError("SSL_set1_host");
            return false;
        }
#endif
        (void)SSL_set_tlsext_host_name(ssl, host.c_str());
    }
    return true;
}

// Parses RFC 3463 enhanced status code (X.Y.Z) at the start of text after the 3-digit SMTP code.
std::string extractEnhancedCode(int32_t smtp_code, std::string_view text) {
    std::size_t pos = 0;
    while (pos < text.size() && (text[pos] == ' ' || text[pos] == '\t')) {
        ++pos;
    }
    if (pos + 5U > text.size()) {
        return {};
    }
    const int expected_class = smtp_code / 100;
    if (text[pos] < '2' || text[pos] > '5' || (text[pos] - '0') != expected_class) {
        return {};
    }
    if (text[pos + 1U] != '.') {
        return {};
    }

    std::size_t p = pos + 2U;
    std::size_t sub_start = p;
    while (p < text.size() && text[p] >= '0' && text[p] <= '9' && (p - sub_start) < 3U) {
        ++p;
    }
    if (p == sub_start || p >= text.size() || text[p] != '.') {
        return {};
    }
    ++p;
    std::size_t det_start = p;
    while (p < text.size() && text[p] >= '0' && text[p] <= '9' && (p - det_start) < 3U) {
        ++p;
    }
    if (p == det_start) {
        return {};
    }
    if (p < text.size() && text[p] != ' ' && text[p] != '\t' && text[p] != '\r' && text[p] != '\n') {
        return {};
    }
    return std::string(text.substr(pos, p - pos));
}

bool isEnhancedPrefix(std::string_view enh, std::string_view prefix) noexcept {
    return enh.size() >= prefix.size() && enh.substr(0, prefix.size()) == prefix;
}

bool looksLikeContentOrPolicyRejection(int32_t code, std::string_view enhanced, const std::vector<std::string>& lines) {
    if (isEnhancedPrefix(enhanced, "5.7.")) {
        return true;
    }
    if (!enhanced.empty()) {
        // Explicit non-5.7.x enhanced codes (e.g. 5.1.x, 5.2.x mailbox full, 5.4.x routing)
        // must not pause the entire SMTP profile.
        return false;
    }
    if (code == 550 || code == 552 || code == 554) {
        for (const auto& line : lines) {
            const std::string lower = core::toLowerAscii(line);
            if (lower.find("recipient") != std::string::npos ||
                lower.find("mailbox") != std::string::npos ||
                lower.find("user unknown") != std::string::npos ||
                lower.find("no such user") != std::string::npos ||
                lower.find("unknown user") != std::string::npos ||
                lower.find("does not exist") != std::string::npos) {
                continue;
            }
            if (lower.find("content") != std::string::npos ||
                lower.find("spam") != std::string::npos ||
                lower.find("policy") != std::string::npos ||
                lower.find("blocked") != std::string::npos ||
                lower.find("virus") != std::string::npos ||
                lower.find("malware") != std::string::npos ||
                lower.find("blacklist") != std::string::npos ||
                lower.find("blocklist") != std::string::npos) {
                return true;
            }
        }
    }
    return false;
}

std::string sanitizeEhloArg(std::string_view domain) {
    const std::string clean = core::stripCrLf(domain);
    if (clean.empty()) {
        return "[127.0.0.1]";
    }
    for (unsigned char c : clean) {
        const bool ok =
            (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '-' ||
            c == '[' || c == ']' || c == ':';
        if (!ok) {
            return "[127.0.0.1]";
        }
    }
    return clean;
}

std::string sanitizeAddress(std::string_view addr) {
    std::string clean = core::stripCrLf(addr);
    if (clean.size() >= 2U && clean.front() == '<' && clean.back() == '>') {
        clean = clean.substr(1, clean.size() - 2);
    }
    // Reject angle brackets / whitespace inside envelope address.
    std::string out;
    out.reserve(clean.size());
    for (unsigned char c : clean) {
        if (c > 0x20U && c < 0x7FU && c != '<' && c != '>') {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

std::string randomCanaryToken() {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::array<uint8_t, 12> bytes{};
    if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1) {
        throw std::runtime_error("cannot generate a random canary challenge");
    }
    std::string out = "SS-CANARY-";
    for (uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4U) & 0x0FU]);
        out.push_back(kHex[b & 0x0FU]);
    }
    return out;
}

} // namespace

// --- SmtpAuthPlain ---

core::SmtpAuthResult SmtpAuthPlain::buildInitialResponse(
    std::string_view username,
    std::string_view secret) const {
    core::SmtpAuthResult res;
    res.mechanism = "PLAIN";
    if (username.empty()) {
        res.error = "AUTH PLAIN requires non-empty username";
        return res;
    }
    std::string raw;
    raw.reserve(username.size() + secret.size() + 2U);
    raw.push_back('\0');
    raw.append(username);
    raw.push_back('\0');
    raw.append(secret);

    const auto span = std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(raw.data()), raw.size());
    res.initial_response_b64 = core::base64Encode(span);
    core::cleanseString(raw);
    res.ok = true;
    return res;
}

std::optional<std::string> SmtpAuthPlain::handleChallenge(
    std::string_view /*server_challenge_b64*/,
    std::string_view /*username*/,
    std::string_view /*secret*/) const {
    return std::nullopt;
}

// --- SmtpAuthLogin ---

core::SmtpAuthResult SmtpAuthLogin::buildInitialResponse(
    std::string_view username,
    std::string_view /*secret*/) const {
    core::SmtpAuthResult res;
    res.mechanism = "LOGIN";
    if (username.empty()) {
        res.error = "AUTH LOGIN requires non-empty username";
        return res;
    }
    res.ok = true;
    return res;
}

std::optional<std::string> SmtpAuthLogin::handleChallenge(
    std::string_view server_challenge_b64,
    std::string_view username,
    std::string_view secret) const {
    const auto decoded_opt = core::base64Decode(core::stripCrLf(server_challenge_b64));
    std::string prompt_lower;
    if (decoded_opt.has_value()) {
        prompt_lower = core::toLowerAscii(std::string_view(
            reinterpret_cast<const char*>(decoded_opt->data()), decoded_opt->size()));
    }
    if (prompt_lower.find("pass") != std::string::npos) {
        return core::base64Encode(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(secret.data()), secret.size()));
    }
    if (prompt_lower.find("user") != std::string::npos || prompt_lower.empty()) {
        return core::base64Encode(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(username.data()), username.size()));
    }
    return core::base64Encode(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(secret.data()), secret.size()));
}

// --- SMTP Reply Parser ---

SmtpReply tryParseSmtpReply(std::string& buffer) {
    SmtpReply reply;
    std::size_t pos = 0;

    while (pos < buffer.size()) {
        const std::size_t eol = buffer.find('\n', pos);
        if (eol == std::string::npos) {
            return SmtpReply{}; // Incomplete line
        }
        std::size_t line_end = eol;
        if (line_end > pos && buffer[line_end - 1U] == '\r') {
            --line_end;
        }
        const std::string_view line(buffer.data() + pos, line_end - pos);
        pos = eol + 1U;

        if (line.size() < 3U ||
            line[0] < '0' || line[0] > '9' ||
            line[1] < '0' || line[1] > '9' ||
            line[2] < '0' || line[2] > '9') {
            // Malformed line; skip or consume.
            reply.lines.emplace_back(line);
            reply.complete = true;
            buffer.erase(0, pos);
            return reply;
        }

        const int32_t code =
            (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
        reply.code = code;

        const char sep = (line.size() >= 4U) ? line[3] : ' ';
        const std::string_view text = (line.size() >= 4U) ? line.substr(4U) : std::string_view{};
        reply.lines.emplace_back(text);

        if (reply.enhanced_code.empty()) {
            const std::string enh = extractEnhancedCode(code, text);
            if (!enh.empty()) {
                reply.enhanced_code = enh;
            }
        }

        if (sep != '-') {
            reply.complete = true;
            buffer.erase(0, pos);
            return reply;
        }
    }

    return SmtpReply{};
}

SmtpRateLimit rateLimitForPreset(std::string_view preset) noexcept {
    if (preset == "dedicated" || preset == "high" || preset == "high_volume") {
        return SmtpRateLimit{60, 600, 5000};
    }
    if (preset == "unlimited_test") {
        return SmtpRateLimit{100000, 100000, 100000};
    }
    return SmtpRateLimit{};
}

// --- SmtpPool Implementation ---

struct SmtpPool::Impl : public std::enable_shared_from_this<SmtpPool::Impl> {
    struct ProfilePolicyState {
        bool paused = false;
        int rate_halvings = 0; // Each 421/451 increments this (halving effective rate).
    };

    struct PendingJob {
        SmtpSendRequest req;
        std::function<void(SmtpSendResult)> cb;
        store::Store* store = nullptr;
    };

    enum class ConnState {
        Disconnected,
        ConnectingTcp,
        TlsHandshake,
        WaitBanner,
        WaitEhloPreTls,
        WaitStartTls,
        WaitEhloPostTls,
        WaitAuthPlain,
        WaitAuthLoginInit,
        WaitAuthLoginUser,
        WaitAuthLoginPass,
        WaitVerifyNoop,
        Idle,
        WaitRset,
        WaitMailFrom,
        WaitRcptTo,
        WaitDataPrompt,
        SendingData,
        WaitDataReply,
    };

    struct ProfileConnection {
        int64_t profile_id = 0;
        bool ephemeral = false;
        std::string host;
        uint16_t port = 587;
        core::TlsMode tls_mode = core::TlsMode::StartTls;
        std::string username;
        TlsClientConfig tls_config;

        int fd = -1;
        net::NetReactor::WatchId watch_id = 0;
        net::NetReactor::TimerId timer_id = 0;
        uint64_t timer_gen = 0;

        SSL_CTX* ssl_ctx = nullptr;
        SSL* ssl = nullptr;
        bool tls_active = false;
        std::string tls_version;

        ConnState state = ConnState::Disconnected;
        uint32_t messages_sent = 0;
        bool supports_starttls = false;
        bool supports_8bitmime = false;
        bool supports_auth_plain = false;
        bool supports_auth_login = false;
        std::size_t discarded_pre_tls_bytes = 0;

        std::string read_buf;
        std::string write_buf;
        std::size_t write_offset = 0;

        std::deque<PendingJob> queue;
        std::optional<PendingJob> active;
        SmtpSendResult current_result;
        bool active_reused = false;
        bool data_terminator_sent = false;
        bool closing = false;
    };

    detail::AddressLookup lookup;
    net::NetReactor& reactor;
    SmtpPoolOptions options;

    mutable std::mutex policy_mu;
    std::unordered_map<int64_t, ProfilePolicyState> policy_states;

    // Owned strictly by the reactor thread.
    std::unordered_map<int64_t, std::shared_ptr<ProfileConnection>> connections;
    int64_t next_verify_key = 0;
    bool shutdown_requested = false;

    SmtpAuthPlain auth_plain;
    SmtpAuthLogin auth_login;

    Impl(net::NetReactor& r, SmtpPoolOptions opts)
        : reactor(r), options(std::move(opts)) {
        core::initProcessRuntime();
        options.max_messages_per_connection = std::min(options.max_messages_per_connection, 20U);
        if (!options.allow_short_timeout_for_test && options.post_data_timeout < std::chrono::seconds(60)) {
            options.post_data_timeout = std::chrono::seconds(60);
        }
    }

    int64_t nowUtc() const {
        if (options.now_fn) {
            return options.now_fn();
        }
        return static_cast<int64_t>(std::time(nullptr));
    }

    SmtpRateLimit getEffectiveLimit(int64_t profile_id, std::string_view preset) const {
        SmtpRateLimit base = rateLimitForPreset(preset);
        std::lock_guard<std::mutex> lock(policy_mu);
        const auto it = policy_states.find(profile_id);
        if (it == policy_states.end() || it->second.rate_halvings <= 0) {
            return base;
        }
        const int shifts = std::min(it->second.rate_halvings, 10);
        base.per_minute = std::max<int64_t>(1, base.per_minute >> shifts);
        base.per_hour = std::max<int64_t>(1, base.per_hour >> shifts);
        return base;
    }

    bool checkAndConsumeQuota(store::Store* store, const core::ProfileRecord& profile, SmtpSendResult& result) {
        auto* err = &result.error_detail;
        if (store == nullptr) return true;
        if (!store->isOpen()) {
            *err = "SMTP quota store closed";
            return false;
        }
        const int64_t now = nowUtc();
        const int64_t min_bucket = now / 60;
        const int64_t hr_bucket = now / 3600;
        const int64_t day_bucket = now / 86400;
        const SmtpRateLimit lim = getEffectiveLimit(profile.id, profile.rate_preset);

        auto blocked = [&](const char* window, int64_t limit, const char* unit, int64_t seconds) {
            result.quota_exceeded = true;
            result.retry_after_seconds = seconds - now % seconds;
            result.error_detail = std::string("SMTP per-") + window + " quota reached (" +
                std::to_string(limit) + "/" + unit + ") - retry in " +
                std::to_string(result.retry_after_seconds) + "s";
            result.redacted_transcript = result.error_detail;
            return false;
        };
        // Prefer the longest exhausted window so a retry can actually proceed.
        if (store->getSmtpQuota(profile.id, "day", day_bucket) >= lim.per_day)
            return blocked("day", lim.per_day, "day", 86400);
        if (store->getSmtpQuota(profile.id, "hour", hr_bucket) >= lim.per_hour)
            return blocked("hour", lim.per_hour, "hr", 3600);
        if (store->getSmtpQuota(profile.id, "minute", min_bucket) >= lim.per_minute)
            return blocked("minute", lim.per_minute, "min", 60);
        return store->incrementSmtpQuota(profile.id, "minute", min_bucket, 1, err) &&
               store->incrementSmtpQuota(profile.id, "hour", hr_bucket, 1, err) &&
               store->incrementSmtpQuota(profile.id, "day", day_bucket, 1, err);
    }

    void appendTranscript(ProfileConnection& conn, std::string_view line) {
        if (!conn.active.has_value()) {
            return;
        }
        conn.current_result.redacted_transcript.append(line);
        conn.current_result.redacted_transcript.push_back('\n');
        if (conn.active->req.on_transcript_line) {
            conn.active->req.on_transcript_line(line);
        }
    }

    void cancelConnTimer(ProfileConnection& conn) {
        ++conn.timer_gen;
        if (conn.timer_id != 0) {
            reactor.cancelTimer(conn.timer_id);
            conn.timer_id = 0;
        }
    }

    void armConnTimer(const std::shared_ptr<ProfileConnection>& conn, std::chrono::milliseconds delay, std::string reason) {
        cancelConnTimer(*conn);
        const uint64_t gen = conn->timer_gen;
        std::weak_ptr<Impl> weak_self = shared_from_this();
        std::weak_ptr<ProfileConnection> weak_conn = conn;
        conn->timer_id = reactor.callAfter(delay, [weak_self, weak_conn, gen, reason = std::move(reason)]() {
            auto self = weak_self.lock();
            auto c = weak_conn.lock();
            if (!self || !c || c->timer_gen != gen) {
                return;
            }
            c->timer_id = 0;
            if (c->state == ConnState::Idle) {
                self->closeConnection(*c, false);
                return;
            }
            self->failActiveAndReset(*c, reason, true);
        });
    }

    void closeConnection(ProfileConnection& conn, bool send_quit_best_effort) {
        cancelConnTimer(conn);
        if (send_quit_best_effort && conn.fd >= 0 && conn.tls_active && conn.ssl != nullptr) {
            const char quit_cmd[] = "QUIT\r\n";
            (void)SSL_write(conn.ssl, quit_cmd, static_cast<int>(sizeof(quit_cmd) - 1U));
        }
        if (conn.watch_id != 0) {
            reactor.removeWatch(conn.watch_id);
            conn.watch_id = 0;
        }
        if (conn.ssl != nullptr) {
            (void)SSL_shutdown(conn.ssl);
            SSL_free(conn.ssl);
            conn.ssl = nullptr;
        }
        if (conn.ssl_ctx != nullptr) {
            SSL_CTX_free(conn.ssl_ctx);
            conn.ssl_ctx = nullptr;
        }
        if (conn.fd >= 0) {
            ::close(conn.fd);
            conn.fd = -1;
        }
        conn.tls_active = false;
        conn.tls_version.clear();
        conn.state = ConnState::Disconnected;
        conn.messages_sent = 0;
        conn.supports_starttls = false;
        conn.supports_8bitmime = false;
        conn.supports_auth_plain = false;
        conn.supports_auth_login = false;
        conn.read_buf.clear();
        core::cleanseString(conn.write_buf);
        conn.write_offset = 0;
        conn.data_terminator_sent = false;
    }

    void finishActiveJob(const std::shared_ptr<ProfileConnection>& conn, SmtpSendResult res, bool keep_pooled) {
        cancelConnTimer(*conn);
        auto job = std::move(*conn->active);
        conn->active.reset();
        conn->data_terminator_sent = false;
        core::cleanseString(job.req.secret);

        const bool ephemeral = conn->ephemeral;
        if (!ephemeral && keep_pooled && conn->messages_sent < options.max_messages_per_connection && conn->fd >= 0) {
            conn->state = ConnState::Idle;
            if (conn->watch_id != 0) {
                reactor.updateWatch(conn->watch_id, net::NetReactor::kEventRead);
            }
            armConnTimer(conn, options.idle_timeout, "SMTP idle connection closed");
        } else {
            closeConnection(*conn, true);
        }

        if (job.cb) {
            job.cb(std::move(res));
        }

        if (ephemeral && conn->queue.empty()) {
            connections.erase(conn->profile_id);
            return;
        }

        pumpNext(conn);
    }

    void failActiveAndReset(ProfileConnection& conn, std::string detail, bool is_timeout) {
        auto it = connections.find(conn.profile_id);
        std::shared_ptr<ProfileConnection> sp = (it != connections.end()) ? it->second : nullptr;

        if (!conn.active.has_value()) {
            closeConnection(conn, false);
            return;
        }

        SmtpSendResult res = std::move(conn.current_result);
        res.error_detail = std::move(detail);
        res.data_terminator_sent = conn.data_terminator_sent;
        res.reused_connection = conn.active_reused;
        res.tls_protocol_version = conn.tls_version;
        res.discarded_pre_tls_bytes = conn.discarded_pre_tls_bytes;

        if (conn.data_terminator_sent) {
            // Disconnect or timeout AFTER "\r\n.\r\n" -> strictly DELIVERY_UNKNOWN (never auto-retry!).
            res.final_state = core::DecisionState::DeliveryUnknown;
            res.delivery_unknown = true;
        } else {
            res.final_state = core::DecisionState::Deferred;
            (void)is_timeout;
        }

        if (sp) {
            finishActiveJob(sp, std::move(res), false);
        } else {
            closeConnection(conn, false);
            auto job = std::move(*conn.active);
            conn.active.reset();
            core::cleanseString(job.req.secret);
            if (job.cb) {
                job.cb(std::move(res));
            }
        }
    }

    void queueWrite(const std::shared_ptr<ProfileConnection>& conn, std::string_view wire_data, std::string_view transcript_line) {
        if (!transcript_line.empty()) {
            appendTranscript(*conn, transcript_line);
        }
        conn->write_buf.append(wire_data);
        flushWrite(conn);
    }

    void flushWrite(const std::shared_ptr<ProfileConnection>& conn) {
        if (conn->fd < 0) {
            return;
        }
        while (conn->write_offset < conn->write_buf.size()) {
            const char* ptr = conn->write_buf.data() + conn->write_offset;
            const std::size_t rem = conn->write_buf.size() - conn->write_offset;
            if (conn->tls_active) {
                const int chunk = static_cast<int>(std::min<std::size_t>(rem, 16384U));
                const int n = SSL_write(conn->ssl, ptr, chunk);
                if (n > 0) {
                    conn->write_offset += static_cast<std::size_t>(n);
                    continue;
                }
                const int err = SSL_get_error(conn->ssl, n);
                if (err == SSL_ERROR_WANT_WRITE) {
                    reactor.updateWatch(conn->watch_id, net::NetReactor::kEventRead | net::NetReactor::kEventWrite);
                    return;
                }
                if (err == SSL_ERROR_WANT_READ) {
                    reactor.updateWatch(conn->watch_id, net::NetReactor::kEventRead);
                    return;
                }
                failActiveAndReset(*conn, formatOpenSslError("SSL_write failed"), false);
                return;
            } else {
                const ssize_t n = ::send(conn->fd, ptr, rem, MSG_NOSIGNAL);
                if (n > 0) {
                    conn->write_offset += static_cast<std::size_t>(n);
                    continue;
                }
                if (n < 0 && errno == EINTR) {
                    continue;
                }
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    reactor.updateWatch(conn->watch_id, net::NetReactor::kEventRead | net::NetReactor::kEventWrite);
                    return;
                }
                failActiveAndReset(*conn, "SMTP plaintext send failed: " + std::string(std::strerror(errno)), false);
                return;
            }
        }

        // Write buffer completely drained!
        core::cleanseString(conn->write_buf);
        conn->write_offset = 0;
        reactor.updateWatch(conn->watch_id, net::NetReactor::kEventRead);

        if (conn->state == ConnState::SendingData) {
            conn->data_terminator_sent = true;
            conn->current_result.data_terminator_sent = true;
            conn->state = ConnState::WaitDataReply;
            armConnTimer(conn, options.post_data_timeout, "SMTP post-DATA response timeout");
        }
    }

    void startTlsHandshake(const std::shared_ptr<ProfileConnection>& conn) {
        const TlsClientConfig& tls_cfg =
            (conn->active.has_value() && conn->active->req.tls_override.has_value())
                ? *conn->active->req.tls_override
                : options.tls;

        std::string err;
        conn->ssl_ctx = createTlsClientCtx(tls_cfg, &err);
        if (conn->ssl_ctx == nullptr) {
            failActiveAndReset(*conn, err, false);
            return;
        }
        conn->ssl = SSL_new(conn->ssl_ctx);
        if (conn->ssl == nullptr) {
            failActiveAndReset(*conn, formatOpenSslError("SSL_new"), false);
            return;
        }

        const std::string verify_host = tls_cfg.verify_hostname.empty()
            ? conn->host
            : tls_cfg.verify_hostname;
        if (!configureSslHostnameVerify(conn->ssl, verify_host, &err)) {
            failActiveAndReset(*conn, err, false);
            return;
        }
        if (SSL_set_fd(conn->ssl, conn->fd) != 1) {
            failActiveAndReset(*conn, formatOpenSslError("SSL_set_fd"), false);
            return;
        }

        conn->state = ConnState::TlsHandshake;
        driveTlsHandshake(conn);
    }

    void driveTlsHandshake(const std::shared_ptr<ProfileConnection>& conn) {
        const int rc = SSL_connect(conn->ssl);
        if (rc == 1) {
            const long vr = SSL_get_verify_result(conn->ssl);
            if (vr != X509_V_OK) {
                failActiveAndReset(*conn, "TLS certificate verification failed: " +
                                   std::string(X509_verify_cert_error_string(vr)), false);
                return;
            }
            conn->tls_active = true;
            const char* ver = SSL_get_version(conn->ssl);
            conn->tls_version = (ver != nullptr) ? std::string(ver) : std::string{};
            conn->current_result.tls_protocol_version = conn->tls_version;
            appendTranscript(*conn, "* TLS established (" + conn->tls_version + ")");

            if (conn->tls_mode == core::TlsMode::ImplicitTls) {
                conn->state = ConnState::WaitBanner;
                reactor.updateWatch(conn->watch_id, net::NetReactor::kEventRead);
                armConnTimer(conn, options.command_timeout, "SMTP implicit-TLS banner timeout");
                // Drain any immediately available banner bytes.
                readAvailable(conn);
            } else {
                // Reissue EHLO over TLS (never trusting pre-STARTTLS capabilities!).
                conn->supports_8bitmime = false;
                conn->supports_auth_plain = false;
                conn->supports_auth_login = false;
                const std::string ehlo = "EHLO " + sanitizeEhloArg(options.ehlo_domain);
                conn->state = ConnState::WaitEhloPostTls;
                armConnTimer(conn, options.command_timeout, "SMTP post-STARTTLS EHLO timeout");
                queueWrite(conn, ehlo + "\r\n", "C: " + ehlo);
            }
            return;
        }

        const int err = SSL_get_error(conn->ssl, rc);
        if (err == SSL_ERROR_WANT_READ) {
            reactor.updateWatch(conn->watch_id, net::NetReactor::kEventRead);
            return;
        }
        if (err == SSL_ERROR_WANT_WRITE) {
            reactor.updateWatch(conn->watch_id, net::NetReactor::kEventWrite);
            return;
        }
        failActiveAndReset(*conn, formatOpenSslError("TLS handshake failed"), false);
    }

    void parseEhloCapabilities(ProfileConnection& conn, const SmtpReply& reply) {
        conn.supports_starttls = false;
        conn.supports_8bitmime = false;
        conn.supports_auth_plain = false;
        conn.supports_auth_login = false;

        for (std::size_t i = 1U; i < reply.lines.size(); ++i) {
            const std::string upper = [&]() {
                std::string s = reply.lines[i];
                for (char& c : s) {
                    if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
                }
                return s;
            }();
            if (upper == "STARTTLS" || upper.rfind("STARTTLS ", 0) == 0) {
                conn.supports_starttls = true;
            } else if (upper == "8BITMIME" || upper.rfind("8BITMIME ", 0) == 0) {
                conn.supports_8bitmime = true;
            } else if (upper.rfind("AUTH ", 0) == 0 || upper.rfind("AUTH=", 0) == 0) {
                if (upper.find("PLAIN") != std::string::npos) {
                    conn.supports_auth_plain = true;
                }
                if (upper.find("LOGIN") != std::string::npos) {
                    conn.supports_auth_login = true;
                }
            }
        }
    }

    void startMailTransaction(const std::shared_ptr<ProfileConnection>& conn) {
        const auto& req = conn->active->req;
        if (req.verify_only) {
            conn->state = ConnState::WaitVerifyNoop;
            armConnTimer(conn, options.command_timeout, "SMTP NOOP timeout");
            queueWrite(conn, "NOOP\r\n", "C: NOOP");
            return;
        }
        const std::string from_addr = sanitizeAddress(req.mail_from);
        std::string cmd = "MAIL FROM:<" + from_addr + ">";
        if (req.requires_8bitmime || inspectWireSafety(req.rfc5322_message).has_8bit_octets) {
            if (!conn->supports_8bitmime) {
                conn->current_result.suggest_headers_only_fallback = true;
                failActiveAndReset(*conn, "Relay lacks 8BITMIME, rebuild with headers only", false);
                return;
            }
            cmd.append(" BODY=8BITMIME");
            conn->current_result.negotiated_8bitmime = true;
        }
        conn->state = ConnState::WaitMailFrom;
        armConnTimer(conn, options.command_timeout, "SMTP MAIL FROM timeout");
        queueWrite(conn, cmd + "\r\n", "C: MAIL FROM:<[REDACTED]>");
    }

    void startAuthOrTransaction(const std::shared_ptr<ProfileConnection>& conn) {
        const auto& req = conn->active->req;
        if (req.profile.username.empty()) {
            startMailTransaction(conn);
            return;
        }

        const std::string pref = core::toLowerAscii(req.preferred_auth);
        const bool want_login = (pref == "login") ||
                                (pref.empty() && !conn->supports_auth_plain && conn->supports_auth_login);
        const bool want_plain = !want_login && (pref == "plain" || conn->supports_auth_plain || !conn->supports_auth_login);

        if (want_plain) {
            const auto auth_res = auth_plain.buildInitialResponse(req.profile.username, req.secret);
            if (!auth_res.ok) {
                failActiveAndReset(*conn, auth_res.error, false);
                return;
            }
            conn->state = ConnState::WaitAuthPlain;
            armConnTimer(conn, options.command_timeout, "SMTP AUTH PLAIN timeout");
            // Complete credential redaction in live transcripts!
            queueWrite(conn, "AUTH PLAIN " + auth_res.initial_response_b64 + "\r\n",
                       "C: AUTH PLAIN [REDACTED]");
        } else {
            const auto auth_res = auth_login.buildInitialResponse(req.profile.username, req.secret);
            if (!auth_res.ok) {
                failActiveAndReset(*conn, auth_res.error, false);
                return;
            }
            conn->state = ConnState::WaitAuthLoginInit;
            armConnTimer(conn, options.command_timeout, "SMTP AUTH LOGIN timeout");
            queueWrite(conn, "AUTH LOGIN\r\n", "C: AUTH LOGIN");
        }
    }

    void applyReplyClassification(ProfileConnection& conn, const SmtpReply& reply, SmtpSendResult& res) {
        res.smtp_code = reply.code;
        res.enhanced_code = reply.enhanced_code;
        res.reused_connection = conn.active_reused;
        res.tls_protocol_version = conn.tls_version;
        res.discarded_pre_tls_bytes = conn.discarded_pre_tls_bytes;
        res.data_terminator_sent = conn.data_terminator_sent;

        if (reply.code >= 200 && reply.code < 300 &&
            (conn.state == ConnState::WaitDataReply || conn.state == ConnState::WaitVerifyNoop)) {
            res.final_state = core::DecisionState::Accepted;
            return;
        }

        if (reply.code == 421 || reply.code == 451 ||
            (reply.code >= 400 && reply.code < 500 && isEnhancedPrefix(reply.enhanced_code, "4.7."))) {
            res.final_state = core::DecisionState::Deferred;
            if (!conn.ephemeral) {
                res.rate_halved = true;
                std::lock_guard<std::mutex> lock(policy_mu);
                policy_states[conn.profile_id].rate_halvings += 1;
            }
            res.error_detail = "SMTP transient rate/deferral (" + std::to_string(reply.code) + ")";
            return;
        }

        if (reply.code >= 400 && reply.code < 500) {
            res.final_state = core::DecisionState::Deferred;
            res.error_detail = "SMTP 4xx deferral (" + std::to_string(reply.code) + ")";
            return;
        }

        // 5xx permanent rejection classification
        res.final_state = core::DecisionState::Rejected;
        const bool in_auth_state =
            conn.state == ConnState::WaitAuthPlain ||
            conn.state == ConnState::WaitAuthLoginInit ||
            conn.state == ConnState::WaitAuthLoginUser ||
            conn.state == ConnState::WaitAuthLoginPass;
        if (in_auth_state) {
            res.profile_paused = false;
            res.suggest_headers_only_fallback = false;
            res.error_detail = "SMTP authentication failed (" + std::to_string(reply.code) +
                               (reply.enhanced_code.empty() ? "" : " " + reply.enhanced_code) + ")";
            return;
        }
        if (isEnhancedPrefix(reply.enhanced_code, "5.1.")) {
            // 5.1.x hard recipient bounce: suppress recipient, keep SMTP profile active!
            res.suppress_recipient = true;
            res.profile_paused = false;
            res.error_detail = "SMTP 5.1.x recipient bounce (" + reply.enhanced_code + ")";
            if (!conn.ephemeral && conn.active.has_value() && conn.active->store != nullptr && conn.active->store->isOpen()) {
                const std::string rcpt = core::toLowerAscii(sanitizeAddress(conn.active->req.rcpt_to));
                if (!rcpt.empty()) {
                    (void)conn.active->store->addSuppression(
                        rcpt, "hard_bounce_5_1_x", res.error_detail, nowUtc());
                }
            }
        } else if (looksLikeContentOrPolicyRejection(reply.code, reply.enhanced_code, reply.lines)) {
            // 5.7.x / 550 content rejected: immediately pause profile & offer text/rfc822-headers fallback!
            res.error_detail = "SMTP policy/content rejection (" + std::to_string(reply.code) +
                               (reply.enhanced_code.empty() ? "" : " " + reply.enhanced_code) + ")";
            if (!conn.ephemeral) {
                res.profile_paused = true;
                res.suggest_headers_only_fallback = true;
                std::lock_guard<std::mutex> lock(policy_mu);
                policy_states[conn.profile_id].paused = true;
            }
        } else {
            res.error_detail = "SMTP permanent rejection (" + std::to_string(reply.code) + ")";
        }
    }

    void handleReply(const std::shared_ptr<ProfileConnection>& conn, const SmtpReply& reply) {
        if (!conn->active.has_value()) {
            return;
        }
        // Free-form reply text can echo either credentials or an entire SASL response.
        appendTranscript(*conn, "S: " + std::to_string(reply.code) + " " + reply.enhanced_code);

        switch (conn->state) {
            case ConnState::WaitBanner: {
                if (reply.code != 220) {
                    SmtpSendResult res = std::move(conn->current_result);
                    applyReplyClassification(*conn, reply, res);
                    finishActiveJob(conn, std::move(res), false);
                    return;
                }
                const std::string ehlo = "EHLO " + sanitizeEhloArg(options.ehlo_domain);
                conn->state = conn->tls_active ? ConnState::WaitEhloPostTls : ConnState::WaitEhloPreTls;
                armConnTimer(conn, options.command_timeout, "SMTP EHLO timeout");
                queueWrite(conn, ehlo + "\r\n", "C: " + ehlo);
                return;
            }
            case ConnState::WaitEhloPreTls: {
                if (reply.code != 250) {
                    SmtpSendResult res = std::move(conn->current_result);
                    applyReplyClassification(*conn, reply, res);
                    finishActiveJob(conn, std::move(res), false);
                    return;
                }
                parseEhloCapabilities(*conn, reply);
                if (!conn->supports_starttls) {
                    failActiveAndReset(*conn, "SMTP server does not advertise STARTTLS", false);
                    return;
                }
                conn->state = ConnState::WaitStartTls;
                armConnTimer(conn, options.command_timeout, "SMTP STARTTLS timeout");
                queueWrite(conn, "STARTTLS\r\n", "C: STARTTLS");
                return;
            }
            case ConnState::WaitStartTls: {
                if (reply.code != 220) {
                    SmtpSendResult res = std::move(conn->current_result);
                    applyReplyClassification(*conn, reply, res);
                    finishActiveJob(conn, std::move(res), false);
                    return;
                }
                // Discard ANY pre-STARTTLS buffered plaintext (CVE-2011-0411 defense)!
                if (!conn->read_buf.empty()) {
                    conn->discarded_pre_tls_bytes += conn->read_buf.size();
                    conn->current_result.discarded_pre_tls_bytes = conn->discarded_pre_tls_bytes;
                    appendTranscript(*conn, "* Discarded " + std::to_string(conn->read_buf.size()) +
                                     " pre-STARTTLS buffered plaintext bytes");
                    conn->read_buf.clear();
                }
                startTlsHandshake(conn);
                return;
            }
            case ConnState::WaitEhloPostTls: {
                if (reply.code != 250) {
                    SmtpSendResult res = std::move(conn->current_result);
                    applyReplyClassification(*conn, reply, res);
                    finishActiveJob(conn, std::move(res), false);
                    return;
                }
                parseEhloCapabilities(*conn, reply);
                startAuthOrTransaction(conn);
                return;
            }
            case ConnState::WaitAuthPlain: {
                if (reply.code != 235) {
                    SmtpSendResult res = std::move(conn->current_result);
                    applyReplyClassification(*conn, reply, res);
                    finishActiveJob(conn, std::move(res), false);
                    return;
                }
                startMailTransaction(conn);
                return;
            }
            case ConnState::WaitAuthLoginInit: {
                if (reply.code != 334) {
                    SmtpSendResult res = std::move(conn->current_result);
                    applyReplyClassification(*conn, reply, res);
                    finishActiveJob(conn, std::move(res), false);
                    return;
                }
                const std::string_view ch = reply.lines.empty() ? std::string_view{} : std::string_view(reply.lines[0]);
                const auto resp = auth_login.handleChallenge(ch, conn->active->req.profile.username, conn->active->req.secret);
                if (!resp.has_value()) {
                    failActiveAndReset(*conn, "AUTH LOGIN username challenge failed", false);
                    return;
                }
                conn->state = ConnState::WaitAuthLoginUser;
                armConnTimer(conn, options.command_timeout, "SMTP AUTH LOGIN username timeout");
                queueWrite(conn, *resp + "\r\n", "C: [REDACTED AUTH DATA]");
                return;
            }
            case ConnState::WaitAuthLoginUser: {
                if (reply.code != 334) {
                    SmtpSendResult res = std::move(conn->current_result);
                    applyReplyClassification(*conn, reply, res);
                    finishActiveJob(conn, std::move(res), false);
                    return;
                }
                const std::string_view ch = reply.lines.empty() ? std::string_view{} : std::string_view(reply.lines[0]);
                const auto resp = auth_login.handleChallenge(ch, conn->active->req.profile.username, conn->active->req.secret);
                if (!resp.has_value()) {
                    failActiveAndReset(*conn, "AUTH LOGIN password challenge failed", false);
                    return;
                }
                conn->state = ConnState::WaitAuthLoginPass;
                armConnTimer(conn, options.command_timeout, "SMTP AUTH LOGIN password timeout");
                queueWrite(conn, *resp + "\r\n", "C: [REDACTED AUTH DATA]");
                return;
            }
            case ConnState::WaitAuthLoginPass: {
                if (reply.code != 235) {
                    SmtpSendResult res = std::move(conn->current_result);
                    applyReplyClassification(*conn, reply, res);
                    finishActiveJob(conn, std::move(res), false);
                    return;
                }
                startMailTransaction(conn);
                return;
            }
            case ConnState::WaitVerifyNoop: {
                SmtpSendResult res = std::move(conn->current_result);
                applyReplyClassification(*conn, reply, res);
                finishActiveJob(conn, std::move(res), false);
                return;
            }
            case ConnState::WaitRset: {
                if (reply.code != 250) {
                    // Pooled connection RSET failed: close and reconnect cleanly for this job.
                    auto retry_job = std::move(*conn->active);
                    conn->active.reset();
                    closeConnection(*conn, false);
                    conn->queue.push_front(std::move(retry_job));
                    pumpNext(conn);
                    return;
                }
                startMailTransaction(conn);
                return;
            }
            case ConnState::WaitMailFrom: {
                if (reply.code != 250) {
                    SmtpSendResult res = std::move(conn->current_result);
                    applyReplyClassification(*conn, reply, res);
                    finishActiveJob(conn, std::move(res), false);
                    return;
                }
                const std::string rcpt = sanitizeAddress(conn->active->req.rcpt_to);
                const std::string cmd = "RCPT TO:<" + rcpt + ">";
                conn->state = ConnState::WaitRcptTo;
                armConnTimer(conn, options.command_timeout, "SMTP RCPT TO timeout");
                queueWrite(conn, cmd + "\r\n", "C: RCPT TO:<[REDACTED]>");
                return;
            }
            case ConnState::WaitRcptTo: {
                if (reply.code != 250 && reply.code != 251) {
                    SmtpSendResult res = std::move(conn->current_result);
                    applyReplyClassification(*conn, reply, res);
                    // On 5.1.x recipient bounce, connection is still clean after RSET for other recipients!
                    const bool keep = res.suppress_recipient && !res.profile_paused;
                    finishActiveJob(conn, std::move(res), keep);
                    return;
                }
                conn->state = ConnState::WaitDataPrompt;
                armConnTimer(conn, options.command_timeout, "SMTP DATA prompt timeout");
                queueWrite(conn, "DATA\r\n", "C: DATA");
                return;
            }
            case ConnState::WaitDataPrompt: {
                if (reply.code != 354) {
                    SmtpSendResult res = std::move(conn->current_result);
                    applyReplyClassification(*conn, reply, res);
                    finishActiveJob(conn, std::move(res), false);
                    return;
                }
                const std::string stuffed = dotStuffSmtpData(conn->active->req.rfc5322_message);
                conn->state = ConnState::SendingData;
                conn->data_terminator_sent = false;
                armConnTimer(conn, options.post_data_timeout, "SMTP DATA write timeout");
                queueWrite(conn, stuffed, "C: <" + std::to_string(stuffed.size()) + " bytes dot-stuffed DATA + CRLF.CRLF>");
                return;
            }
            case ConnState::WaitDataReply: {
                SmtpSendResult res = std::move(conn->current_result);
                applyReplyClassification(*conn, reply, res);
                if (res.final_state == core::DecisionState::Accepted) {
                    conn->messages_sent += 1U;
                    finishActiveJob(conn, std::move(res), true);
                } else {
                    const bool keep = res.suppress_recipient && !res.profile_paused;
                    finishActiveJob(conn, std::move(res), keep);
                }
                return;
            }
            default:
                return;
        }
    }

    void readAvailable(const std::shared_ptr<ProfileConnection>& conn) {
        if (conn->fd < 0) {
            return;
        }
        char buf[4096];
        for (;;) {
            if (conn->read_buf.size() > 65536U) {
                failActiveAndReset(*conn, "SMTP reply exceeds limit", false);
                return;
            }
            if (conn->tls_active) {
                const int n = SSL_read(conn->ssl, buf, static_cast<int>(sizeof(buf)));
                if (n > 0) {
                    conn->read_buf.append(buf, static_cast<std::size_t>(n));
                    continue;
                }
                const int err = SSL_get_error(conn->ssl, n);
                if (err == SSL_ERROR_WANT_READ) {
                    break;
                }
                if (err == SSL_ERROR_WANT_WRITE) {
                    reactor.updateWatch(conn->watch_id, net::NetReactor::kEventRead | net::NetReactor::kEventWrite);
                    break;
                }
                // EOF or TLS error
                if (conn->state == ConnState::Idle) {
                    closeConnection(*conn, false);
                    return;
                }
                // Process any complete reply already buffered before reporting disconnect.
                while (conn->active.has_value() && conn->state != ConnState::TlsHandshake) {
                    SmtpReply r = tryParseSmtpReply(conn->read_buf);
                    if (!r.complete) {
                        break;
                    }
                    handleReply(conn, r);
                    if (!conn->active.has_value()) {
                        return;
                    }
                }
                failActiveAndReset(*conn, (n == 0) ? "SMTP TLS connection closed by peer"
                                                   : formatOpenSslError("SSL_read failed"), false);
                return;
            } else {
                const ssize_t n = ::recv(conn->fd, buf, sizeof(buf), 0);
                if (n > 0) {
                    conn->read_buf.append(buf, static_cast<std::size_t>(n));
                    continue;
                }
                if (n < 0 && errno == EINTR) {
                    continue;
                }
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    break;
                }
                while (conn->active.has_value() && !conn->tls_active) {
                    SmtpReply r = tryParseSmtpReply(conn->read_buf);
                    if (!r.complete) {
                        break;
                    }
                    handleReply(conn, r);
                    if (!conn->active.has_value() || conn->tls_active ||
                        conn->state == ConnState::TlsHandshake) {
                        return;
                    }
                }
                failActiveAndReset(*conn, (n == 0) ? "SMTP plaintext connection closed by peer"
                                                   : ("SMTP recv error: " + std::string(std::strerror(errno))), false);
                return;
            }
        }

        // Parse complete replies. Stop immediately if state transitions into TLS handshake!
        while (conn->active.has_value() && conn->state != ConnState::TlsHandshake &&
               conn->state != ConnState::SendingData && conn->state != ConnState::Idle) {
            SmtpReply reply = tryParseSmtpReply(conn->read_buf);
            if (!reply.complete) {
                break;
            }
            handleReply(conn, reply);
            if (conn->state == ConnState::TlsHandshake || conn->state == ConnState::Disconnected) {
                break;
            }
        }
    }

    void onSocketEvent(const std::shared_ptr<ProfileConnection>& conn, int fd, short revents) {
        if (conn->fd != fd || fd < 0) {
            return;
        }
        if (conn->state == ConnState::ConnectingTcp) {
            int so_err = 0;
            socklen_t len = sizeof(so_err);
            if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len) != 0 || so_err != 0) {
                failActiveAndReset(*conn, "TCP connect failed: " + std::string(std::strerror(so_err != 0 ? so_err : errno)), false);
                return;
            }
            if (conn->tls_mode == core::TlsMode::ImplicitTls) {
                startTlsHandshake(conn);
            } else {
                conn->state = ConnState::WaitBanner;
                reactor.updateWatch(conn->watch_id, net::NetReactor::kEventRead);
                armConnTimer(conn, options.command_timeout, "SMTP banner timeout");
                readAvailable(conn);
            }
            return;
        }

        if (conn->state == ConnState::TlsHandshake) {
            driveTlsHandshake(conn);
            return;
        }

        if ((revents & net::NetReactor::kEventWrite) != 0 && conn->write_offset < conn->write_buf.size()) {
            flushWrite(conn);
            if (conn->fd < 0) {
                return;
            }
        }

        if ((revents & net::NetReactor::kEventRead) != 0) {
            readAvailable(conn);
        }
    }

    void startTcpConnect(const std::shared_ptr<ProfileConnection>& conn) {
        lookup.resolve(reactor, conn->host,
            [weak = weak_from_this(), remote = std::weak_ptr(conn)](detail::AddressLookup::Addresses ips) {
                auto self = weak.lock();
                auto c = remote.lock();
                if (!self || !c || !c->active || self->shutdown_requested) return;
                if (ips.empty()) {
                    self->failActiveAndReset(*c, "SMTP DNS lookup failed", false);
                    return;
                }
                self->connectAddress(c, ips.front());
            });
    }

    void connectAddress(const std::shared_ptr<ProfileConnection>& conn, const std::string& address) {
        addrinfo hints{};
        hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* res_list = nullptr;
        const std::string port_str = std::to_string(conn->port);
        const int gai_rc = ::getaddrinfo(address.c_str(), port_str.c_str(), &hints, &res_list);
        if (gai_rc != 0 || res_list == nullptr) {
            failActiveAndReset(*conn, std::string("DNS resolve failed for SMTP host: ") + ::gai_strerror(gai_rc), false);
            return;
        }

        int sock = -1;
        int connect_errno = 0;
        for (addrinfo* rp = res_list; rp != nullptr; rp = rp->ai_next) {
            sock = ::socket(rp->ai_family, rp->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, rp->ai_protocol);
            if (sock < 0) {
                connect_errno = errno;
                continue;
            }
            const int rc = ::connect(sock, rp->ai_addr, rp->ai_addrlen);
            if (rc == 0 || errno == EINPROGRESS) {
                connect_errno = (rc == 0) ? 0 : EINPROGRESS;
                break;
            }
            connect_errno = errno;
            ::close(sock);
            sock = -1;
        }
        ::freeaddrinfo(res_list);

        if (sock < 0) {
            failActiveAndReset(*conn, "SMTP TCP connect failed: " + std::string(std::strerror(connect_errno)), false);
            return;
        }

        conn->fd = sock;
        std::weak_ptr<Impl> weak_self = shared_from_this();
        std::weak_ptr<ProfileConnection> weak_conn = conn;
        const short init_ev = (connect_errno == EINPROGRESS)
            ? net::NetReactor::kEventWrite
            : net::NetReactor::kEventRead;
        conn->watch_id = reactor.addWatch(sock, init_ev, [weak_self, weak_conn](int fd, short revents) {
            auto self = weak_self.lock();
            auto c = weak_conn.lock();
            if (self && c) {
                self->onSocketEvent(c, fd, revents);
            }
        });

        armConnTimer(conn, options.connect_timeout, "SMTP TCP connect timeout");

        if (connect_errno == EINPROGRESS) {
            conn->state = ConnState::ConnectingTcp;
        } else if (conn->tls_mode == core::TlsMode::ImplicitTls) {
            startTlsHandshake(conn);
        } else {
            conn->state = ConnState::WaitBanner;
            armConnTimer(conn, options.command_timeout, "SMTP banner timeout");
            readAvailable(conn);
        }
    }

    void pumpNext(const std::shared_ptr<ProfileConnection>& conn) {
        if (shutdown_requested || conn->active.has_value() || conn->queue.empty()) {
            return;
        }

        PendingJob job = std::move(conn->queue.front());
        conn->queue.pop_front();

        if (!conn->ephemeral) {
            bool paused;
            {
                std::lock_guard<std::mutex> lock(policy_mu);
                paused = policy_states[conn->profile_id].paused;
            }
            if (paused) {
                SmtpSendResult res;
                res.profile_paused = true;
                res.error_detail = "SMTP profile is paused due to prior policy/content rejection";
                core::cleanseString(job.req.secret);
                if (job.cb) job.cb(std::move(res));
                pumpNext(conn);
                return;
            }

            // Check persistent smtp_quota token bucket if Store* is attached.
            SmtpSendResult res;
            if (!checkAndConsumeQuota(job.store, job.req.profile, res)) {
                core::cleanseString(job.req.secret);
                if (job.cb) job.cb(std::move(res));
                pumpNext(conn);
                return;
            }
        }

        const bool conn_matches =
            (conn->fd >= 0 && conn->state == ConnState::Idle && conn->tls_active &&
             conn->messages_sent < options.max_messages_per_connection &&
             conn->host == job.req.profile.host &&
             conn->port == job.req.profile.port &&
             conn->tls_mode == job.req.profile.tls_mode &&
             conn->username == job.req.profile.username &&
             conn->tls_config == job.req.tls_override.value_or(options.tls));

        conn->current_result = SmtpSendResult{};
        conn->data_terminator_sent = false;
        conn->active = std::move(job);

        if (conn_matches) {
            conn->active_reused = true;
            conn->current_result.reused_connection = true;
            conn->current_result.tls_protocol_version = conn->tls_version;
            conn->state = ConnState::WaitRset;
            armConnTimer(conn, options.command_timeout, "SMTP RSET timeout");
            queueWrite(conn, "RSET\r\n", "C: RSET");
        } else {
            if (conn->fd >= 0) {
                closeConnection(*conn, true);
            }
            conn->active_reused = false;
            conn->host = conn->active->req.profile.host;
            conn->port = conn->active->req.profile.port;
            conn->tls_mode = conn->active->req.profile.tls_mode;
            conn->username = conn->active->req.profile.username;
            conn->tls_config = conn->active->req.tls_override.value_or(options.tls);
            conn->discarded_pre_tls_bytes = 0;
            startTcpConnect(conn);
        }
    }

    void enqueueSend(SmtpSendRequest req, std::function<void(SmtpSendResult)> cb, store::Store* store) {
        auto self = shared_from_this();
        reactor.post([self, req = std::move(req), cb = std::move(cb), store]() mutable {
            if (self->shutdown_requested) {
                SmtpSendResult res;
                res.final_state = core::DecisionState::Deferred;
                res.error_detail = "SmtpPool is shutting down";
                core::cleanseString(req.secret);
                if (cb) cb(std::move(res));
                return;
            }
            const int64_t pid = req.profile.id;
            auto& conn = self->connections[pid];
            if (!conn) {
                conn = std::make_shared<ProfileConnection>();
                conn->profile_id = pid;
            }
            PendingJob job;
            job.req = std::move(req);
            job.cb = std::move(cb);
            job.store = store;
            conn->queue.push_back(std::move(job));
            self->pumpNext(conn);
        });
    }

    void enqueueVerify(SmtpSendRequest req, std::function<void(SmtpSendResult)> cb) {
        req.verify_only = true;
        auto self = shared_from_this();
        reactor.post([self, req = std::move(req), cb = std::move(cb)]() mutable {
            if (self->shutdown_requested) {
                SmtpSendResult res;
                res.final_state = core::DecisionState::Deferred;
                res.error_detail = "SmtpPool is shutting down";
                core::cleanseString(req.secret);
                if (cb) cb(std::move(res));
                return;
            }
            const int64_t key = -(++self->next_verify_key);
            auto conn = std::make_shared<ProfileConnection>();
            conn->profile_id = key;
            conn->ephemeral = true;
            self->connections[key] = conn;
            PendingJob job;
            job.req = std::move(req);
            job.cb = std::move(cb);
            job.store = nullptr;
            conn->queue.push_back(std::move(job));
            self->pumpNext(conn);
        });
    }

    void closeAllOnReactor() {
        auto conns = std::move(connections);
        connections.clear();
        for (auto& [pid, conn] : conns) {
            (void)pid;
            if (!conn) continue;
            if (conn->active.has_value()) {
                failActiveAndReset(*conn, "SmtpPool closed", false);
            } else {
                closeConnection(*conn, true);
            }
            while (!conn->queue.empty()) {
                auto job = std::move(conn->queue.front());
                conn->queue.pop_front();
                SmtpSendResult res;
                res.final_state = core::DecisionState::Deferred;
                res.error_detail = "SmtpPool closed";
                core::cleanseString(job.req.secret);
                if (job.cb) job.cb(std::move(res));
            }
        }
    }
};

SmtpPool::SmtpPool(net::NetReactor& reactor, SmtpPoolOptions options)
    : impl_(std::make_shared<Impl>(reactor, std::move(options))) {}

SmtpPool::~SmtpPool() {
    closeAll();
}

void SmtpPool::sendMessage(
    SmtpSendRequest req,
    std::function<void(SmtpSendResult)> cb,
    store::Store* store) {
    impl_->enqueueSend(std::move(req), std::move(cb), store);
}

void SmtpPool::verifyConnection(
    SmtpSendRequest req,
    std::function<void(SmtpSendResult)> cb) {
    impl_->enqueueVerify(std::move(req), std::move(cb));
}

void SmtpPool::dispatchNextOutbox(
    store::Store& store,
    store::DispatchLock& held_lock,
    const core::ProfileRecord& profile,
    PayloadBuilder builder,
    std::function<void(std::optional<int64_t> outbox_id, SmtpSendResult)> cb) {
    if (isProfilePaused(profile.id)) {
        SmtpSendResult res;
        res.final_state = core::DecisionState::Deferred;
        res.profile_paused = true;
        res.error_detail = "SMTP profile is paused";
        if (cb) cb(std::nullopt, std::move(res));
        return;
    }

    std::string claim_err;
    const auto claimed = store.claimNextOutbox(profile.id, held_lock, &claim_err);
    if (!claimed.has_value()) {
        SmtpSendResult res;
        res.final_state = core::DecisionState::Skipped;
        res.error_detail = claim_err.empty() ? "no queued outbox items" : claim_err;
        if (cb) cb(std::nullopt, std::move(res));
        return;
    }

    const int64_t outbox_id = claimed->id;
    auto req_opt = builder ? builder(*claimed) : std::nullopt;
    if (!req_opt.has_value()) {
        (void)store.updateOutboxState(
            outbox_id, core::DecisionState::Deferred, 0, "payload builder returned empty", 0);
        SmtpSendResult res;
        res.final_state = core::DecisionState::Deferred;
        res.error_detail = "payload builder returned empty";
        if (cb) cb(outbox_id, std::move(res));
        return;
    }

    store::Store* store_ptr = &store;
    auto impl = impl_;
    sendMessage(
        std::move(*req_opt),
        [store_ptr, outbox_id, impl, cb = std::move(cb)](SmtpSendResult res) mutable {
            const int64_t sent_at =
                (res.final_state == core::DecisionState::Accepted) ? impl->nowUtc() : 0;
            // Transition strictly to Accepted / Deferred / Rejected / DeliveryUnknown.
            core::DecisionState persisted_state = res.final_state;
            if (res.delivery_unknown) {
                persisted_state = core::DecisionState::DeliveryUnknown;
            }
            (void)store_ptr->updateOutboxState(
                outbox_id,
                persisted_state,
                res.smtp_code,
                res.redacted_transcript,
                sent_at);
            if (cb) {
                cb(outbox_id, std::move(res));
            }
        },
        &store);
}

bool SmtpPool::isProfilePaused(int64_t profile_id) const {
    std::lock_guard<std::mutex> lock(impl_->policy_mu);
    const auto it = impl_->policy_states.find(profile_id);
    return it != impl_->policy_states.end() && it->second.paused;
}

void SmtpPool::resumeProfile(int64_t profile_id, bool reset_rate_backoff) {
    std::lock_guard<std::mutex> lock(impl_->policy_mu);
    auto& policy = impl_->policy_states[profile_id];
    policy.paused = false;
    if (reset_rate_backoff) policy.rate_halvings = 0;
}

SmtpRateLimit SmtpPool::effectiveRateLimit(int64_t profile_id, std::string_view preset) const {
    return impl_->getEffectiveLimit(profile_id, preset);
}

std::chrono::milliseconds SmtpPool::postDataTimeout() const noexcept {
    return impl_->options.post_data_timeout;
}

void SmtpPool::closeAll() {
    if (!impl_) {
        return;
    }
    if (!impl_->reactor.isRunning()) {
        impl_->shutdown_requested = true;
        impl_->closeAllOnReactor();
        return;
    }
    if (impl_->reactor.isReactorThread()) {
        impl_->shutdown_requested = true;
        impl_->closeAllOnReactor();
        return;
    }
    auto done = std::make_shared<std::promise<void>>();
    auto fut = done->get_future();
    auto impl = impl_;
    impl->reactor.post([impl, done]() {
        impl->shutdown_requested = true;
        impl->closeAllOnReactor();
        done->set_value();
    });
    (void)fut.wait_for(std::chrono::seconds(2));
}

// --- CanaryGate ---

CanaryGate::CanaryMessage CanaryGate::buildBenignCanaryArf(
    std::string_view sender_email,
    std::string_view test_mailbox_email,
    int64_t now_utc) {
    CanaryMessage out;
    out.challenge_token = randomCanaryToken();

    // 100% benign synthetic sample (explicitly NEVER GTUBE or spam signatures).
    const std::string benign_sample =
        "From: canary-probe@example.invalid\r\n"
        "To: " + core::stripCrLf(test_mailbox_email) + "\r\n"
        "Date: " + formatRfc5322UtcDate(now_utc) + "\r\n"
        "Subject: Benign SMTP Deliverability Self-Test (" + out.challenge_token + ")\r\n"
        "Message-ID: <sample-" + out.challenge_token + "@example.invalid>\r\n"
        "\r\n"
        "This is a benign synthetic self-test message verifying that your outbound SMTP\r\n"
        "relay delivers RFC 5965 ARF reports without silent filtering.\r\n"
        "Verification-Challenge: " + out.challenge_token + "\r\n";

    ArfRequest req;
    req.reporter_from = std::string(sender_email);
    req.abuse_to = std::string(test_mailbox_email);
    req.feedback_type = "other";
    req.report_time_utc = now_utc;
    req.arrival_time_utc = now_utc;
    req.target_operator = "Self-Test Canary Verification";
    req.action_requested =
        "No action required. Confirm challenge token " + out.challenge_token + " to unlock Auto-Send.";
    req.raw_original_email = benign_sample;
    req.requested_munge_mode = core::MungeMode::StrictPrivacy;

    const ArfBuildResult arf = ArfBuilder::build(req);
    out.arf_message_id = arf.arf_message_id;
    out.rfc5322_message = arf.rfc5322_message;
    return out;
}

void CanaryGate::sendCanary(
    SmtpPool& pool,
    const core::ProfileRecord& profile,
    std::string_view secret,
    std::string_view sender_email,
    std::string_view test_mailbox_email,
    std::function<void(bool ok, std::string challenge_token, SmtpSendResult)> cb,
    const std::optional<TlsClientConfig>& tls_override) {
    CanaryMessage msg = buildBenignCanaryArf(sender_email, test_mailbox_email);
    std::string token = std::move(msg.challenge_token);
    {
        std::lock_guard<std::mutex> lock(state_->mu);
        state_->pending[profile.id] = {token, false};
    }

    SmtpSendRequest req;
    req.profile = profile;
    req.secret = std::string(secret);
    req.mail_from = std::string(sender_email);
    req.rcpt_to = std::string(test_mailbox_email);
    req.rfc5322_message = std::move(msg.rfc5322_message);
    req.tls_override = tls_override;

    pool.sendMessage(std::move(req), [state = state_, id = profile.id, token = std::move(token),
                                      cb = std::move(cb)](SmtpSendResult res) mutable {
        const bool ok = res.final_state == core::DecisionState::Accepted;
        {
            std::lock_guard<std::mutex> lock(state->mu);
            const auto it = state->pending.find(id);
            if (it != state->pending.end() && it->second.token == token) {
                if (ok) it->second.accepted = true;
                else state->pending.erase(it);
            }
        }
        if (cb) {
            cb(ok, std::move(token), std::move(res));
        }
    });
}

bool CanaryGate::confirmChallenge(
    int64_t profile_id,
    std::string_view received_text,
    store::Store* store) {
    int64_t verified_at = 0;
    {
        std::lock_guard<std::mutex> lock(state_->mu);
        const auto it = state_->pending.find(profile_id);
        if (it == state_->pending.end() || !it->second.accepted) {
            return false;
        }
        if (received_text.find(it->second.token) == std::string_view::npos) {
            return false;
        }
        verified_at = static_cast<int64_t>(std::time(nullptr));
        state_->verified_at[profile_id] = verified_at;
        state_->pending.erase(it);
    }
    if (store != nullptr && store->isOpen()) {
        (void)store->setProfileCanaryVerified(profile_id, verified_at);
    }
    return true;
}

bool CanaryGate::isProfileCanaryVerified(int64_t profile_id) const {
    std::lock_guard<std::mutex> lock(state_->mu);
    const auto it = state_->verified_at.find(profile_id);
    return it != state_->verified_at.end() && it->second > 0;
}

void CanaryGate::invalidateProfile(int64_t profile_id) {
    std::lock_guard<std::mutex> lock(state_->mu);
    state_->pending.erase(profile_id);
    state_->verified_at.erase(profile_id);
}

bool CanaryGate::canEnableAutoSend(store::Store& store, int64_t profile_id) const {
    if (!store.isOpen()) {
        return false;
    }
    bool has_direct_mailhost = false;
    for (const auto& mh : store.listMailhosts()) {
        if (mh.kind == core::MailhostKind::DirectIngress) {
            has_direct_mailhost = true;
            break;
        }
    }
    if (!has_direct_mailhost) {
        return false;
    }
    if (isProfileCanaryVerified(profile_id)) {
        return true;
    }
    const auto prof = store.getProfile(profile_id);
    return prof.has_value() && prof->canary_verified_at > 0;
}

} // namespace spamsheriff::dispatch
