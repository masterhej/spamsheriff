#include "dispatch/imap_client.h"

#include "core/paths.h"
#include "dispatch/address_lookup.h"
#include "core/sanitize.h"
#include "core/vault.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <future>
#include <memory>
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

std::string quoteImapString(std::string_view s) {
    const std::string clean = core::stripCrLf(s);
    std::string out;
    out.reserve(clean.size() + 2U);
    out.push_back('"');
    for (char c : clean) {
        if (c == '\\' || c == '"') {
            out.push_back('\\');
        }
        out.push_back(c);
    }
    out.push_back('"');
    return out;
}

std::string toUpperAscii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if (c >= 'a' && c <= 'z') {
            out.push_back(static_cast<char>(c - 'a' + 'A'));
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

std::string formatUidSet(const std::vector<uint32_t>& uids) {
    std::ostringstream ss;
    for (std::size_t i = 0; i < uids.size(); ++i) {
        if (i > 0U) ss << ',';
        ss << uids[i];
    }
    return ss.str();
}

std::optional<uint64_t> parseTrailingLiteralSize(std::string_view line) noexcept {
    if (line.size() < 3U || line.back() != '}') {
        return std::nullopt;
    }
    const std::size_t open = line.rfind('{');
    if (open == std::string_view::npos || open + 1U >= line.size() - 1U) {
        return std::nullopt;
    }
    const std::string_view digits = line.substr(open + 1U, line.size() - open - 2U);
    for (char c : digits) {
        if (c < '0' || c > '9') {
            return std::nullopt;
        }
    }
    uint64_t val = 0;
    const auto rc = std::from_chars(digits.data(), digits.data() + digits.size(), val);
    if (rc.ec != std::errc{} || rc.ptr != digits.data() + digits.size()) {
        return std::nullopt;
    }
    return val;
}

std::optional<uint64_t> parseKeywordU64(std::string_view text, std::string_view keyword) noexcept {
    const std::string upper = toUpperAscii(text);
    const std::string key = toUpperAscii(keyword);
    std::size_t pos = 0;
    while ((pos = upper.find(key, pos)) != std::string::npos) {
        const bool left_ok = (pos == 0U) || upper[pos - 1U] == ' ' || upper[pos - 1U] == '(' || upper[pos - 1U] == '[';
        const std::size_t after = pos + key.size();
        const bool right_ok = (after < upper.size()) && (upper[after] == ' ' || upper[after] == '\t');
        if (left_ok && right_ok) {
            std::size_t p = after;
            while (p < upper.size() && (upper[p] == ' ' || upper[p] == '\t')) {
                ++p;
            }
            std::size_t end = p;
            while (end < upper.size() && upper[end] >= '0' && upper[end] <= '9') {
                ++end;
            }
            if (end > p) {
                uint64_t val = 0;
                const auto rc = std::from_chars(upper.data() + p, upper.data() + end, val);
                if (rc.ec == std::errc{}) {
                    return val;
                }
            }
        }
        pos = after;
    }
    return std::nullopt;
}

void parseCapabilitiesFromLine(
    std::string_view line,
    bool& supports_starttls,
    bool& supports_auth_plain,
    bool& supports_move,
    bool& supports_uidplus) {
    const std::string upper = toUpperAscii(line);
    std::string_view cap_section;

    const std::size_t bracket = upper.find("[CAPABILITY ");
    if (bracket != std::string::npos) {
        const std::size_t end = upper.find(']', bracket);
        cap_section = (end != std::string::npos)
            ? std::string_view(upper).substr(bracket + 12U, end - (bracket + 12U))
            : std::string_view(upper).substr(bracket + 12U);
    } else if (upper.rfind("* CAPABILITY ", 0) == 0) {
        cap_section = std::string_view(upper).substr(13U);
    } else {
        return;
    }

    std::size_t pos = 0;
    while (pos < cap_section.size()) {
        while (pos < cap_section.size() && cap_section[pos] == ' ') {
            ++pos;
        }
        const std::size_t start = pos;
        while (pos < cap_section.size() && cap_section[pos] != ' ' && cap_section[pos] != ']') {
            ++pos;
        }
        if (pos == start) break;
        const std::string_view tok = cap_section.substr(start, pos - start);
        if (tok == "STARTTLS") {
            supports_starttls = true;
        } else if (tok == "AUTH=PLAIN") {
            supports_auth_plain = true;
        } else if (tok == "MOVE") {
            supports_move = true;
        } else if (tok == "UIDPLUS") {
            supports_uidplus = true;
        }
    }
}

struct ImapFrame {
    std::string line_text;
    std::string literal_data;
    bool has_literal = false;
};

} // namespace

struct ImapClient::Impl : public std::enable_shared_from_this<ImapClient::Impl> {
    enum class Mode {
        Pull,
        Cleanup,
    };

    enum class State {
        ConnectingTcp,
        TlsHandshake,
        WaitGreeting,
        WaitCapPreTls,
        WaitStartTls,
        WaitCapPostTls,
        WaitAuthPlainContinue,
        WaitAuthReply,
        WaitCapPostLogin,
        WaitSelect,
        // Pull states:
        WaitSizeFetch,
        WaitBodyFetch,
        // Cleanup states:
        WaitMove,
        WaitCopy,
        WaitStoreDeleted,
        WaitUidExpunge,
        WaitLogout,
        Done,
    };

    struct Session : public std::enable_shared_from_this<Session> {
        std::weak_ptr<Impl> owner;
        net::NetReactor& reactor;
        ImapClientOptions options;
        Mode mode = Mode::Pull;

        core::ProfileRecord profile;
        std::string secret;
        std::string folder_name;
        bool use_authenticate_plain = false;
        bool manual_curated_folder = false;
        std::optional<TlsClientConfig> tls_override;
        std::function<void(std::string_view)> on_transcript_line;

        // Pull-specific
        store::Store* store = nullptr;
        std::function<void(ImapPullResult)> pull_cb;
        ImapPullResult pull_res;
        uint32_t effective_last_uid = 0;
        uint32_t highest_seen_uid = 0;
        std::vector<std::pair<uint32_t, std::size_t>> fetch_candidates;
        std::unordered_map<uint32_t, std::size_t> candidate_sizes;

        // Cleanup-specific
        std::string destination_folder;
        std::vector<uint32_t> cleanup_uids;
        std::function<void(ImapCleanupResult)> cleanup_cb;
        ImapCleanupResult cleanup_res;

        int fd = -1;
        net::NetReactor::WatchId watch_id = 0;
        net::NetReactor::TimerId timer_id = 0;
        uint64_t timer_gen = 0;
        SSL_CTX* ssl_ctx = nullptr;
        SSL* ssl = nullptr;
        bool tls_active = false;
        std::string tls_version;

        State state = State::ConnectingTcp;
        uint32_t tag_seq = 0;
        std::string current_tag;

        bool supports_starttls = false;
        bool supports_auth_plain = false;
        bool supports_move = false;
        bool supports_uidplus = false;

        std::string read_buf;
        std::string write_buf;
        std::size_t write_offset = 0;

        // Incremental IMAP literal frame state
        ImapFrame pending_frame;
        std::size_t literal_remaining = 0;

        Session(std::weak_ptr<Impl> own, net::NetReactor& r, ImapClientOptions opts)
            : owner(std::move(own)), reactor(r), options(std::move(opts)) {}

        ~Session() {
            closeResources();
            core::cleanseString(secret);
        }

        void appendTranscript(std::string_view line) {
            if (mode == Mode::Pull) {
                pull_res.redacted_transcript.append(line);
                pull_res.redacted_transcript.push_back('\n');
            } else {
                cleanup_res.redacted_transcript.append(line);
                cleanup_res.redacted_transcript.push_back('\n');
            }
            if (on_transcript_line) {
                on_transcript_line(line);
            }
        }

        void cancelTimer() {
            ++timer_gen;
            if (timer_id != 0) {
                reactor.cancelTimer(timer_id);
                timer_id = 0;
            }
        }

        void armTimer(std::chrono::milliseconds delay, std::string reason) {
            cancelTimer();
            const uint64_t gen = timer_gen;
            std::weak_ptr<Session> weak = shared_from_this();
            timer_id = reactor.callAfter(delay, [weak, gen, reason = std::move(reason)]() {
                auto self = weak.lock();
                if (!self || self->state == State::Done || self->timer_gen != gen) {
                    return;
                }
                self->timer_id = 0;
                self->fail(reason);
            });
        }

        void closeResources() {
            cancelTimer();
            if (watch_id != 0) {
                reactor.removeWatch(watch_id);
                watch_id = 0;
            }
            if (ssl != nullptr) {
                (void)SSL_shutdown(ssl);
                SSL_free(ssl);
                ssl = nullptr;
            }
            if (ssl_ctx != nullptr) {
                SSL_CTX_free(ssl_ctx);
                ssl_ctx = nullptr;
            }
            if (fd >= 0) {
                ::close(fd);
                fd = -1;
            }
            tls_active = false;
        }

        void complete() {
            if (state == State::Done) {
                return;
            }
            state = State::Done;
            closeResources();
            core::cleanseString(secret);

            if (auto own = owner.lock()) {
                own->active_sessions.erase(this);
            }

            if (mode == Mode::Pull) {
                pull_res.tls_protocol_version = tls_version;
                pull_res.supports_move = supports_move;
                pull_res.supports_uidplus = supports_uidplus;
                if (pull_cb) {
                    auto cb = std::move(pull_cb);
                    cb(std::move(pull_res));
                }
            } else {
                cleanup_res.supports_move = supports_move;
                cleanup_res.supports_uidplus = supports_uidplus;
                if (cleanup_cb) {
                    auto cb = std::move(cleanup_cb);
                    cb(std::move(cleanup_res));
                }
            }
        }

        void fail(std::string err) {
            if (mode == Mode::Pull) {
                pull_res.ok = false;
                pull_res.error_detail = std::move(err);
            } else {
                cleanup_res.ok = false;
                cleanup_res.error_detail = std::move(err);
            }
            complete();
        }

        std::string nextTag() {
            ++tag_seq;
            char buf[16];
            std::snprintf(buf, sizeof(buf), "A%04u", tag_seq);
            current_tag = buf;
            return current_tag;
        }

        void sendCommand(std::string_view wire_cmd, std::string_view transcript_cmd) {
            appendTranscript(transcript_cmd);
            write_buf.append(wire_cmd);
            write_buf.append("\r\n");
            flushWrite();
        }

        void flushWrite() {
            if (fd < 0) {
                return;
            }
            while (write_offset < write_buf.size()) {
                const char* ptr = write_buf.data() + write_offset;
                const std::size_t rem = write_buf.size() - write_offset;
                if (tls_active) {
                    const int chunk = static_cast<int>(std::min<std::size_t>(rem, 16384U));
                    const int n = SSL_write(ssl, ptr, chunk);
                    if (n > 0) {
                        write_offset += static_cast<std::size_t>(n);
                        continue;
                    }
                    const int err = SSL_get_error(ssl, n);
                    if (err == SSL_ERROR_WANT_WRITE) {
                        reactor.updateWatch(watch_id, net::NetReactor::kEventRead | net::NetReactor::kEventWrite);
                        return;
                    }
                    if (err == SSL_ERROR_WANT_READ) {
                        reactor.updateWatch(watch_id, net::NetReactor::kEventRead);
                        return;
                    }
                    fail(formatOpenSslError("IMAP SSL_write failed"));
                    return;
                } else {
                    const ssize_t n = ::send(fd, ptr, rem, MSG_NOSIGNAL);
                    if (n > 0) {
                        write_offset += static_cast<std::size_t>(n);
                        continue;
                    }
                    if (n < 0 && errno == EINTR) {
                        continue;
                    }
                    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                        reactor.updateWatch(watch_id, net::NetReactor::kEventRead | net::NetReactor::kEventWrite);
                        return;
                    }
                    fail("IMAP plaintext send failed: " + std::string(std::strerror(errno)));
                    return;
                }
            }
            core::cleanseString(write_buf);
            write_offset = 0;
            reactor.updateWatch(watch_id, net::NetReactor::kEventRead);
        }

        void startTlsHandshake() {
            const TlsClientConfig& tls_cfg = tls_override.has_value() ? *tls_override : options.tls;
            std::string err;
            ssl_ctx = createTlsClientCtx(tls_cfg, &err);
            if (ssl_ctx == nullptr) {
                fail(err);
                return;
            }
            ssl = SSL_new(ssl_ctx);
            if (ssl == nullptr) {
                fail(formatOpenSslError("IMAP SSL_new"));
                return;
            }
            const std::string verify_host = tls_cfg.verify_hostname.empty()
                ? profile.host
                : tls_cfg.verify_hostname;
            if (!configureSslHostnameVerify(ssl, verify_host, &err)) {
                fail(err);
                return;
            }
            if (SSL_set_fd(ssl, fd) != 1) {
                fail(formatOpenSslError("IMAP SSL_set_fd"));
                return;
            }
            state = State::TlsHandshake;
            driveTlsHandshake();
        }

        void driveTlsHandshake() {
            const int rc = SSL_connect(ssl);
            if (rc == 1) {
                const long vr = SSL_get_verify_result(ssl);
                if (vr != X509_V_OK) {
                    fail("IMAP TLS verification failed: " + std::string(X509_verify_cert_error_string(vr)));
                    return;
                }
                tls_active = true;
                const char* ver = SSL_get_version(ssl);
                tls_version = (ver != nullptr) ? std::string(ver) : std::string{};
                appendTranscript("* TLS established (" + tls_version + ")");

                if (profile.tls_mode == core::TlsMode::ImplicitTls) {
                    state = State::WaitGreeting;
                    reactor.updateWatch(watch_id, net::NetReactor::kEventRead);
                    armTimer(options.command_timeout, "IMAP implicit-TLS greeting timeout");
                    readAvailable();
                } else {
                    // Re-query CAPABILITY strictly over TLS (never trusting pre-STARTTLS capabilities).
                    supports_starttls = false;
                    supports_auth_plain = false;
                    supports_move = false;
                    supports_uidplus = false;
                    const std::string tag = nextTag();
                    state = State::WaitCapPostTls;
                    armTimer(options.command_timeout, "IMAP post-STARTTLS CAPABILITY timeout");
                    sendCommand(tag + " CAPABILITY", "C: " + tag + " CAPABILITY");
                }
                return;
            }
            const int err = SSL_get_error(ssl, rc);
            if (err == SSL_ERROR_WANT_READ) {
                reactor.updateWatch(watch_id, net::NetReactor::kEventRead);
                return;
            }
            if (err == SSL_ERROR_WANT_WRITE) {
                reactor.updateWatch(watch_id, net::NetReactor::kEventWrite);
                return;
            }
            fail(formatOpenSslError("IMAP TLS handshake failed"));
        }

        void sendAuth() {
            const std::string tag = nextTag();
            if (use_authenticate_plain && supports_auth_plain) {
                state = State::WaitAuthPlainContinue;
                armTimer(options.command_timeout, "IMAP AUTHENTICATE PLAIN timeout");
                sendCommand(tag + " AUTHENTICATE PLAIN", "C: " + tag + " AUTHENTICATE PLAIN");
            } else {
                state = State::WaitAuthReply;
                armTimer(options.command_timeout, "IMAP LOGIN timeout");
                const std::string wire = tag + " LOGIN " + quoteImapString(profile.username) +
                                         " " + quoteImapString(secret);
                // Complete credential redaction in transcript!
                sendCommand(wire, "C: " + tag + " LOGIN [REDACTED]");
            }
        }

        void sendSelect() {
            const std::string tag = nextTag();
            state = State::WaitSelect;
            armTimer(options.command_timeout, "IMAP SELECT timeout");
            const std::string cmd = tag + " SELECT " + quoteImapString(folder_name);
            sendCommand(cmd, "C: " + cmd);
        }

        bool persistCursor(uint32_t uidvalidity, uint32_t last_uid) {
            if (store == nullptr || !store->isOpen()) {
                fail("IMAP cursor store closed");
                return false;
            }
            core::ImapCursorRecord rec;
            rec.profile_id = profile.id;
            rec.folder_name = folder_name;
            rec.uidvalidity = uidvalidity;
            rec.last_uid = last_uid;
            rec.manual_curated_flag = manual_curated_folder;
            if (!store->upsertImapCursor(rec)) {
                fail("IMAP cursor update failed");
                return false;
            }
            return true;
        }

        void beginPostSelectWork() {
            if (mode == Mode::Pull) {
                if (pull_res.uidvalidity == 0) {
                    fail("IMAP SELECT missing valid UIDVALIDITY");
                    return;
                }
                // Load existing per-folder cursor from imap_cursors(profile_id, folder_name).
                uint32_t stored_uidvalidity = 0;
                uint32_t stored_last_uid = 0;
                if (store != nullptr && store->isOpen()) {
                    if (const auto cur = store->getImapCursor(profile.id, folder_name)) {
                        stored_uidvalidity = cur->uidvalidity;
                        stored_last_uid = cur->last_uid;
                    }
                }
                pull_res.previous_last_uid = stored_last_uid;

                if (stored_uidvalidity != 0U && pull_res.uidvalidity != 0U &&
                    stored_uidvalidity != pull_res.uidvalidity) {
                    // UIDVALIDITY changed: reset last_uid = 0 immediately!
                    effective_last_uid = 0U;
                    pull_res.uidvalidity_reset = true;
                    if (!persistCursor(pull_res.uidvalidity, 0U)) return;
                } else {
                    effective_last_uid = stored_last_uid;
                }
                highest_seen_uid = effective_last_uid;

                if (effective_last_uid == UINT32_MAX) {
                    pull_res.new_last_uid = effective_last_uid;
                    pull_res.ok = true;
                    sendLogout();
                    return;
                }
                // Phase 1: UID FETCH <last+1>:* (UID RFC822.SIZE)
                const std::string tag = nextTag();
                state = State::WaitSizeFetch;
                armTimer(options.command_timeout, "IMAP Phase-1 UID FETCH RFC822.SIZE timeout");
                const std::string cmd = tag + " UID FETCH " + std::to_string(effective_last_uid + 1U) +
                                        ":* (UID RFC822.SIZE)";
                sendCommand(cmd, "C: " + cmd);
            } else {
                // Cleanup mode: probe MOVE (RFC 6851) / UIDPLUS (RFC 4315) — NEVER bare EXPUNGE!
                if (cleanup_uids.empty()) {
                    cleanup_res.ok = true;
                    sendLogout();
                    return;
                }
                const std::string uid_set = formatUidSet(cleanup_uids);
                if (supports_move && !destination_folder.empty()) {
                    cleanup_res.method_used = "MOVE";
                    const std::string tag = nextTag();
                    state = State::WaitMove;
                    armTimer(options.command_timeout, "IMAP UID MOVE timeout");
                    const std::string cmd = tag + " UID MOVE " + uid_set + " " +
                                            quoteImapString(destination_folder);
                    sendCommand(cmd, "C: " + cmd);
                } else if (supports_uidplus) {
                    cleanup_res.method_used = "UIDPLUS";
                    if (!destination_folder.empty()) {
                        const std::string tag = nextTag();
                        state = State::WaitCopy;
                        armTimer(options.command_timeout, "IMAP UID COPY timeout");
                        const std::string cmd = tag + " UID COPY " + uid_set + " " +
                                                quoteImapString(destination_folder);
                        sendCommand(cmd, "C: " + cmd);
                    } else {
                        sendUidStoreDeleted();
                    }
                } else {
                    cleanup_res.ok = false;
                    cleanup_res.refused_no_capability = true;
                    cleanup_res.error_detail =
                        "IMAP server advertises neither MOVE (RFC 6851) nor UIDPLUS (RFC 4315); refusing bare EXPUNGE";
                    sendLogout();
                }
            }
        }

        void sendUidStoreDeleted() {
            const std::string tag = nextTag();
            state = State::WaitStoreDeleted;
            armTimer(options.command_timeout, "IMAP UID STORE +FLAGS timeout");
            const std::string cmd = tag + " UID STORE " + formatUidSet(cleanup_uids) +
                                    " +FLAGS.SILENT (\\Deleted)";
            sendCommand(cmd, "C: " + cmd);
        }

        void sendUidExpunge() {
            const std::string tag = nextTag();
            state = State::WaitUidExpunge;
            armTimer(options.command_timeout, "IMAP UID EXPUNGE timeout");
            const std::string cmd = tag + " UID EXPUNGE " + formatUidSet(cleanup_uids);
            sendCommand(cmd, "C: " + cmd);
        }

        void sendLogout() {
            const std::string tag = nextTag();
            state = State::WaitLogout;
            armTimer(options.command_timeout, "IMAP LOGOUT timeout");
            sendCommand(tag + " LOGOUT", "C: " + tag + " LOGOUT");
        }

        bool isTaggedResponse(std::string_view line, std::string_view& status_out) const {
            if (current_tag.empty() || line.size() <= current_tag.size() + 1U) {
                return false;
            }
            if (line.substr(0, current_tag.size()) != current_tag || line[current_tag.size()] != ' ') {
                return false;
            }
            const std::string_view rest = line.substr(current_tag.size() + 1U);
            const std::size_t sp = rest.find(' ');
            status_out = (sp == std::string_view::npos) ? rest : rest.substr(0, sp);
            return true;
        }

        void handleFrame(const ImapFrame& frame) {
            const std::string_view line = frame.line_text;
            // A server can echo LOGIN or AUTHENTICATE material in free-form reply text.
            std::string_view tag_status;
            if (isTaggedResponse(line, tag_status)) {
                appendTranscript("S: " + current_tag + (tag_status == "OK" ? " OK" : " non-OK"));
            }

            // Parse capabilities from any untagged or tagged response when TLS is already active
            // (or pre-TLS strictly for STARTTLS discovery).
            parseCapabilitiesFromLine(
                line, supports_starttls, supports_auth_plain, supports_move, supports_uidplus);

            if (state == State::WaitGreeting) {
                if (line.rfind("* OK", 0) == 0 || line.rfind("* PREAUTH", 0) == 0) {
                    if (profile.tls_mode == core::TlsMode::StartTls && !tls_active) {
                        const std::string tag = nextTag();
                        state = State::WaitCapPreTls;
                        armTimer(options.command_timeout, "IMAP pre-TLS CAPABILITY timeout");
                        sendCommand(tag + " CAPABILITY", "C: " + tag + " CAPABILITY");
                    } else {
                        const std::string tag = nextTag();
                        state = State::WaitCapPostTls;
                        armTimer(options.command_timeout, "IMAP CAPABILITY timeout");
                        sendCommand(tag + " CAPABILITY", "C: " + tag + " CAPABILITY");
                    }
                    return;
                }
                fail("unexpected IMAP greeting");
                return;
            }

            if (state == State::WaitAuthPlainContinue) {
                if (!line.empty() && line[0] == '+') {
                    std::string raw;
                    raw.reserve(profile.username.size() + secret.size() + 2U);
                    raw.push_back('\0');
                    raw.append(profile.username);
                    raw.push_back('\0');
                    raw.append(secret);
                    const std::string b64 = core::base64Encode(std::span<const uint8_t>(
                        reinterpret_cast<const uint8_t*>(raw.data()), raw.size()));
                    core::cleanseString(raw);
                    state = State::WaitAuthReply;
                    armTimer(options.command_timeout, "IMAP AUTHENTICATE PLAIN response timeout");
                    sendCommand(b64, "C: [REDACTED AUTH DATA]");
                    return;
                }
            }

            // Untagged responses during SELECT / FETCH
            if (line.rfind("* ", 0) == 0) {
                if (state == State::WaitSelect) {
                    if (const auto uv = parseKeywordU64(line, "UIDVALIDITY")) {
                        if (*uv <= UINT32_MAX) pull_res.uidvalidity = static_cast<uint32_t>(*uv);
                    }
                } else if (state == State::WaitSizeFetch && line.find("FETCH") != std::string_view::npos) {
                    const auto uid_opt = parseKeywordU64(line, "UID");
                    const auto size_opt = parseKeywordU64(line, "RFC822.SIZE");
                    if (uid_opt && *uid_opt <= UINT32_MAX && size_opt) {
                        const uint32_t uid = static_cast<uint32_t>(*uid_opt);
                        const std::size_t sz = static_cast<std::size_t>(*size_opt);
                        // Strict filter: uid > last_uid && size <= 25 MiB (eliminates 1:* highest-UID re-fetch loop!).
                        if (uid > effective_last_uid) {
                            if (uid > highest_seen_uid) {
                                highest_seen_uid = uid;
                            }
                            if (sz <= options.max_message_bytes) {
                                fetch_candidates.emplace_back(uid, sz);
                                candidate_sizes[uid] = sz;
                            } else {
                                pull_res.skipped_oversized_uids.push_back(uid);
                            }
                        }
                    }
                } else if (state == State::WaitBodyFetch && frame.has_literal) {
                    const auto uid_opt = parseKeywordU64(line, "UID");
                    if (!uid_opt || *uid_opt > UINT32_MAX) {
                        fail("IMAP body response has no valid UID");
                        return;
                    }
                    const auto uid = static_cast<uint32_t>(*uid_opt);
                    const auto it = candidate_sizes.find(uid);
                    if (it == candidate_sizes.end()) {
                        fail("IMAP body returned unrequested UID");
                        return;
                    }
                    if (frame.literal_data.size() > options.max_message_bytes) {
                        pull_res.literal_cap_exceeded = true;
                        fail("IMAP body literal exceeds max message bytes");
                        return;
                    }
                    pull_res.messages.push_back({uid, frame.literal_data.size(), frame.literal_data});
                    candidate_sizes.erase(it);
                }
                return;
            }

            std::string_view status;
            if (!isTaggedResponse(line, status)) {
                return;
            }
            const bool is_ok = (toUpperAscii(status) == "OK");

            switch (state) {
                case State::WaitCapPreTls: {
                    if (!is_ok || !supports_starttls) {
                        fail("IMAP server does not support STARTTLS");
                        return;
                    }
                    const std::string tag = nextTag();
                    state = State::WaitStartTls;
                    armTimer(options.command_timeout, "IMAP STARTTLS timeout");
                    sendCommand(tag + " STARTTLS", "C: " + tag + " STARTTLS");
                    return;
                }
                case State::WaitStartTls: {
                    if (!is_ok) {
                        fail("IMAP STARTTLS rejected");
                        return;
                    }
                    // Discard ANY pre-STARTTLS buffered plaintext (CVE-2011-0411 defense)!
                    if (!read_buf.empty()) {
                        pull_res.discarded_pre_tls_bytes += read_buf.size();
                        appendTranscript("* Discarded " + std::to_string(read_buf.size()) +
                                         " pre-STARTTLS buffered plaintext bytes");
                        read_buf.clear();
                    }
                    pending_frame = ImapFrame{};
                    literal_remaining = 0;
                    startTlsHandshake();
                    return;
                }
                case State::WaitCapPostTls: {
                    if (!is_ok) {
                        fail("IMAP post-TLS CAPABILITY failed");
                        return;
                    }
                    sendAuth();
                    return;
                }
                case State::WaitAuthReply: {
                    if (!is_ok) {
                        fail("IMAP authentication failed");
                        return;
                    }
                    // Re-check CAPABILITY after LOGIN (many IMAP servers advertise MOVE/UIDPLUS only post-auth).
                    const std::string tag = nextTag();
                    state = State::WaitCapPostLogin;
                    armTimer(options.command_timeout, "IMAP post-auth CAPABILITY timeout");
                    sendCommand(tag + " CAPABILITY", "C: " + tag + " CAPABILITY");
                    return;
                }
                case State::WaitCapPostLogin: {
                    if (!is_ok) {
                        fail("IMAP post-auth CAPABILITY failed");
                        return;
                    }
                    sendSelect();
                    return;
                }
                case State::WaitSelect: {
                    if (!is_ok) {
                        fail("IMAP SELECT failed");
                        return;
                    }
                    beginPostSelectWork();
                    return;
                }
                case State::WaitSizeFetch: {
                    if (!is_ok) {
                        fail("IMAP Phase-1 UID FETCH failed");
                        return;
                    }
                    if (fetch_candidates.empty()) {
                        pull_res.new_last_uid = highest_seen_uid;
                        if (!persistCursor(pull_res.uidvalidity, highest_seen_uid)) return;
                        pull_res.ok = true;
                        sendLogout();
                        return;
                    }
                    std::vector<uint32_t> uids;
                    uids.reserve(fetch_candidates.size());
                    for (const auto& [u, sz] : fetch_candidates) {
                        (void)sz;
                        uids.push_back(u);
                    }
                    // Phase 2: UID FETCH <set> (UID BODY.PEEK[])
                    const std::string tag = nextTag();
                    state = State::WaitBodyFetch;
                    armTimer(options.command_timeout, "IMAP Phase-2 UID FETCH BODY.PEEK[] timeout");
                    const std::string cmd = tag + " UID FETCH " + formatUidSet(uids) + " (UID BODY.PEEK[])";
                    sendCommand(cmd, "C: " + cmd);
                    return;
                }
                case State::WaitBodyFetch: {
                    if (!is_ok) {
                        fail("IMAP Phase-2 BODY.PEEK[] failed");
                        return;
                    }
                    if (!candidate_sizes.empty()) {
                        fail("IMAP server omitted requested messages");
                        return;
                    }
                    pull_res.new_last_uid = highest_seen_uid;
                    if (!persistCursor(pull_res.uidvalidity, highest_seen_uid)) return;
                    pull_res.ok = true;
                    sendLogout();
                    return;
                }
                case State::WaitMove: {
                    if (!is_ok) {
                        fail("IMAP UID MOVE failed");
                        return;
                    }
                    cleanup_res.ok = true;
                    sendLogout();
                    return;
                }
                case State::WaitCopy: {
                    if (!is_ok) {
                        fail("IMAP UID COPY failed");
                        return;
                    }
                    sendUidStoreDeleted();
                    return;
                }
                case State::WaitStoreDeleted: {
                    if (!is_ok) {
                        fail("IMAP UID STORE failed");
                        return;
                    }
                    sendUidExpunge();
                    return;
                }
                case State::WaitUidExpunge: {
                    if (!is_ok) {
                        fail("IMAP UID EXPUNGE failed");
                        return;
                    }
                    cleanup_res.ok = true;
                    sendLogout();
                    return;
                }
                case State::WaitLogout: {
                    complete();
                    return;
                }
                default:
                    return;
            }
        }

        void parseBufferedFrames() {
            while (state != State::Done && state != State::TlsHandshake) {
                if (literal_remaining > 0U) {
                    if (read_buf.empty()) {
                        return;
                    }
                    const std::size_t take = std::min(literal_remaining, read_buf.size());
                    pending_frame.literal_data.append(read_buf.data(), take);
                    read_buf.erase(0, take);
                    literal_remaining -= take;
                    continue;
                }

                const std::size_t nl = read_buf.find('\n');
                if (nl == std::string::npos) {
                    return;
                }
                std::size_t line_end = nl;
                if (line_end > 0U && read_buf[line_end - 1U] == '\r') {
                    --line_end;
                }
                std::string line(read_buf.data(), line_end);
                read_buf.erase(0, nl + 1U);

                if (const auto lit_sz = parseTrailingLiteralSize(line)) {
                    if (state != State::WaitBodyFetch || pending_frame.has_literal) {
                        fail("Unexpected IMAP literal");
                        return;
                    }
                    // Enforce strict 25 MiB literal cap BEFORE allocating!
                    if (*lit_sz > options.max_message_bytes) {
                        pull_res.literal_cap_exceeded = true;
                        fail("IMAP literal size " + std::to_string(*lit_sz) +
                             " exceeds cap " + std::to_string(options.max_message_bytes));
                        return;
                    }
                    if (!pending_frame.line_text.empty()) {
                        pending_frame.line_text.push_back(' ');
                    }
                    pending_frame.line_text.append(line);
                    pending_frame.has_literal = true;
                    pending_frame.literal_data.reserve(static_cast<std::size_t>(*lit_sz));
                    literal_remaining = static_cast<std::size_t>(*lit_sz);
                    continue;
                }

                if (!pending_frame.line_text.empty()) {
                    pending_frame.line_text.push_back(' ');
                }
                pending_frame.line_text.append(line);

                ImapFrame completed = std::move(pending_frame);
                pending_frame = ImapFrame{};
                handleFrame(completed);
                if (state == State::TlsHandshake || state == State::Done) {
                    return;
                }
            }
        }

        void readAvailable() {
            if (fd < 0 || state == State::Done) {
                return;
            }
            char buf[8192];
            for (;;) {
                if (tls_active) {
                    const int n = SSL_read(ssl, buf, static_cast<int>(sizeof(buf)));
                    if (n > 0) {
                        read_buf.append(buf, static_cast<std::size_t>(n));
                        parseBufferedFrames();
                        if (state == State::Done || state == State::TlsHandshake) return;
                        if (read_buf.size() > 65536U) {
                            fail("IMAP response line exceeds limit");
                            return;
                        }
                        continue;
                    }
                    const int err = SSL_get_error(ssl, n);
                    if (err == SSL_ERROR_WANT_READ) {
                        break;
                    }
                    if (err == SSL_ERROR_WANT_WRITE) {
                        reactor.updateWatch(watch_id, net::NetReactor::kEventRead | net::NetReactor::kEventWrite);
                        break;
                    }
                    parseBufferedFrames();
                    if (state == State::Done) {
                        return;
                    }
                    if (state == State::WaitLogout) {
                        complete();
                        return;
                    }
                    fail((n == 0) ? "IMAP TLS connection closed by peer"
                                  : formatOpenSslError("IMAP SSL_read failed"));
                    return;
                } else {
                    const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
                    if (n > 0) {
                        read_buf.append(buf, static_cast<std::size_t>(n));
                        parseBufferedFrames();
                        if (state == State::Done || state == State::TlsHandshake) return;
                        if (read_buf.size() > 65536U) {
                            fail("IMAP response line exceeds limit");
                            return;
                        }
                        continue;
                    }
                    if (n < 0 && errno == EINTR) {
                        continue;
                    }
                    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                        break;
                    }
                    parseBufferedFrames();
                    if (state == State::Done || state == State::TlsHandshake) {
                        return;
                    }
                    fail((n == 0) ? "IMAP plaintext connection closed by peer"
                                  : ("IMAP recv error: " + std::string(std::strerror(errno))));
                    return;
                }
            }
            parseBufferedFrames();
        }

        void onSocketEvent(int ready_fd, short revents) {
            if (fd != ready_fd || fd < 0 || state == State::Done) {
                return;
            }
            if (state == State::ConnectingTcp) {
                int so_err = 0;
                socklen_t len = sizeof(so_err);
                if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len) != 0 || so_err != 0) {
                    fail("IMAP TCP connect failed: " + std::string(std::strerror(so_err != 0 ? so_err : errno)));
                    return;
                }
                if (profile.tls_mode == core::TlsMode::ImplicitTls) {
                    startTlsHandshake();
                } else {
                    state = State::WaitGreeting;
                    reactor.updateWatch(watch_id, net::NetReactor::kEventRead);
                    armTimer(options.command_timeout, "IMAP greeting timeout");
                    readAvailable();
                }
                return;
            }
            if (state == State::TlsHandshake) {
                driveTlsHandshake();
                return;
            }
            if ((revents & net::NetReactor::kEventWrite) != 0 && write_offset < write_buf.size()) {
                flushWrite();
                if (state == State::Done) {
                    return;
                }
            }
            if ((revents & net::NetReactor::kEventRead) != 0) {
                readAvailable();
            }
        }

        void start() {
            if (auto own = owner.lock()) {
                own->lookup.resolve(reactor, profile.host, [weak = weak_from_this()](detail::AddressLookup::Addresses ips) {
                    auto session = weak.lock();
                    if (!session || session->state == State::Done) return;
                    if (ips.empty()) {
                        session->fail("IMAP DNS lookup failed");
                        return;
                    }
                    session->connectAddress(ips.front());
                });
            }
        }

        void connectAddress(const std::string& address) {
            addrinfo hints{};
            hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
            hints.ai_family = AF_UNSPEC;
            hints.ai_socktype = SOCK_STREAM;
            addrinfo* res_list = nullptr;
            const std::string port_str = std::to_string(profile.port);
            const int gai_rc = ::getaddrinfo(address.c_str(), port_str.c_str(), &hints, &res_list);
            if (gai_rc != 0 || res_list == nullptr) {
                fail(std::string("IMAP DNS resolve failed: ") + ::gai_strerror(gai_rc));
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
                fail("IMAP TCP connect failed: " + std::string(std::strerror(connect_errno)));
                return;
            }

            fd = sock;
            std::weak_ptr<Session> weak = shared_from_this();
            const short init_ev = (connect_errno == EINPROGRESS)
                ? net::NetReactor::kEventWrite
                : net::NetReactor::kEventRead;
            watch_id = reactor.addWatch(sock, init_ev, [weak](int ready_fd, short revents) {
                if (auto self = weak.lock()) {
                    self->onSocketEvent(ready_fd, revents);
                }
            });
            armTimer(options.connect_timeout, "IMAP TCP connect timeout");

            if (connect_errno == EINPROGRESS) {
                state = State::ConnectingTcp;
            } else if (profile.tls_mode == core::TlsMode::ImplicitTls) {
                startTlsHandshake();
            } else {
                state = State::WaitGreeting;
                armTimer(options.command_timeout, "IMAP greeting timeout");
                readAvailable();
            }
        }
    };

    detail::AddressLookup lookup;
    net::NetReactor& reactor;
    ImapClientOptions options;
    std::unordered_map<Session*, std::shared_ptr<Session>> active_sessions;
    bool shutdown_requested = false;

    Impl(net::NetReactor& r, ImapClientOptions opts)
        : reactor(r), options(std::move(opts)) {
        core::initProcessRuntime();
        options.max_message_bytes = std::min<std::size_t>(options.max_message_bytes, 25U * 1024U * 1024U);
    }

    void abortAllOnReactor() {
        shutdown_requested = true;
        auto local = std::move(active_sessions);
        active_sessions.clear();
        for (auto& [raw, sess] : local) {
            (void)raw;
            if (sess) {
                sess->fail("ImapClient destroyed");
            }
        }
    }
};

ImapClient::ImapClient(net::NetReactor& reactor, ImapClientOptions options)
    : impl_(std::make_shared<Impl>(reactor, std::move(options))) {}

ImapClient::~ImapClient() {
    if (!impl_) {
        return;
    }
    if (!impl_->reactor.isRunning() || impl_->reactor.isReactorThread()) {
        impl_->abortAllOnReactor();
        return;
    }
    auto done = std::make_shared<std::promise<void>>();
    auto fut = done->get_future();
    auto impl = impl_;
    impl->reactor.post([impl, done]() {
        impl->abortAllOnReactor();
        done->set_value();
    });
    (void)fut.wait_for(std::chrono::seconds(2));
}

void ImapClient::pullFolder(
    ImapPullRequest req,
    store::Store& store,
    std::function<void(ImapPullResult)> cb) {
    auto impl = impl_;
    store::Store* store_ptr = &store;
    impl->reactor.post([impl, req = std::move(req), store_ptr, cb = std::move(cb)]() mutable {
        if (impl->shutdown_requested) {
            ImapPullResult res;
            res.ok = false;
            res.error_detail = "ImapClient is shutting down";
            core::cleanseString(req.secret);
            if (cb) cb(std::move(res));
            return;
        }
        auto sess = std::make_shared<Impl::Session>(impl, impl->reactor, impl->options);
        sess->mode = Impl::Mode::Pull;
        sess->profile = std::move(req.profile);
        sess->secret = std::move(req.secret);
        sess->folder_name = std::move(req.folder_name);
        sess->use_authenticate_plain = req.use_authenticate_plain;
        sess->manual_curated_folder = req.manual_curated_folder;
        sess->tls_override = std::move(req.tls_override);
        sess->on_transcript_line = std::move(req.on_transcript_line);
        sess->store = store_ptr;
        sess->pull_cb = std::move(cb);
        impl->active_sessions.emplace(sess.get(), sess);
        sess->start();
    });
}

void ImapClient::cleanupMessages(
    ImapCleanupRequest req,
    std::function<void(ImapCleanupResult)> cb) {
    auto impl = impl_;
    impl->reactor.post([impl, req = std::move(req), cb = std::move(cb)]() mutable {
        if (impl->shutdown_requested) {
            ImapCleanupResult res;
            res.ok = false;
            res.error_detail = "ImapClient is shutting down";
            core::cleanseString(req.secret);
            if (cb) cb(std::move(res));
            return;
        }
        auto sess = std::make_shared<Impl::Session>(impl, impl->reactor, impl->options);
        sess->mode = Impl::Mode::Cleanup;
        sess->profile = std::move(req.profile);
        sess->secret = std::move(req.secret);
        sess->folder_name = std::move(req.folder_name);
        sess->destination_folder = std::move(req.destination_folder);
        sess->cleanup_uids = std::move(req.uids);
        sess->use_authenticate_plain = req.use_authenticate_plain;
        sess->tls_override = std::move(req.tls_override);
        sess->on_transcript_line = std::move(req.on_transcript_line);
        sess->cleanup_cb = std::move(cb);
        impl->active_sessions.emplace(sess.get(), sess);
        sess->start();
    });
}

} // namespace spamsheriff::dispatch
