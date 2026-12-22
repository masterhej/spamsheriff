#include "mocks/loopback_servers.h"

#include "core/paths.h"
#include "core/sanitize.h"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#endif

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace spamsheriff::test {

namespace {

net::NativeSocket bindLoopbackSocket(uint16_t& out_port) {
    std::string error;
    auto fd = net::createNonBlockingTcpSocket(AF_INET, &error);
    if (!net::isValidSocket(fd)) {
        throw std::runtime_error("socket() failed: " + error);
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
#ifdef _WIN32
    int len = sizeof(addr);
#else
    socklen_t len = sizeof(addr);
#endif
    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        ::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
        const int code = net::lastSocketError();
        net::closeSocket(fd);
        throw std::runtime_error("Loopback bind failed: " + net::socketErrorMessage(code));
    }
    out_port = ntohs(addr.sin_port);
    return fd;
}

net::NativeSocket createLoopbackListenSocket(uint16_t& out_port) {
    auto fd = bindLoopbackSocket(out_port);
    if (::listen(fd, 32) != 0) {
        const int code = net::lastSocketError();
        net::closeSocket(fd);
        throw std::runtime_error("listen() failed: " + net::socketErrorMessage(code));
    }
    return fd;
}

// Bound idle waits so server shutdown can join its threads without closing
// descriptors that are still in use. Drain readable data even on POLLHUP.
int pollReadable(net::NativeSocket fd) {
#ifdef _WIN32
    WSAPOLLFD pfd{fd, POLLIN, 0};
    const int rc = ::WSAPoll(&pfd, 1, 50);
#else
    pollfd pfd{fd, POLLIN, 0};
    const int rc = ::poll(&pfd, 1, 50);
#endif
    if (rc <= 0) {
        return rc < 0 && net::isSocketInterrupted(net::lastSocketError()) ? 0 : rc;
    }
    return (pfd.revents & POLLIN) != 0 ? 1 : -1;
}

net::NativeSocket acceptLoopbackClient(net::NativeSocket listener) {
    if (pollReadable(listener) <= 0) {
        return net::kInvalidSocket;
    }
    auto fd = ::accept(listener, nullptr, nullptr);
    if (net::isValidSocket(fd)) {
        // Accepted sockets can inherit the listener's nonblocking mode.
        if (!net::setSocketCloseOnExec(fd) || !net::setSocketNonBlocking(fd, false)) {
            net::closeSocket(fd);
        } else {
            net::setSocketNoSigPipe(fd);
        }
    }
    return fd;
}

bool setSocketTimeoutMs(net::NativeSocket fd, int timeout_ms) {
#ifdef _WIN32
    const DWORD timeout = static_cast<DWORD>(timeout_ms);
#else
    timeval timeout{};
    timeout.tv_sec = timeout_ms / 1000;
    timeout.tv_usec = (timeout_ms % 1000) * 1000;
#endif
    const auto* value = reinterpret_cast<const char*>(&timeout);
    return ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, value, sizeof(timeout)) == 0 &&
           ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, value, sizeof(timeout)) == 0;
}

SSL_CTX* buildServerSslCtx(const GeneratedTestCert& cert) {
    SSL_CTX* ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == nullptr) {
        throw std::runtime_error("SSL_CTX_new(TLS_server_method) failed");
    }
    (void)SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    BIO* cbio = BIO_new_mem_buf(cert.cert_pem.data(), static_cast<int>(cert.cert_pem.size()));
    X509* x509 = (cbio != nullptr) ? PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr) : nullptr;
    if (cbio) BIO_free(cbio);

    BIO* kbio = BIO_new_mem_buf(cert.key_pem.data(), static_cast<int>(cert.key_pem.size()));
    EVP_PKEY* pkey = (kbio != nullptr) ? PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr) : nullptr;
    if (kbio) BIO_free(kbio);

    const bool ok = (x509 != nullptr && pkey != nullptr &&
                     SSL_CTX_use_certificate(ctx, x509) == 1 &&
                     SSL_CTX_use_PrivateKey(ctx, pkey) == 1 &&
                     SSL_CTX_check_private_key(ctx) == 1);
    if (x509) X509_free(x509);
    if (pkey) EVP_PKEY_free(pkey);
    if (!ok) {
        SSL_CTX_free(ctx);
        throw std::runtime_error("failed to load test certificate/key into server SSL_CTX");
    }
    return ctx;
}

struct ConnStream {
    net::NativeSocket fd = net::kInvalidSocket;
    SSL* ssl = nullptr;
    std::string rbuf;
    const std::atomic<bool>& stopping;

    ConnStream(net::NativeSocket socket_fd, const std::atomic<bool>& stop_flag)
        : fd(socket_fd), stopping(stop_flag) {}

    ~ConnStream() {
        if (ssl != nullptr) {
            (void)SSL_shutdown(ssl);
            SSL_free(ssl);
            ssl = nullptr;
        }
        net::closeSocket(fd);
    }

    bool writeAll(std::string_view data) {
        std::size_t off = 0;
        while (off < data.size()) {
            if (stopping.load(std::memory_order_acquire)) {
                return false;
            }
            if (ssl != nullptr) {
                const int n = SSL_write(ssl, data.data() + off, static_cast<int>(data.size() - off));
                if (n <= 0) {
                    return false;
                }
                off += static_cast<std::size_t>(n);
            } else {
                int code = 0;
                const int n = net::sendSocketBytes(fd, data.data() + off, data.size() - off, &code);
                if (n < 0) {
                    if (net::isSocketInterrupted(code)) continue;
                    return false;
                }
                if (n == 0) return false;
                off += static_cast<std::size_t>(n);
            }
        }
        return true;
    }

    bool readLine(std::string& out_line) {
        for (;;) {
            const std::size_t nl = rbuf.find('\n');
            if (nl != std::string::npos) {
                std::size_t end = nl;
                if (end > 0U && rbuf[end - 1U] == '\r') {
                    --end;
                }
                out_line.assign(rbuf.data(), end);
                rbuf.erase(0, nl + 1U);
                return true;
            }
            if (stopping.load(std::memory_order_acquire)) {
                return false;
            }
            // A Winsock receive timeout can leave the TLS connection unusable.
            // OpenSSL may already have plaintext even when the socket is idle.
            if (ssl == nullptr || SSL_pending(ssl) == 0) {
                const int ready = pollReadable(fd);
                if (ready < 0) {
                    return false;
                }
                if (ready == 0) {
                    continue;
                }
            }
            char tmp[4096];
            if (ssl != nullptr) {
                const int n = SSL_read(ssl, tmp, static_cast<int>(sizeof(tmp)));
                if (n > 0) {
                    rbuf.append(tmp, static_cast<std::size_t>(n));
                    continue;
                }
                if (SSL_get_error(ssl, n) == SSL_ERROR_WANT_READ) {
                    continue;
                }
                return false;
            } else {
                int code = 0;
                const int n = net::recvSocketBytes(fd, tmp, sizeof(tmp), &code);
                if (n > 0) {
                    rbuf.append(tmp, static_cast<std::size_t>(n));
                    continue;
                }
                if (n < 0 && (net::isSocketWouldBlock(code) || net::isSocketInterrupted(code))) {
                    continue;
                }
                return false;
            }
        }
    }

    bool upgradeTls(SSL_CTX* ctx) {
        ssl = SSL_new(ctx);
        if (ssl == nullptr) {
            return false;
        }
        if (!net::attachSslToSocket(ssl, fd) || SSL_accept(ssl) != 1) {
            SSL_free(ssl);
            ssl = nullptr;
            return false;
        }
        rbuf.clear();
        return true;
    }
};

std::string toUpperAscii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out.push_back((c >= 'a' && c <= 'z') ? static_cast<char>(c - 'a' + 'A') : static_cast<char>(c));
    }
    return out;
}

std::string unquoteImapArg(std::string_view s) {
    while (!s.empty() && s.front() == ' ') s.remove_prefix(1);
    while (!s.empty() && s.back() == ' ') s.remove_suffix(1);
    if (s.size() >= 2U && s.front() == '"' && s.back() == '"') {
        std::string out;
        for (std::size_t i = 1U; i + 1U < s.size(); ++i) {
            if (s[i] == '\\' && i + 2U < s.size()) {
                ++i;
            }
            out.push_back(s[i]);
        }
        return out;
    }
    return std::string(s);
}

std::vector<uint32_t> parseUidList(std::string_view set_str) {
    std::vector<uint32_t> out;
    std::size_t pos = 0;
    while (pos < set_str.size()) {
        std::size_t comma = set_str.find(',', pos);
        const std::string_view tok = (comma == std::string_view::npos)
            ? set_str.substr(pos)
            : set_str.substr(pos, comma - pos);
        uint32_t v = 0;
        if (std::from_chars(tok.data(), tok.data() + tok.size(), v).ec == std::errc{}) {
            out.push_back(v);
        }
        if (comma == std::string_view::npos) break;
        pos = comma + 1U;
    }
    return out;
}

} // namespace

uint16_t allocateClosedLoopbackPort() {
    uint16_t port = 0;
    auto fd = bindLoopbackSocket(port);
    net::closeSocket(fd);
    return port;
}

GeneratedTestCert generateSelfSignedCert(
    std::string_view common_name,
    std::string_view san_spec,
    long serial) {
    EVP_PKEY* pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
    if (pkey == nullptr) {
        throw std::runtime_error("EVP_PKEY_Q_keygen(EC, P-256) failed");
    }

    X509* cert = X509_new();
    if (cert == nullptr) {
        EVP_PKEY_free(pkey);
        throw std::runtime_error("X509_new() failed");
    }

    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), serial);
    X509_gmtime_adj(X509_getm_notBefore(cert), -3600);
    X509_gmtime_adj(X509_getm_notAfter(cert), 86400);
    X509_set_pubkey(cert, pkey);

    X509_NAME* name = X509_NAME_new();
    if (name == nullptr) {
        X509_free(cert);
        EVP_PKEY_free(pkey);
        throw std::runtime_error("X509_NAME_new() failed");
    }
    const std::string cn_str(common_name);
    const int add_ok = X509_NAME_add_entry_by_txt(
        name,
        "CN",
        MBSTRING_ASC,
        reinterpret_cast<const unsigned char*>(cn_str.c_str()),
        -1,
        -1,
        0);
    const int set_subj_ok = (add_ok == 1) ? X509_set_subject_name(cert, name) : 0;
    const int set_iss_ok = (set_subj_ok == 1) ? X509_set_issuer_name(cert, name) : 0;
    X509_NAME_free(name);
    if (set_iss_ok != 1) {
        X509_free(cert);
        EVP_PKEY_free(pkey);
        throw std::runtime_error("Failed to configure X509 subject/issuer name");
    }

    X509V3_CTX v3ctx;
    X509V3_set_ctx_nodb(&v3ctx);
    X509V3_set_ctx(&v3ctx, cert, cert, nullptr, nullptr, 0);

    auto addExt = [&](int nid, const char* val) {
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &v3ctx, nid, val);
        if (ext != nullptr) {
            X509_add_ext(cert, ext, -1);
            X509_EXTENSION_free(ext);
        }
    };
    addExt(NID_basic_constraints, "critical,CA:TRUE");
    addExt(NID_key_usage, "critical,digitalSignature,keyEncipherment,keyCertSign");
    if (!san_spec.empty()) {
        const std::string san_str(san_spec);
        addExt(NID_subject_alt_name, san_str.c_str());
    }

    if (X509_sign(cert, pkey, EVP_sha256()) == 0) {
        X509_free(cert);
        EVP_PKEY_free(pkey);
        throw std::runtime_error("X509_sign() failed");
    }

    GeneratedTestCert out;
    {
        BIO* bio = BIO_new(BIO_s_mem());
        PEM_write_bio_X509(bio, cert);
        char* data = nullptr;
        const long len = BIO_get_mem_data(bio, &data);
        if (data != nullptr && len > 0) {
            out.cert_pem.assign(data, static_cast<std::size_t>(len));
        }
        BIO_free(bio);
    }
    {
        BIO* bio = BIO_new(BIO_s_mem());
        PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr);
        char* data = nullptr;
        const long len = BIO_get_mem_data(bio, &data);
        if (data != nullptr && len > 0) {
            out.key_pem.assign(data, static_cast<std::size_t>(len));
        }
        BIO_free(bio);
    }

    X509_free(cert);
    EVP_PKEY_free(pkey);
    return out;
}

// --- LoopbackSmtpServer ---

LoopbackSmtpServer::LoopbackSmtpServer(LoopbackSmtpConfig cfg)
    : cfg_(std::move(cfg)) {
    core::initProcessRuntime();
    listen_fd_ = createLoopbackListenSocket(port_);
    try {
        ssl_ctx_ = buildServerSslCtx(cfg_.cert);
        accept_thread_ = std::thread([this]() { acceptLoop(); });
    } catch (...) {
        SSL_CTX_free(static_cast<SSL_CTX*>(ssl_ctx_));
        net::closeSocket(listen_fd_);
        throw;
    }
}

LoopbackSmtpServer::~LoopbackSmtpServer() {
    stopping_.store(true, std::memory_order_release);
    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }
    net::closeSocket(listen_fd_);
    std::vector<std::thread> threads;
    {
        std::lock_guard<std::mutex> lock(mu_);
        threads.swap(client_threads_);
    }
    for (auto& t : threads) {
        if (t.joinable()) t.join();
    }
    if (ssl_ctx_ != nullptr) {
        SSL_CTX_free(static_cast<SSL_CTX*>(ssl_ctx_));
        ssl_ctx_ = nullptr;
    }
}

std::vector<LoopbackSmtpMessage> LoopbackSmtpServer::receivedMessages() const {
    std::lock_guard<std::mutex> lock(mu_);
    return messages_;
}

std::vector<std::string> LoopbackSmtpServer::receivedCommands() const {
    std::lock_guard<std::mutex> lock(mu_);
    return commands_;
}

void LoopbackSmtpServer::pushDataReply(std::string reply) {
    std::lock_guard<std::mutex> lock(mu_);
    cfg_.data_replies.push_back(std::move(reply));
}

void LoopbackSmtpServer::pushRcptReply(std::string reply) {
    std::lock_guard<std::mutex> lock(mu_);
    cfg_.rcpt_replies.push_back(std::move(reply));
}

void LoopbackSmtpServer::acceptLoop() {
    while (!stopping_.load(std::memory_order_acquire)) {
        const auto cfd = acceptLoopbackClient(listen_fd_);
        if (!net::isValidSocket(cfd)) {
            continue;
        }
        connection_count_.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lock(mu_);
        client_threads_.emplace_back([this, cfd]() { handleClient(cfd); });
    }
}

void LoopbackSmtpServer::handleClient(net::NativeSocket client_fd) {
    ConnStream conn(client_fd, stopping_);
    if (!setSocketTimeoutMs(client_fd, 250)) {
        return;
    }

    if (cfg_.tls_mode == core::TlsMode::ImplicitTls) {
        if (!conn.upgradeTls(static_cast<SSL_CTX*>(ssl_ctx_))) {
            return;
        }
    }

    if (!conn.writeAll("220 loopback.smtp.test ESMTP Ready\r\n")) {
        return;
    }

    LoopbackSmtpMessage cur_msg;
    bool in_data = false;
    std::string raw_data_buf;

    auto sendEhloReply = [&]() -> bool {
        std::vector<std::string> caps;
        caps.push_back("loopback.smtp.test");
        if (conn.ssl == nullptr && cfg_.tls_mode == core::TlsMode::StartTls) {
            caps.push_back("STARTTLS");
        } else {
            if (cfg_.advertise_8bitmime) caps.push_back("8BITMIME");
            std::string auth_line = "AUTH";
            if (cfg_.advertise_auth_plain) auth_line += " PLAIN";
            if (cfg_.advertise_auth_login) auth_line += " LOGIN";
            if (auth_line != "AUTH") caps.push_back(auth_line);
            caps.push_back("SIZE 26214400");
        }
        std::string resp;
        for (std::size_t i = 0; i < caps.size(); ++i) {
            resp += (i + 1U < caps.size()) ? "250-" : "250 ";
            resp += caps[i];
            resp += "\r\n";
        }
        return conn.writeAll(resp);
    };

    std::string line;
    while (conn.readLine(line)) {
        if (in_data) {
            if (line == ".") {
                in_data = false;
                cur_msg.raw_data = std::move(raw_data_buf);
                raw_data_buf.clear();

                std::string reply_to_send;
                {
                    std::lock_guard<std::mutex> lock(mu_);
                    messages_.push_back(cur_msg);
                    if (!cfg_.data_replies.empty()) {
                        reply_to_send = std::move(cfg_.data_replies.front());
                        cfg_.data_replies.erase(cfg_.data_replies.begin());
                    }
                }
                cur_msg = LoopbackSmtpMessage{};

                if (reply_to_send == "__DROP__") {
                    // Simulate post-DATA abrupt disconnect immediately after "\r\n.\r\n"!
                    return;
                }
                if (reply_to_send.rfind("__DELAY_MS:", 0) == 0) {
                    const std::string_view sv(reply_to_send);
                    const std::size_t end = sv.find("__", 11U);
                    int ms = 1000;
                    if (end != std::string_view::npos) {
                        (void)std::from_chars(sv.data() + 11U, sv.data() + end, ms);
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds(ms));
                    reply_to_send = "250 2.0.0 Delayed OK\r\n";
                }
                if (reply_to_send.empty()) {
                    if (cfg_.multiline_250_reply) {
                        reply_to_send = "250-2.0.0 Accepted line 1\r\n250 2.0.0 Queued OK\r\n";
                    } else {
                        reply_to_send = "250 2.0.0 Queued OK\r\n";
                    }
                }
                if (!conn.writeAll(reply_to_send)) {
                    return;
                }
                continue;
            }
            // RFC 5321 un-dot-stuff
            if (!line.empty() && line[0] == '.') {
                raw_data_buf.append(line.substr(1U));
            } else {
                raw_data_buf.append(line);
            }
            raw_data_buf.append("\r\n");
            continue;
        }

        {
            std::lock_guard<std::mutex> lock(mu_);
            commands_.push_back(line);
        }

        const std::string upper = toUpperAscii(line);
        if (upper.rfind("EHLO ", 0) == 0 || upper == "EHLO") {
            if (conn.ssl != nullptr) {
                post_tls_ehlo_count_.fetch_add(1, std::memory_order_relaxed);
            }
            if (!sendEhloReply()) return;
        } else if (upper == "STARTTLS") {
            std::string ok_resp = "220 2.0.0 Ready to start TLS\r\n";
            if (cfg_.inject_plaintext_after_starttls) {
                // Inject trailing plaintext in the exact same TCP write!
                ok_resp += "250 injected-pre-tls\r\n";
            }
            if (!conn.writeAll(ok_resp)) return;
            if (!conn.upgradeTls(static_cast<SSL_CTX*>(ssl_ctx_))) return;
        } else if (upper.rfind("AUTH PLAIN ", 0) == 0) {
            const std::string b64 = line.substr(11U);
            const auto dec = core::base64Decode(b64);
            std::string expected;
            expected.push_back('\0');
            expected.append(cfg_.expected_username);
            expected.push_back('\0');
            expected.append(cfg_.expected_password);
            const bool match = dec.has_value() &&
                std::string(reinterpret_cast<const char*>(dec->data()), dec->size()) == expected;
            if (!conn.writeAll(match ? "235 2.7.0 Authentication succeeded\r\n"
                                     : "535 5.7.8 Authentication failed\r\n")) {
                return;
            }
        } else if (upper == "AUTH LOGIN") {
            // "Username:" -> VXNlcm5hbWU6, "Password:" -> UGFzc3dvcmQ6
            if (!conn.writeAll("334 VXNlcm5hbWU6\r\n")) return;
            std::string u_b64;
            if (!conn.readLine(u_b64)) return;
            if (!conn.writeAll("334 UGFzc3dvcmQ6\r\n")) return;
            std::string p_b64;
            if (!conn.readLine(p_b64)) return;
            const auto u_dec = core::base64Decode(u_b64);
            const auto p_dec = core::base64Decode(p_b64);
            const bool match = u_dec.has_value() && p_dec.has_value() &&
                std::string(reinterpret_cast<const char*>(u_dec->data()), u_dec->size()) == cfg_.expected_username &&
                std::string(reinterpret_cast<const char*>(p_dec->data()), p_dec->size()) == cfg_.expected_password;
            if (!conn.writeAll(match ? "235 2.7.0 Authentication succeeded\r\n"
                                     : "535 5.7.8 Authentication failed\r\n")) {
                return;
            }
        } else if (upper == "RSET") {
            rset_count_.fetch_add(1, std::memory_order_relaxed);
            cur_msg = LoopbackSmtpMessage{};
            if (!conn.writeAll("250 2.0.0 Reset OK\r\n")) return;
        } else if (upper == "NOOP") {
            if (!conn.writeAll("250 2.0.0 OK\r\n")) return;
        } else if (upper.rfind("MAIL FROM:", 0) == 0) {
            cur_msg = LoopbackSmtpMessage{};
            cur_msg.mail_from = line.substr(10U);
            cur_msg.had_8bitmime_param = (upper.find("BODY=8BITMIME") != std::string::npos);
            if (!conn.writeAll("250 2.1.0 Originator OK\r\n")) return;
        } else if (upper.rfind("RCPT TO:", 0) == 0) {
            cur_msg.rcpt_to.push_back(line.substr(8U));
            std::string rcpt_reply = "250 2.1.5 Recipient OK\r\n";
            {
                std::lock_guard<std::mutex> lock(mu_);
                if (!cfg_.rcpt_replies.empty()) {
                    rcpt_reply = std::move(cfg_.rcpt_replies.front());
                    cfg_.rcpt_replies.erase(cfg_.rcpt_replies.begin());
                }
            }
            if (!conn.writeAll(rcpt_reply)) return;
        } else if (upper == "DATA") {
            in_data = true;
            raw_data_buf.clear();
            if (!conn.writeAll("354 Start mail input; end with <CRLF>.<CRLF>\r\n")) return;
        } else if (upper == "QUIT") {
            (void)conn.writeAll("221 2.0.0 Bye\r\n");
            return;
        } else {
            if (!conn.writeAll("500 5.5.1 Unrecognized command\r\n")) return;
        }
    }
}

// --- LoopbackImapServer ---

LoopbackImapServer::LoopbackImapServer(LoopbackImapConfig cfg)
    : cfg_(std::move(cfg)) {
    core::initProcessRuntime();
    listen_fd_ = createLoopbackListenSocket(port_);
    try {
        ssl_ctx_ = buildServerSslCtx(cfg_.cert);
        accept_thread_ = std::thread([this]() { acceptLoop(); });
    } catch (...) {
        SSL_CTX_free(static_cast<SSL_CTX*>(ssl_ctx_));
        net::closeSocket(listen_fd_);
        throw;
    }
}

LoopbackImapServer::~LoopbackImapServer() {
    stopping_.store(true, std::memory_order_release);
    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }
    net::closeSocket(listen_fd_);
    std::vector<std::thread> threads;
    {
        std::lock_guard<std::mutex> lock(mu_);
        threads.swap(client_threads_);
    }
    for (auto& t : threads) {
        if (t.joinable()) t.join();
    }
    if (ssl_ctx_ != nullptr) {
        SSL_CTX_free(static_cast<SSL_CTX*>(ssl_ctx_));
        ssl_ctx_ = nullptr;
    }
}

std::vector<std::string> LoopbackImapServer::receivedCommands() const {
    std::lock_guard<std::mutex> lock(mu_);
    return commands_;
}

void LoopbackImapServer::setFolder(std::string folder_name, LoopbackImapFolder folder) {
    std::lock_guard<std::mutex> lock(mu_);
    cfg_.folders[std::move(folder_name)] = std::move(folder);
}

void LoopbackImapServer::acceptLoop() {
    while (!stopping_.load(std::memory_order_acquire)) {
        const auto cfd = acceptLoopbackClient(listen_fd_);
        if (!net::isValidSocket(cfd)) {
            continue;
        }
        std::lock_guard<std::mutex> lock(mu_);
        client_threads_.emplace_back([this, cfd]() { handleClient(cfd); });
    }
}

void LoopbackImapServer::handleClient(net::NativeSocket client_fd) {
    ConnStream conn(client_fd, stopping_);
    if (!setSocketTimeoutMs(client_fd, 250)) {
        return;
    }

    if (cfg_.tls_mode == core::TlsMode::ImplicitTls) {
        if (!conn.upgradeTls(static_cast<SSL_CTX*>(ssl_ctx_))) {
            return;
        }
    }

    if (!conn.writeAll("* OK Loopback IMAP4rev1 Ready\r\n")) {
        return;
    }

    std::string selected_folder;
    std::string line;
    while (conn.readLine(line)) {
        {
            std::lock_guard<std::mutex> lock(mu_);
            commands_.push_back(line);
        }

        const std::size_t sp = line.find(' ');
        if (sp == std::string::npos) continue;
        const std::string tag = line.substr(0, sp);
        const std::string rest = line.substr(sp + 1U);
        const std::string upper = toUpperAscii(rest);

        if (upper == "CAPABILITY") {
            std::string cap = "* CAPABILITY IMAP4rev1";
            if (conn.ssl == nullptr && cfg_.tls_mode == core::TlsMode::StartTls) {
                cap += " STARTTLS";
            } else {
                if (cfg_.advertise_auth_plain) cap += " AUTH=PLAIN";
                if (cfg_.advertise_move) cap += " MOVE";
                if (cfg_.advertise_uidplus) cap += " UIDPLUS";
            }
            cap += "\r\n" + tag + " OK CAPABILITY completed\r\n";
            if (!conn.writeAll(cap)) return;
        } else if (upper == "STARTTLS") {
            std::string ok_resp = tag + " OK Begin TLS negotiation now\r\n";
            if (cfg_.inject_plaintext_after_starttls) {
                ok_resp += "* OK injected-pre-tls\r\n";
            }
            if (!conn.writeAll(ok_resp)) return;
            if (!conn.upgradeTls(static_cast<SSL_CTX*>(ssl_ctx_))) return;
        } else if (upper.rfind("LOGIN ", 0) == 0) {
            const std::string expected_args =
                "\"" + cfg_.expected_username + "\" \"" + cfg_.expected_password + "\"";
            const bool match = (rest.substr(6U) == expected_args);
            if (!conn.writeAll(tag + (match ? " OK LOGIN completed\r\n" : " NO LOGIN failed\r\n"))) {
                return;
            }
        } else if (upper == "AUTHENTICATE PLAIN") {
            if (!conn.writeAll("+ \r\n")) return;
            std::string b64;
            if (!conn.readLine(b64)) return;
            const auto dec = core::base64Decode(b64);
            std::string expected;
            expected.push_back('\0');
            expected.append(cfg_.expected_username);
            expected.push_back('\0');
            expected.append(cfg_.expected_password);
            const bool match = dec.has_value() &&
                std::string(reinterpret_cast<const char*>(dec->data()), dec->size()) == expected;
            if (!conn.writeAll(tag + (match ? " OK AUTHENTICATE completed\r\n" : " NO AUTH failed\r\n"))) {
                return;
            }
        } else if (upper.rfind("SELECT ", 0) == 0) {
            selected_folder = unquoteImapArg(rest.substr(7U));
            LoopbackImapFolder folder_copy;
            bool found = false;
            {
                std::lock_guard<std::mutex> lock(mu_);
                const auto it = cfg_.folders.find(selected_folder);
                if (it != cfg_.folders.end()) {
                    folder_copy = it->second;
                    found = true;
                }
            }
            if (!found) {
                if (!conn.writeAll(tag + " NO Folder not found\r\n")) return;
            } else {
                std::ostringstream ss;
                ss << "* " << folder_copy.messages.size() << " EXISTS\r\n";
                ss << "* OK [UIDVALIDITY " << folder_copy.uidvalidity << "] UIDs valid\r\n";
                ss << tag << " OK [READ-WRITE] SELECT completed\r\n";
                if (!conn.writeAll(ss.str())) return;
            }
        } else if (upper.rfind("UID FETCH ", 0) == 0) {
            const std::string args = rest.substr(10U);
            const std::size_t args_sp = args.find(' ');
            const std::string range = (args_sp == std::string::npos) ? args : args.substr(0, args_sp);
            const std::string items_upper = toUpperAscii((args_sp == std::string::npos) ? "" : args.substr(args_sp + 1U));

            LoopbackImapFolder folder_copy;
            {
                std::lock_guard<std::mutex> lock(mu_);
                auto it = cfg_.folders.find(selected_folder);
                if (it != cfg_.folders.end()) folder_copy = it->second;
            }

            if (items_upper.find("RFC822.SIZE") != std::string::npos) {
                // Parse "<start>:*" range implementing RFC 3501 highest-UID quirk!
                uint32_t start_uid = 1;
                const std::size_t colon = range.find(':');
                const std::string_view start_sv = (colon == std::string::npos)
                    ? std::string_view(range)
                    : std::string_view(range).substr(0, colon);
                (void)std::from_chars(start_sv.data(), start_sv.data() + start_sv.size(), start_uid);

                std::vector<std::pair<std::size_t, LoopbackImapMessage>> matched;
                for (std::size_t idx = 0; idx < folder_copy.messages.size(); ++idx) {
                    if (folder_copy.messages[idx].uid >= start_uid) {
                        matched.emplace_back(idx + 1U, folder_copy.messages[idx]);
                    }
                }
                // RFC 3501 §6.4.8: if start_uid > max_uid and mailbox non-empty, return highest UID!
                if (matched.empty() && !folder_copy.messages.empty() && colon != std::string::npos) {
                    std::size_t max_i = 0;
                    for (std::size_t idx = 1U; idx < folder_copy.messages.size(); ++idx) {
                        if (folder_copy.messages[idx].uid > folder_copy.messages[max_i].uid) {
                            max_i = idx;
                        }
                    }
                    matched.emplace_back(max_i + 1U, folder_copy.messages[max_i]);
                }

                std::ostringstream ss;
                for (const auto& [seq, msg] : matched) {
                    const std::size_t sz = (msg.declared_size_override > 0U)
                        ? msg.declared_size_override
                        : msg.body.size();
                    ss << "* " << seq << " FETCH (UID " << msg.uid << " RFC822.SIZE " << sz << ")\r\n";
                }
                ss << tag << " OK UID FETCH completed\r\n";
                if (!conn.writeAll(ss.str())) return;
            } else if (items_upper.find("BODY.PEEK[]") != std::string::npos) {
                const auto wanted = parseUidList(range);
                for (std::size_t idx = 0; idx < folder_copy.messages.size(); ++idx) {
                    const auto& msg = folder_copy.messages[idx];
                    if (std::find(wanted.begin(), wanted.end(), msg.uid) == wanted.end()) {
                        continue;
                    }
                    const std::size_t lit_sz = (msg.literal_size_lie > 0U)
                        ? msg.literal_size_lie
                        : msg.body.size();
                    std::string frame = "* " + std::to_string(idx + 1U) + " FETCH (UID " +
                                        std::to_string(msg.uid) + " BODY[] {" +
                                        std::to_string(lit_sz) + "}\r\n";
                    if (msg.literal_size_lie > 0U) {
                        // Send only header announcing gigantic literal; client must abort immediately.
                        (void)conn.writeAll(frame);
                        return;
                    }
                    frame.append(msg.body);
                    frame.append(")\r\n");
                    if (!conn.writeAll(frame)) return;
                }
                if (!conn.writeAll(tag + " OK UID FETCH completed\r\n")) return;
            } else {
                if (!conn.writeAll(tag + " BAD Unsupported FETCH items\r\n")) return;
            }
        } else if (upper.rfind("UID MOVE ", 0) == 0) {
            if (!conn.writeAll(tag + " OK UID MOVE completed\r\n")) return;
        } else if (upper.rfind("UID COPY ", 0) == 0) {
            if (!conn.writeAll(tag + " OK UID COPY completed\r\n")) return;
        } else if (upper.rfind("UID STORE ", 0) == 0) {
            if (!conn.writeAll(tag + " OK UID STORE completed\r\n")) return;
        } else if (upper.rfind("UID EXPUNGE ", 0) == 0) {
            if (!conn.writeAll(tag + " OK UID EXPUNGE completed\r\n")) return;
        } else if (upper == "LOGOUT") {
            (void)conn.writeAll("* BYE Logging out\r\n" + tag + " OK LOGOUT completed\r\n");
            return;
        } else {
            if (!conn.writeAll(tag + " BAD Unknown command\r\n")) return;
        }
    }
}

// --- LoopbackHttpServer ---

LoopbackHttpServer::LoopbackHttpServer() {
    core::initProcessRuntime();
    listen_fd_ = createLoopbackListenSocket(port_);
    try {
        accept_thread_ = std::thread([this]() { acceptLoop(); });
    } catch (...) {
        net::closeSocket(listen_fd_);
        throw;
    }
}

LoopbackHttpServer::~LoopbackHttpServer() {
    stopping_.store(true, std::memory_order_release);
    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }
    net::closeSocket(listen_fd_);
    std::vector<std::thread> threads;
    {
        std::lock_guard<std::mutex> lock(mu_);
        threads.swap(client_threads_);
    }
    for (auto& t : threads) {
        if (t.joinable()) t.join();
    }
}

void LoopbackHttpServer::addRoute(std::string path_prefix, LoopbackHttpRoute route) {
    std::lock_guard<std::mutex> lock(mu_);
    routes_[std::move(path_prefix)] = std::move(route);
}

std::vector<LoopbackHttpRecordedRequest> LoopbackHttpServer::recordedRequests() const {
    std::lock_guard<std::mutex> lock(mu_);
    return requests_;
}

void LoopbackHttpServer::acceptLoop() {
    while (!stopping_.load(std::memory_order_acquire)) {
        const auto cfd = acceptLoopbackClient(listen_fd_);
        if (!net::isValidSocket(cfd)) {
            continue;
        }
        std::lock_guard<std::mutex> lock(mu_);
        client_threads_.emplace_back([this, cfd]() { handleClient(cfd); });
    }
}

void LoopbackHttpServer::handleClient(net::NativeSocket client_fd) {
    ConnStream conn(client_fd, stopping_);
    if (!setSocketTimeoutMs(client_fd, 500)) {
        return;
    }

    std::string req_line;
    if (!conn.readLine(req_line)) {
        return;
    }

    LoopbackHttpRecordedRequest rec;
    {
        const std::size_t sp1 = req_line.find(' ');
        const std::size_t sp2 = (sp1 != std::string::npos) ? req_line.find(' ', sp1 + 1U) : std::string::npos;
        if (sp1 != std::string::npos && sp2 != std::string::npos) {
            rec.method = req_line.substr(0, sp1);
            rec.target = req_line.substr(sp1 + 1U, sp2 - (sp1 + 1U));
        }
    }

    std::string hdr_line;
    while (conn.readLine(hdr_line)) {
        if (hdr_line.empty()) break;
        const std::size_t colon = hdr_line.find(':');
        if (colon != std::string::npos) {
            std::string k = core::toLowerAscii(hdr_line.substr(0, colon));
            std::string v = hdr_line.substr(colon + 1U);
            while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.erase(v.begin());
            rec.headers_lower[std::move(k)] = std::move(v);
        }
    }

    const std::size_t qpos = rec.target.find('?');
    const std::string path_only = (qpos == std::string::npos) ? rec.target : rec.target.substr(0, qpos);

    LoopbackHttpRoute route;
    bool found = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        requests_.push_back(rec);
        const auto it = routes_.find(path_only);
        if (it != routes_.end()) {
            route = it->second;
            found = true;
        }
    }

    if (!found) {
        (void)conn.writeAll("HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found");
        return;
    }

    if (route.header_bomb) {
        std::string resp = "HTTP/1.1 200 OK\r\nConnection: close\r\n";
        std::size_t emitted = resp.size();
        const std::string pad(1000U, 'X');
        while (emitted < route.header_bomb_bytes) {
            resp += "X-Bomb-Header: " + pad + "\r\n";
            emitted += 17U + pad.size();
        }
        resp += "Content-Length: 2\r\n\r\nOK";
        (void)conn.writeAll(resp);
        return;
    }

    if (route.chunked_bomb) {
        // Chunked-encoding bomb with ZERO Content-Length header!
        if (!conn.writeAll("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")) {
            return;
        }
        const std::string chunk_payload(4096U, 'A');
        const std::string chunk_frame = "1000\r\n" + chunk_payload + "\r\n";
        std::size_t sent = 0;
        while (sent < route.chunked_total_bytes) {
            if (!conn.writeAll(chunk_frame)) {
                return; // Client aborted upon hitting 64 KiB cap!
            }
            sent += chunk_payload.size();
        }
        (void)conn.writeAll("0\r\n\r\n");
        return;
    }

    std::ostringstream ss;
    ss << "HTTP/1.1 " << route.status_code << " " << route.status_text << "\r\n";
    for (const auto& [k, v] : route.headers) {
        ss << k << ": " << v << "\r\n";
    }
    ss << "Content-Length: " << route.body.size() << "\r\n";
    ss << "Connection: close\r\n\r\n";
    ss << route.body;
    (void)conn.writeAll(ss.str());
}

} // namespace spamsheriff::test
