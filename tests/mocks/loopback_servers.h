#pragma once

#include "core/types.h"
#include "net/platform_socket.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

namespace spamsheriff::test {

[[nodiscard]] uint16_t allocateClosedLoopbackPort();

struct GeneratedTestCert {
    std::string cert_pem;
    std::string key_pem;
};

// Generates a runtime self-signed EC P-256 X.509 v3 certificate using non-deprecated OpenSSL EVP APIs.
// Example san_spec: "DNS:localhost,DNS:mail.test.local,IP:127.0.0.1"
[[nodiscard]] GeneratedTestCert generateSelfSignedCert(
    std::string_view common_name,
    std::string_view san_spec,
    long serial = 1);

// --- Loopback OpenSSL SMTP Server (Implicit TLS & STARTTLS) ---

struct LoopbackSmtpMessage {
    std::string mail_from;
    std::vector<std::string> rcpt_to;
    std::string raw_data; // Unstuffed message body
    bool had_8bitmime_param = false;
};

struct LoopbackSmtpConfig {
    core::TlsMode tls_mode = core::TlsMode::StartTls;
    GeneratedTestCert cert;
    bool advertise_8bitmime = true;
    bool advertise_auth_plain = true;
    bool advertise_auth_login = true;
    std::string expected_username = "reporter@test.local";
    std::string expected_password = "super-secret-password-42";
    // When true, appends extra plaintext bytes immediately after "220 Ready to start TLS\r\n"
    // in the same TCP write to verify CVE-2011-0411 pre-STARTTLS buffer discard.
    bool inject_plaintext_after_starttls = false;
    // Scripted replies to DATA terminator (popped in order; defaults to "250 2.0.0 Queued OK\r\n").
    // Special tokens:
    //   "__DROP__" -> immediately closes TCP connection right after receiving "\r\n.\r\n"
    //   "__DELAY_MS:<N>__" -> sleeps <N> ms before replying "250 2.0.0 Delayed OK\r\n"
    std::vector<std::string> data_replies;
    // Optional scripted replies to RCPT TO (popped in order; defaults to "250 2.1.5 OK\r\n").
    std::vector<std::string> rcpt_replies;
    // Optional multi-line banner or DATA reply testing.
    bool multiline_250_reply = false;
};

class LoopbackSmtpServer final {
public:
    explicit LoopbackSmtpServer(LoopbackSmtpConfig cfg);
    ~LoopbackSmtpServer();

    LoopbackSmtpServer(const LoopbackSmtpServer&) = delete;
    LoopbackSmtpServer& operator=(const LoopbackSmtpServer&) = delete;

    [[nodiscard]] uint16_t port() const noexcept { return port_; }
    [[nodiscard]] int connectionCount() const noexcept { return connection_count_.load(); }
    [[nodiscard]] int rsetCount() const noexcept { return rset_count_.load(); }
    [[nodiscard]] int postTlsEhloCount() const noexcept { return post_tls_ehlo_count_.load(); }
    [[nodiscard]] std::vector<LoopbackSmtpMessage> receivedMessages() const;
    [[nodiscard]] std::vector<std::string> receivedCommands() const;

    void pushDataReply(std::string reply);
    void pushRcptReply(std::string reply);

private:
    void acceptLoop();
    void handleClient(net::NativeSocket client_fd);

    LoopbackSmtpConfig cfg_;
    net::NativeSocket listen_fd_ = net::kInvalidSocket;
    uint16_t port_ = 0;
    void* ssl_ctx_ = nullptr; // SSL_CTX*
    std::atomic<bool> stopping_{false};
    std::atomic<int> connection_count_{0};
    std::atomic<int> rset_count_{0};
    std::atomic<int> post_tls_ehlo_count_{0};
    std::thread accept_thread_;

    mutable std::mutex mu_;
    std::vector<std::thread> client_threads_;
    std::vector<LoopbackSmtpMessage> messages_;
    std::vector<std::string> commands_;
};

// --- Loopback OpenSSL IMAP Server (IMAPS & STARTTLS) ---

struct LoopbackImapMessage {
    uint32_t uid = 0;
    // If declared_size_override > 0, Phase 1 reports this RFC822.SIZE instead of body.size().
    std::size_t declared_size_override = 0;
    // If literal_size_lie > 0, Phase 2 advertises {literal_size_lie} to test literal cap enforcement.
    std::size_t literal_size_lie = 0;
    std::string body;
};

struct LoopbackImapFolder {
    uint32_t uidvalidity = 1001;
    std::vector<LoopbackImapMessage> messages;
};

struct LoopbackImapConfig {
    core::TlsMode tls_mode = core::TlsMode::ImplicitTls;
    GeneratedTestCert cert;
    bool advertise_move = true;
    bool advertise_uidplus = true;
    bool advertise_auth_plain = true;
    std::string expected_username = "imapuser@test.local";
    std::string expected_password = "imap-secret-password-99";
    bool inject_plaintext_after_starttls = false;
    std::unordered_map<std::string, LoopbackImapFolder> folders;
};

class LoopbackImapServer final {
public:
    explicit LoopbackImapServer(LoopbackImapConfig cfg);
    ~LoopbackImapServer();

    LoopbackImapServer(const LoopbackImapServer&) = delete;
    LoopbackImapServer& operator=(const LoopbackImapServer&) = delete;

    [[nodiscard]] uint16_t port() const noexcept { return port_; }
    [[nodiscard]] std::vector<std::string> receivedCommands() const;

    void setFolder(std::string folder_name, LoopbackImapFolder folder);

private:
    void acceptLoop();
    void handleClient(net::NativeSocket client_fd);

    LoopbackImapConfig cfg_;
    net::NativeSocket listen_fd_ = net::kInvalidSocket;
    uint16_t port_ = 0;
    void* ssl_ctx_ = nullptr; // SSL_CTX*
    std::atomic<bool> stopping_{false};
    std::thread accept_thread_;

    mutable std::mutex mu_;
    std::vector<std::thread> client_threads_;
    std::vector<std::string> commands_;
};

// --- Loopback HTTP Redirect / Bomb Test Server ---

struct LoopbackHttpRoute {
    int status_code = 200;
    std::string status_text = "OK";
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
    bool chunked_bomb = false;
    std::size_t chunked_total_bytes = 0;
    bool header_bomb = false;
    std::size_t header_bomb_bytes = 0;
};

struct LoopbackHttpRecordedRequest {
    std::string method;
    std::string target; // path + optional ?query
    std::unordered_map<std::string, std::string> headers_lower;
};

class LoopbackHttpServer final {
public:
    LoopbackHttpServer();
    ~LoopbackHttpServer();

    LoopbackHttpServer(const LoopbackHttpServer&) = delete;
    LoopbackHttpServer& operator=(const LoopbackHttpServer&) = delete;

    [[nodiscard]] uint16_t port() const noexcept { return port_; }
    void addRoute(std::string path_prefix, LoopbackHttpRoute route);
    [[nodiscard]] std::vector<LoopbackHttpRecordedRequest> recordedRequests() const;

private:
    void acceptLoop();
    void handleClient(net::NativeSocket client_fd);

    net::NativeSocket listen_fd_ = net::kInvalidSocket;
    uint16_t port_ = 0;
    std::atomic<bool> stopping_{false};
    std::thread accept_thread_;

    mutable std::mutex mu_;
    std::vector<std::thread> client_threads_;
    std::unordered_map<std::string, LoopbackHttpRoute> routes_;
    std::vector<LoopbackHttpRecordedRequest> requests_;
};

} // namespace spamsheriff::test
