#include "cli/dir_watcher.h"
#include "cli/engine_facade.h"
#include "core/paths.h"
#include "core/sanitize.h"
#include "core/vault.h"
#include "dispatch/arf_builder.h"
#include "forensics/dkim_arc.h"
#include "mocks/loopback_servers.h"
#include "mocks/mock_dns.h"
#include "net/reactor.h"
#include "parser/mime_parser.h"
#include "store/blob_store.h"
#include "store/db.h"

#include <nuski/core/json.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

extern char** environ;

namespace {

using namespace std::chrono_literals;
using namespace spamkiller;
using nuski::core::JsonValue;

int g_failures = 0;

void checkImpl(bool cond, const char* expr, int line) {
    if (!cond) {
        std::cerr << "[FAIL] line " << line << ": " << expr << "\n";
        ++g_failures;
    }
}

#define CHECK(expr) checkImpl(static_cast<bool>(expr), #expr, __LINE__)

struct TempDir {
    std::filesystem::path path;

    explicit TempDir(const std::string& tag) {
        static std::atomic<uint64_t> seq{0};
        path = std::filesystem::temp_directory_path() /
               ("spamkiller_cli_e2e_" + tag + "_" + std::to_string(::getpid()) + "_" +
                std::to_string(seq.fetch_add(1, std::memory_order_relaxed)));
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
        std::filesystem::create_directories(path, ec);
    }

    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};

template <typename Pred>
bool waitFor(Pred&& pred, std::chrono::milliseconds timeout = 5s) {
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) {
            return true;
        }
        std::this_thread::sleep_for(5ms);
    }
    return pred();
}

void writeFileText(const std::filesystem::path& p, std::string_view content) {
    std::error_code ec;
    std::filesystem::create_directories(p.parent_path(), ec);
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
}

std::string readFileText(const std::filesystem::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

int64_t nowUnixUtc() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// --- Minimal Deterministic Loopback DNS Server for Offline CLI Subprocess Tests ---

uint16_t readBe16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8U) | p[1]);
}

void appendBe16(std::vector<uint8_t>& out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value >> 8U));
    out.push_back(static_cast<uint8_t>(value & 0xFFU));
}

void appendBe32(std::vector<uint8_t>& out, uint32_t value) {
    out.push_back(static_cast<uint8_t>(value >> 24U));
    out.push_back(static_cast<uint8_t>((value >> 16U) & 0xFFU));
    out.push_back(static_cast<uint8_t>((value >> 8U) & 0xFFU));
    out.push_back(static_cast<uint8_t>(value & 0xFFU));
}

void appendDnsName(std::vector<uint8_t>& out, const std::string& name) {
    if (name.empty() || name == ".") {
        out.push_back(0);
        return;
    }
    std::size_t start = 0;
    while (start < name.size()) {
        const std::size_t dot = name.find('.', start);
        const std::size_t end = (dot == std::string::npos) ? name.size() : dot;
        const std::size_t len = end - start;
        if (len == 0U || len > 63U) {
            out.clear();
            out.push_back(0);
            return;
        }
        out.push_back(static_cast<uint8_t>(len));
        for (std::size_t i = start; i < end; ++i) {
            out.push_back(static_cast<uint8_t>(name[i]));
        }
        if (dot == std::string::npos) {
            break;
        }
        start = dot + 1U;
    }
    out.push_back(0);
}

class LoopbackDnsResponder {
public:
    struct Answer {
        uint16_t type = 1;
        std::string value;
        uint32_t ttl = 60;
        uint16_t priority = 10;
    };

    LoopbackDnsResponder() {
        udp_fd_ = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(udp_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
            socklen_t len = sizeof(addr);
            if (::getsockname(udp_fd_, reinterpret_cast<sockaddr*>(&addr), &len) == 0) {
                port_ = ntohs(addr.sin_port);
            }
        }
        thread_ = std::thread([this]() { run(); });
    }

    ~LoopbackDnsResponder() {
        stopping_.store(true, std::memory_order_release);
        if (udp_fd_ >= 0) {
            (void)::shutdown(udp_fd_, SHUT_RDWR);
            ::close(udp_fd_);
            udp_fd_ = -1;
        }
        if (thread_.joinable()) {
            thread_.join();
        }
    }

    [[nodiscard]] uint16_t port() const noexcept { return port_; }

    void addMx(const std::string& name, const std::string& host, uint16_t prio = 10) {
        std::lock_guard<std::mutex> lock(mu_);
        answers_[core::toLowerAscii(name)].push_back(Answer{15, host, 60, prio});
    }

    void addA(const std::string& name, const std::string& ipv4) {
        std::lock_guard<std::mutex> lock(mu_);
        answers_[core::toLowerAscii(name)].push_back(Answer{1, ipv4, 60, 0});
    }

private:
    static bool parseQName(const std::vector<uint8_t>& pkt, std::size_t& off, std::string& qname) {
        qname.clear();
        for (;;) {
            if (off >= pkt.size()) return false;
            const uint8_t len = pkt[off++];
            if (len == 0U) return true;
            if ((len & 0xC0U) != 0U || len > 63U || off + len > pkt.size()) return false;
            if (!qname.empty()) qname.push_back('.');
            for (uint8_t i = 0; i < len; ++i) {
                qname.push_back(static_cast<char>(std::tolower(pkt[off + i])));
            }
            off += len;
        }
    }

    std::vector<uint8_t> buildResp(const std::vector<uint8_t>& query) {
        if (query.size() < 12U) return {};
        std::size_t off = 12U;
        std::string qname;
        if (!parseQName(query, off, qname) || off + 4U > query.size()) return {};
        const std::size_t qend = off + 4U;
        const uint16_t qtype = readBe16(query.data() + off);

        std::vector<Answer> matched;
        {
            std::lock_guard<std::mutex> lock(mu_);
            if (const auto it = answers_.find(qname); it != answers_.end()) {
                for (const auto& a : it->second) {
                    if (a.type == qtype) matched.push_back(a);
                }
            }
        }

        std::vector<uint8_t> resp;
        resp.insert(resp.end(), query.begin(), query.begin() + 12);
        resp[2] = static_cast<uint8_t>(0x80U | (query[2] & 0x01U));
        resp[3] = static_cast<uint8_t>(0x80U | (matched.empty() ? 3U : 0U));
        resp[6] = 0;
        resp[7] = static_cast<uint8_t>(matched.size());
        resp[8] = 0;
        resp[9] = 0;
        resp[10] = 0;
        resp[11] = 0;
        resp.insert(resp.end(), query.begin() + 12, query.begin() + static_cast<std::ptrdiff_t>(qend));

        for (const auto& a : matched) {
            resp.push_back(0xC0U);
            resp.push_back(0x0CU);
            appendBe16(resp, a.type);
            appendBe16(resp, 1U);
            appendBe32(resp, a.ttl);
            std::vector<uint8_t> rdata;
            if (a.type == 1U) {
                in_addr ip{};
                if (::inet_pton(AF_INET, a.value.c_str(), &ip) == 1) {
                    const auto* bytes = reinterpret_cast<const uint8_t*>(&ip);
                    rdata.insert(rdata.end(), bytes, bytes + 4U);
                }
            } else if (a.type == 15U) {
                appendBe16(rdata, a.priority);
                appendDnsName(rdata, a.value);
            }
            appendBe16(resp, static_cast<uint16_t>(rdata.size()));
            resp.insert(resp.end(), rdata.begin(), rdata.end());
        }
        return resp;
    }

    void run() {
        while (!stopping_.load(std::memory_order_acquire)) {
            uint8_t buf[2048];
            sockaddr_in peer{};
            socklen_t plen = sizeof(peer);
            const ssize_t n = ::recvfrom(
                udp_fd_, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&peer), &plen);
            if (n <= 0) {
                if (errno == EINTR) continue;
                break;
            }
            const auto resp = buildResp(std::vector<uint8_t>(buf, buf + n));
            if (!resp.empty()) {
                (void)::sendto(
                    udp_fd_, resp.data(), resp.size(), 0, reinterpret_cast<const sockaddr*>(&peer), plen);
            }
        }
    }

    int udp_fd_ = -1;
    uint16_t port_ = 0;
    std::atomic<bool> stopping_{false};
    std::thread thread_;
    std::mutex mu_;
    std::unordered_map<std::string, std::vector<Answer>> answers_;
};

// --- Headless Subprocess Helpers (DISPLAY and WAYLAND_DISPLAY explicitly unset) ---

struct SpawnedChild {
    pid_t pid = -1;
    int stdout_fd = -1;
    int stderr_fd = -1;
};

struct ProcessResult {
    int exit_code = -1;
    std::string stdout_text;
    std::string stderr_text;
};

SpawnedChild spawnHeadlessProcess(
    const std::string& binary,
    const std::vector<std::string>& args,
    const std::unordered_map<std::string, std::string>& env_overrides) {
    SpawnedChild child;
    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    if (::pipe2(out_pipe, O_CLOEXEC) != 0 || ::pipe2(err_pipe, O_CLOEXEC) != 0) {
        if (out_pipe[0] >= 0) ::close(out_pipe[0]);
        if (out_pipe[1] >= 0) ::close(out_pipe[1]);
        if (err_pipe[0] >= 0) ::close(err_pipe[0]);
        if (err_pipe[1] >= 0) ::close(err_pipe[1]);
        return child;
    }

    std::vector<std::string> argv_storage;
    argv_storage.push_back(binary);
    for (const auto& a : args) {
        argv_storage.push_back(a);
    }
    std::vector<char*> argv_ptrs;
    argv_ptrs.reserve(argv_storage.size() + 1U);
    for (auto& s : argv_storage) {
        argv_ptrs.push_back(s.data());
    }
    argv_ptrs.push_back(nullptr);

    // Copy current environment while explicitly removing DISPLAY and WAYLAND_DISPLAY.
    std::vector<std::string> env_storage;
    for (char** ep = environ; ep != nullptr && *ep != nullptr; ++ep) {
        const std::string_view entry(*ep);
        const std::size_t eq = entry.find('=');
        const std::string_view key = (eq == std::string_view::npos) ? entry : entry.substr(0, eq);
        if (key == "DISPLAY" || key == "WAYLAND_DISPLAY") {
            continue;
        }
        if (env_overrides.find(std::string(key)) != env_overrides.end()) {
            continue;
        }
        env_storage.emplace_back(entry);
    }
    for (const auto& [k, v] : env_overrides) {
        env_storage.push_back(k + "=" + v);
    }
    std::vector<char*> envp_ptrs;
    envp_ptrs.reserve(env_storage.size() + 1U);
    for (auto& s : env_storage) {
        envp_ptrs.push_back(s.data());
    }
    envp_ptrs.push_back(nullptr);

    posix_spawn_file_actions_t actions{};
    (void)::posix_spawn_file_actions_init(&actions);
    (void)::posix_spawn_file_actions_adddup2(&actions, out_pipe[1], STDOUT_FILENO);
    (void)::posix_spawn_file_actions_adddup2(&actions, err_pipe[1], STDERR_FILENO);
    (void)::posix_spawn_file_actions_addclose(&actions, out_pipe[0]);
    (void)::posix_spawn_file_actions_addclose(&actions, out_pipe[1]);
    (void)::posix_spawn_file_actions_addclose(&actions, err_pipe[0]);
    (void)::posix_spawn_file_actions_addclose(&actions, err_pipe[1]);

    pid_t pid = -1;
    const int rc = ::posix_spawn(
        &pid, binary.c_str(), &actions, nullptr, argv_ptrs.data(), envp_ptrs.data());
    (void)::posix_spawn_file_actions_destroy(&actions);
    ::close(out_pipe[1]);
    ::close(err_pipe[1]);

    if (rc != 0) {
        ::close(out_pipe[0]);
        ::close(err_pipe[0]);
        return child;
    }

    child.pid = pid;
    child.stdout_fd = out_pipe[0];
    child.stderr_fd = err_pipe[0];
    return child;
}

ProcessResult waitHeadlessProcess(SpawnedChild child) {
    ProcessResult res;
    if (child.pid < 0) {
        return res;
    }

    auto setNb = [](int fd) {
        const int fl = ::fcntl(fd, F_GETFL, 0);
        if (fl >= 0) (void)::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    };
    setNb(child.stdout_fd);
    setNb(child.stderr_fd);

    bool out_open = (child.stdout_fd >= 0);
    bool err_open = (child.stderr_fd >= 0);
    char buf[4096];

    while (out_open || err_open) {
        struct pollfd pfds[2]{};
        nfds_t nfds = 0;
        int out_idx = -1;
        int err_idx = -1;
        if (out_open) {
            out_idx = static_cast<int>(nfds);
            pfds[nfds].fd = child.stdout_fd;
            pfds[nfds].events = POLLIN;
            ++nfds;
        }
        if (err_open) {
            err_idx = static_cast<int>(nfds);
            pfds[nfds].fd = child.stderr_fd;
            pfds[nfds].events = POLLIN;
            ++nfds;
        }
        const int prc = ::poll(pfds, nfds, 100);
        if (prc < 0 && errno == EINTR) {
            continue;
        }
        if (out_idx >= 0 && (pfds[out_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            for (;;) {
                const ssize_t n = ::read(child.stdout_fd, buf, sizeof(buf));
                if (n > 0) {
                    res.stdout_text.append(buf, static_cast<std::size_t>(n));
                } else if (n == 0) {
                    ::close(child.stdout_fd);
                    child.stdout_fd = -1;
                    out_open = false;
                    break;
                } else if (errno == EINTR) {
                    continue;
                } else {
                    break;
                }
            }
        }
        if (err_idx >= 0 && (pfds[err_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            for (;;) {
                const ssize_t n = ::read(child.stderr_fd, buf, sizeof(buf));
                if (n > 0) {
                    res.stderr_text.append(buf, static_cast<std::size_t>(n));
                } else if (n == 0) {
                    ::close(child.stderr_fd);
                    child.stderr_fd = -1;
                    err_open = false;
                    break;
                } else if (errno == EINTR) {
                    continue;
                } else {
                    break;
                }
            }
        }
    }

    int status = 0;
    while (::waitpid(child.pid, &status, 0) < 0 && errno == EINTR) {}
    if (WIFEXITED(status)) {
        res.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        res.exit_code = 128 + WTERMSIG(status);
    }
    return res;
}

ProcessResult runHeadlessProcess(
    const std::string& binary,
    const std::vector<std::string>& args,
    const std::unordered_map<std::string, std::string>& env_overrides) {
    return waitHeadlessProcess(spawnHeadlessProcess(binary, args, env_overrides));
}

// --- OpenSSL Runtime RSA-2048 DKIM Signing Helper ---

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept {
        if (p != nullptr) EVP_PKEY_free(p);
    }
};
using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;

struct EvpPkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* c) const noexcept {
        if (c != nullptr) EVP_PKEY_CTX_free(c);
    }
};
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;

struct EvpMdCtxDeleter {
    void operator()(EVP_MD_CTX* c) const noexcept {
        if (c != nullptr) EVP_MD_CTX_free(c);
    }
};
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;

struct RsaKeyBundle {
    EvpPkeyPtr pkey;
    std::string dns_txt;
};

RsaKeyBundle generateRsa2048Key() {
    RsaKeyBundle bundle;
    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
    CHECK(ctx != nullptr);
    CHECK(EVP_PKEY_keygen_init(ctx.get()) == 1);
    CHECK(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), 2048) == 1);
    EVP_PKEY* raw = nullptr;
    CHECK(EVP_PKEY_keygen(ctx.get(), &raw) == 1);
    bundle.pkey.reset(raw);

    const int der_len = i2d_PUBKEY(bundle.pkey.get(), nullptr);
    CHECK(der_len > 0);
    std::vector<uint8_t> der(static_cast<std::size_t>(der_len));
    unsigned char* out_ptr = der.data();
    CHECK(i2d_PUBKEY(bundle.pkey.get(), &out_ptr) == der_len);
    bundle.dns_txt = "v=DKIM1; k=rsa; p=" + core::base64Encode(der);
    return bundle;
}

std::string signMessageRsaSha256Relaxed(
    const std::string& raw_email,
    EVP_PKEY* pkey,
    const std::string& domain_d,
    const std::string& selector_s,
    const std::string& h_tag) {
    const std::size_t sep = raw_email.find("\r\n\r\n");
    CHECK(sep != std::string::npos);
    const std::string raw_body = raw_email.substr(sep + 4U);
    const std::string canon_body = forensics::canonicalizeBodyRelaxed(raw_body);
    const auto bh = core::sha256Bytes(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(canon_body.data()), canon_body.size()));
    const std::string bh_b64 = core::base64Encode(bh);

    const std::string dkim_prefix =
        "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=" + domain_d +
        "; s=" + selector_s + "; h=" + h_tag + "; bh=" + bh_b64 + "; b=";

    parser::MimeParser mp;
    parser::ParseOptions popts;
    popts.extract_urls = false;
    popts.run_esp_saas_rules = false;
    popts.compute_hashes = false;
    const auto parsed = mp.parse(raw_email, popts);

    std::unordered_map<std::string, std::vector<std::size_t>> by_name;
    for (std::size_t i = 0; i < parsed.headers.size(); ++i) {
        by_name[parsed.headers[i].name_lower].push_back(i);
    }

    std::string signing_input;
    std::size_t pos = 0;
    while (pos <= h_tag.size()) {
        const std::size_t col = h_tag.find(':', pos);
        const std::string name = core::toLowerAscii(
            col == std::string::npos ? h_tag.substr(pos) : h_tag.substr(pos, col - pos));
        auto it = by_name.find(name);
        if (it != by_name.end() && !it->second.empty()) {
            const std::size_t idx = it->second.back();
            it->second.pop_back();
            const auto& hs = parsed.headers[idx];
            const std::string_view raw_hdr =
                std::string_view(raw_email).substr(hs.raw_span.offset, hs.raw_span.length);
            signing_input += forensics::canonicalizeHeaderRelaxed(raw_hdr, true);
        }
        if (col == std::string::npos) break;
        pos = col + 1U;
    }
    signing_input += forensics::canonicalizeHeaderRelaxed(dkim_prefix, false);

    EvpMdCtxPtr mctx(EVP_MD_CTX_new());
    CHECK(mctx != nullptr);
    CHECK(EVP_DigestSignInit(mctx.get(), nullptr, EVP_sha256(), nullptr, pkey) == 1);
    std::size_t sig_len = 0;
    CHECK(EVP_DigestSign(
              mctx.get(), nullptr, &sig_len,
              reinterpret_cast<const unsigned char*>(signing_input.data()),
              signing_input.size()) == 1);
    std::vector<uint8_t> sig(sig_len);
    CHECK(EVP_DigestSign(
              mctx.get(), sig.data(), &sig_len,
              reinterpret_cast<const unsigned char*>(signing_input.data()),
              signing_input.size()) == 1);
    sig.resize(sig_len);

    return dkim_prefix + core::base64Encode(sig) + "\r\n" + raw_email;
}

// --- Test (a): Headless CLI & GUI Binaries with DISPLAY & WAYLAND_DISPLAY Unset ---
void testHeadlessBothBinariesAnalyze() {
    std::cout << "[RUN] testHeadlessBothBinariesAnalyze\n";

    LoopbackDnsResponder dns;
    CHECK(dns.port() > 0);
    dns.addMx("example-operator.test", "mail.example-operator.test", 10);
    dns.addA("mail.example-operator.test", "192.0.2.50");

    const std::string recent_date = dispatch::formatRfc5322UtcDate(nowUnixUtc() - 120);
    const std::string fixture_eml =
        "Received: from mailer.spam-net.test ([198.51.100.42])\r\n"
        " by mx.example.org with ESMTPS id Q991122;\r\n"
        " " + recent_date + "\r\n"
        "From: offers@spam-net.test\r\n"
        "To: victim@example.org\r\n"
        "Subject: Unsolicited Spam Fixture\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <fixture-a@spam-net.test>\r\n"
        "\r\n"
        "Visit https://landing.spam-net.test/promo now!\r\n";

    const std::vector<std::pair<std::string, std::string>> binaries = {
        {"spamkiller-cli", SPAMKILLER_CLI_BIN},
        {"spamkiller", SPAMKILLER_GUI_BIN},
    };

    for (const auto& [label, bin_path] : binaries) {
        TempDir tmp("headless_" + label);
        const auto data_dir = tmp.path / "data";
        const auto fix_dir = tmp.path / "fixtures";
        const auto arf_dir = tmp.path / "arf_out";

        // Pre-seed DirectIngress mailhost so trust-boundary walk resolves 198.51.100.42 as Class A.
        {
            store::Store st;
            CHECK(st.open(data_dir));
            core::MailhostRecord mh;
            mh.kind = core::MailhostKind::DirectIngress;
            mh.label = "Test MX";
            mh.trusted_domains = {"mx.example.org"};
            mh.authserv_ids = {"mx.example.org"};
            mh.calibrated_at = nowUnixUtc();
            CHECK(st.insertMailhost(mh).has_value());
            st.close();
        }

        writeFileText(fix_dir / "spam_sample.eml", fixture_eml);

        std::unordered_map<std::string, std::string> env = {
            {"SPAMKILLER_WHODIS_ENGINE", SPAMKILLER_MOCK_WHODIS},
            {"SPAMKILLER_DNS_SERVERS", "127.0.0.1:" + std::to_string(dns.port())},
            {"MOCK_WHODIS_RUN_DELAY", "0.002"},
        };

        const auto res = runHeadlessProcess(
            bin_path,
            {"--data-dir", data_dir.string(),
             "--analyze", fix_dir.string(),
             "--dry-run",
             "--json",
             "--arf-out", arf_dir.string()},
            env);

        CHECK(res.exit_code == 0);
        if (res.exit_code != 0) {
            std::cerr << "  [" << label << "] stderr: " << res.stderr_text << "\n";
        }

        const auto parsed = JsonValue::parse(res.stdout_text);
        CHECK(parsed.has_value());
        if (parsed.has_value()) {
            const auto* root = parsed->getIf<JsonValue::Object>();
            CHECK(root != nullptr);
            if (root != nullptr) {
                const auto ok_it = root->find("ok");
                CHECK(ok_it != root->end() && ok_it->second.getIf<bool>() != nullptr && *ok_it->second.getIf<bool>());
                const auto arf_it = root->find("arf_written");
                CHECK(arf_it != root->end() && arf_it->second.getIf<int64_t>() != nullptr &&
                      *arf_it->second.getIf<int64_t>() >= 1);

                const auto msgs_it = root->find("messages");
                CHECK(msgs_it != root->end());
                if (msgs_it != root->end()) {
                    const auto* msgs = msgs_it->second.getIf<JsonValue::Array>();
                    CHECK(msgs != nullptr && msgs->size() == 1U);
                    if (msgs != nullptr && !msgs->empty()) {
                        const auto* mo = (*msgs)[0].getIf<JsonValue::Object>();
                        CHECK(mo != nullptr);
                        if (mo != nullptr) {
                            const auto ip_it = mo->find("injection_ip");
                            CHECK(ip_it != mo->end() && ip_it->second.getIf<std::string>() != nullptr &&
                                  *ip_it->second.getIf<std::string>() == "198.51.100.42");
                            const auto t_it = mo->find("targets");
                            CHECK(t_it != mo->end() && t_it->second.getIf<JsonValue::Array>() != nullptr &&
                                  !t_it->second.getIf<JsonValue::Array>()->empty());
                        }
                    }
                }
            }
        }

        // Verify .eml ARF draft written to arf_out directory
        std::size_t eml_files = 0;
        bool saw_arf_marker = false;
        std::error_code ec;
        for (const auto& ent : std::filesystem::directory_iterator(arf_dir, ec)) {
            if (ent.is_regular_file(ec) && ent.path().extension() == ".eml") {
                ++eml_files;
                const std::string body = readFileText(ent.path());
                if (body.find("report-type=feedback-report") != std::string::npos &&
                    body.find("Source-IP: 198.51.100.42") != std::string::npos) {
                    saw_arf_marker = true;
                }
            }
        }
        CHECK(eml_files >= 1U);
        CHECK(saw_arf_marker);
    }
}

// --- Test (b): End-to-End DKIM Crypto Verification on Extracted Part 3 of DKIM-Safe ARF ---
void testEndToEndDkimSafeArfCryptoVerification() {
    std::cout << "[RUN] testEndToEndDkimSafeArfCryptoVerification\n";

    TempDir tmp("dkim_arf");
    const auto rsa = generateRsa2048Key();
    const int64_t now_ts = nowUnixUtc();
    const std::string recent_date = dispatch::formatRfc5322UtcDate(now_ts - 60);

    const std::string unsigned_body_and_headers =
        "Delivered-To: alice.victim@example.org\r\n"
        "X-Original-To: alice.victim@example.org\r\n"
        "Received: from mta.mailer-spam.test ([198.51.100.55])\r\n"
        " by mx.example.org with ESMTPS id QDKIM55 for <alice.victim@example.org>;\r\n"
        " " + recent_date + "\r\n"
        "To: alice.victim@example.org\r\n"
        "From: promo@mailer-spam.test\r\n"
        "Subject: Signed Spam Offer\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <dkim-e2e-1@mailer-spam.test>\r\n"
        "\r\n"
        "Hello, this body is signed with RSA-2048 DKIM and must stay byte-exact.\r\n";

    const std::string signed_eml = signMessageRsaSha256Relaxed(
        unsigned_body_and_headers,
        rsa.pkey.get(),
        "mailer-spam.test",
        "sel2048",
        "from:subject:date:message-id");

    test::MockDnsResolver mock_dns;
    mock_dns.addTxt("sel2048._domainkey.mailer-spam.test", rsa.dns_txt);
    mock_dns.addMx("example-operator.test", "mail.example-operator.test", 10);
    mock_dns.addA("mail.example-operator.test", "192.0.2.50");

    cli::EngineOptions opts;
    opts.data_dir = tmp.path / "data";
    opts.dns_override = &mock_dns;
    opts.whodis_engine_path = SPAMKILLER_MOCK_WHODIS;
    opts.evaluation_time_override = now_ts;

    cli::EngineFacade engine(opts);
    CHECK(engine.initialize());

    core::MailhostRecord mh;
    mh.kind = core::MailhostKind::DirectIngress;
    mh.label = "Example MX";
    mh.trusted_domains = {"mx.example.org"};
    mh.authserv_ids = {"mx.example.org"};
    mh.calibrated_at = now_ts;
    CHECK(engine.addMailhost(mh).has_value());

    core::UserIdentityRecord uid;
    uid.email_lower = "alice.victim@example.org";
    uid.display_name = "Alice Victim";
    CHECK(engine.addUserIdentity(uid).has_value());

    engine.ingestRawBytes(signed_eml, core::IngestSource::Cli);
    CHECK(engine.waitUntilIdle(15s));

    const auto rows = engine.listRowSummaries();
    CHECK(rows.size() == 1U);
    if (!rows.empty()) {
        CHECK(rows[0].has_dkim_pass);
        const auto detail = engine.getMessageDetail(rows[0].msg_id);
        CHECK(detail.has_value());
        if (detail.has_value()) {
            CHECK(detail->auth.dkim_verdict == core::AuthVerdict::Pass);
            int64_t origin_target_id = 0;
            for (const auto& t : detail->targets) {
                if (t.role == core::TargetRole::OriginNetwork &&
                    (t.decision_state == core::DecisionState::Draft ||
                     t.decision_state == core::DecisionState::Approved)) {
                    origin_target_id = t.id;
                    break;
                }
            }
            CHECK(origin_target_id > 0);

            const auto arf = engine.buildArfForTarget(origin_target_id, core::MungeMode::DkimSafe);
            CHECK(arf.ok);
            CHECK(arf.effective_munge_mode == core::MungeMode::DkimSafe);
            CHECK(arf.part3_content_type == "message/rfc822");
            CHECK(arf.rfc5322_message.find("alice.victim") == std::string::npos);

            // Extract Part 3 directly from the serialized RFC 5965 multipart/report message!
            const std::string part3_marker = "Content-Type: message/rfc822";
            const std::size_t p3_hdr = arf.rfc5322_message.find(part3_marker);
            CHECK(p3_hdr != std::string::npos);
            if (p3_hdr != std::string::npos) {
                const std::size_t p3_body_start = arf.rfc5322_message.find("\r\n\r\n", p3_hdr);
                CHECK(p3_body_start != std::string::npos);
                const std::string closing_delim = "\r\n--" + arf.boundary + "--";
                const std::size_t p3_body_end = arf.rfc5322_message.find(closing_delim, p3_body_start + 4U);
                CHECK(p3_body_end != std::string::npos);

                if (p3_body_start != std::string::npos && p3_body_end != std::string::npos) {
                    const std::string extracted_part3 =
                        arf.rfc5322_message.substr(p3_body_start + 4U, p3_body_end - (p3_body_start + 4U));

                    // Run real Parse -> Prehash -> Async Key Fetch -> OpenSSL EVP Crypto Verify on Part 3!
                    parser::MimeParser mp;
                    const auto p3_parsed = mp.parse(extracted_part3);
                    const auto p3_pre = forensics::prehashDkimAndArc(
                        extracted_part3, p3_parsed, core::OpSecMode::Passive, &engine.psl());
                    CHECK(!p3_pre.dkim_sigs.empty());

                    forensics::DkimKeyMap p3_keys;
                    forensics::fetchDkimArcKeysAsync(
                        p3_pre,
                        core::OpSecMode::Passive,
                        mock_dns,
                        [&p3_keys](forensics::DkimKeyMap km) { p3_keys = std::move(km); });

                    const auto p3_verify = forensics::verifyDkimAndArcCrypto(
                        p3_pre, p3_keys, now_ts - 60, {mh});
                    CHECK(p3_verify.dkim_verdict == core::AuthVerdict::Pass);
                }
            }
        }
    }

    engine.shutdown();
}

// --- Test (c): --calibrate-mailhosts Persists DirectIngress Mailhost in state.db ---
void testCalibrateMailhostsCli() {
    std::cout << "[RUN] testCalibrateMailhostsCli\n";

    TempDir tmp("calibrate");
    const auto data_dir = tmp.path / "data";
    const auto good_dir = tmp.path / "good_mail";
    const std::string recent_date = dispatch::formatRfc5322UtcDate(nowUnixUtc() - 300);

    for (int i = 0; i < 6; ++i) {
        const std::string sample =
            "Received: from sender" + std::to_string(i) + ".remote.example ([198.51.100." +
            std::to_string(10 + i) + "])\r\n"
            " by mx.calibrated.example with ESMTPS id QCAL" + std::to_string(i) + ";\r\n"
            " " + recent_date + "\r\n"
            "Authentication-Results: mx.calibrated.example; dkim=pass header.d=remote.example\r\n"
            "From: colleague" + std::to_string(i) + "@remote.example\r\n"
            "To: user@calibrated.example\r\n"
            "Subject: Legitimate Mail " + std::to_string(i) + "\r\n"
            "Date: " + recent_date + "\r\n"
            "\r\n"
            "Normal legitimate conversation body.\r\n";
        writeFileText(good_dir / ("good_" + std::to_string(i) + ".eml"), sample);
    }

    const auto res = runHeadlessProcess(
        SPAMKILLER_CLI_BIN,
        {"--data-dir", data_dir.string(),
         "--calibrate-mailhosts", good_dir.string(),
         "--json"},
        {});

    CHECK(res.exit_code == 0);
    const auto parsed = JsonValue::parse(res.stdout_text);
    CHECK(parsed.has_value());
    if (parsed.has_value()) {
        const auto* root = parsed->getIf<JsonValue::Object>();
        CHECK(root != nullptr);
        if (root != nullptr) {
            const auto cal_it = root->find("calibration");
            CHECK(cal_it != root->end());
            if (cal_it != root->end()) {
                const auto* cal = cal_it->second.getIf<JsonValue::Object>();
                CHECK(cal != nullptr);
                if (cal != nullptr) {
                    const auto ok_it = cal->find("ok");
                    CHECK(ok_it != cal->end() && ok_it->second.getIf<bool>() != nullptr &&
                          *ok_it->second.getIf<bool>());
                }
            }
        }
    }

    store::Store st;
    CHECK(st.open(data_dir));
    const auto mhs = st.listMailhosts();
    CHECK(mhs.size() == 1U);
    if (!mhs.empty()) {
        CHECK(mhs[0].kind == core::MailhostKind::DirectIngress);
        CHECK(!mhs[0].trusted_domains.empty());
        CHECK(std::find(mhs[0].authserv_ids.begin(), mhs[0].authserv_ids.end(),
                        "mx.calibrated.example") != mhs[0].authserv_ids.end());
    }
    st.close();
}

// --- Test (d): Concurrent 2-Process Dispatch Race -> Exactly 1 SMTP Delivery ---
void testConcurrentTwoProcessDispatchRace() {
    std::cout << "[RUN] testConcurrentTwoProcessDispatchRace\n";

    TempDir tmp("dispatch_race");
    const auto data_dir = tmp.path / "data";
    const auto ca_path = tmp.path / "ca.pem";

    const auto cert = test::generateSelfSignedCert("localhost", "DNS:localhost,IP:127.0.0.1", 42);
    writeFileText(ca_path, cert.cert_pem);

    test::LoopbackSmtpConfig scfg;
    scfg.tls_mode = core::TlsMode::StartTls;
    scfg.cert = cert;
    scfg.expected_username = "reporter@test.local";
    scfg.expected_password = "race-secret-password-99";
    scfg.data_replies = {"__DELAY_MS:120__"};
    test::LoopbackSmtpServer smtp_server(scfg);
    CHECK(smtp_server.port() > 0);

    int64_t smtp_profile_id = 0;
    int64_t target_id = 0;

    // Pre-seed state.db, BlobStore, and vault.key with 1 Approved target + SMTP profile.
    {
        store::Store st;
        CHECK(st.open(data_dir));

        store::BlobStore blobs(data_dir / "blobs");
        CHECK(blobs.init());

        core::SecretVault vault;
        CHECK(vault.unlockWithKeyfile(data_dir / "vault.key", true));

        core::ProfileRecord prof;
        prof.kind = core::ProfileKind::Smtp;
        prof.label = "Loopback Race SMTP";
        prof.host = "127.0.0.1";
        prof.port = smtp_server.port();
        prof.tls_mode = core::TlsMode::StartTls;
        prof.username = "reporter@test.local";
        prof.rate_preset = "high_volume";
        prof.canary_verified_at = nowUnixUtc();

        const auto pid = st.insertProfile(prof);
        CHECK(pid.has_value());
        smtp_profile_id = *pid;

        const auto enc = vault.encrypt(
            smtp_profile_id, cli::EngineFacade::kVaultPasswordField, "race-secret-password-99");
        CHECK(enc.has_value());
        prof.id = smtp_profile_id;
        prof.secret_ref = *enc;
        CHECK(st.updateProfile(prof));

        const std::string raw_eml =
            "From: spammer@evil.test\r\n"
            "To: victim@example.org\r\n"
            "Subject: Race Target Spam\r\n"
            "\r\n"
            "Spam body for concurrent dispatch race test.\r\n";
        const auto blob_sha = blobs.put(raw_eml);
        CHECK(blob_sha.has_value());

        core::MessageRecord msg;
        msg.sha256 = *blob_sha;
        msg.blob_sha256 = *blob_sha;
        msg.ingest_source = core::IngestSource::Cli;
        msg.ingest_origin_trust = core::IngestOriginTrust::UserConfirmed;
        msg.state = core::MessageState::Approved;
        msg.cluster_id = "cmp-race-001";
        msg.arrived_at = nowUnixUtc() - 60;
        msg.subject_utf8 = "Race Target Spam";
        msg.injection_ip = "198.51.100.77";
        const auto mid = st.insertMessage(msg);
        CHECK(mid.has_value());

        core::TargetRecord target;
        target.msg_id = *mid;
        target.cluster_id = "cmp-race-001";
        target.role = core::TargetRole::OriginNetwork;
        target.operator_name = "Example Operator";
        target.abuse_contact = "abuse@example-operator.test";
        target.contact_kind = core::ContactKind::EmailArf;
        target.evidence_class = core::EvidenceClass::ClassA_TrustedIngress;
        target.confidence = 0.98;
        target.eligibility_flags = 0x3FFULL;
        target.decision_state = core::DecisionState::Approved;
        target.frozen_evidence_sha256 = core::sha256Hex("race-evidence-1");
        const auto tid = st.insertTarget(target);
        CHECK(tid.has_value());
        target_id = *tid;

        vault.lock();
        st.close();
    }

    const std::vector<std::string> send_args = {
        "--data-dir", data_dir.string(),
        "--send",
        "--smtp-profile", std::to_string(smtp_profile_id),
        "--smtp-ca-file", ca_path.string(),
        "--smtp-verify-host", "localhost",
        "--json",
    };

    // Launch TWO concurrent spamkiller-cli --send processes simultaneously!
    SpawnedChild p1 = spawnHeadlessProcess(SPAMKILLER_CLI_BIN, send_args, {});
    SpawnedChild p2 = spawnHeadlessProcess(SPAMKILLER_CLI_BIN, send_args, {});
    CHECK(p1.pid > 0);
    CHECK(p2.pid > 0);

    const auto r1 = waitHeadlessProcess(p1);
    const auto r2 = waitHeadlessProcess(p2);

    CHECK(r1.exit_code == 0);
    CHECK(r2.exit_code == 0);
    if (r1.exit_code != 0) std::cerr << "  p1 stderr: " << r1.stderr_text << "\n";
    if (r2.exit_code != 0) std::cerr << "  p2 stderr: " << r2.stderr_text << "\n";
    CHECK(JsonValue::parse(r1.stdout_text).has_value());
    CHECK(JsonValue::parse(r2.stdout_text).has_value());

    // Exactly ONE SMTP delivery must have occurred across both racing processes!
    const auto delivered = smtp_server.receivedMessages();
    CHECK(delivered.size() == 1U);

    store::Store st;
    CHECK(st.open(data_dir));
    const auto final_target = st.getTargetById(target_id);
    CHECK(final_target.has_value() && final_target->decision_state == core::DecisionState::Accepted);
    const auto outbox = st.listOutboxForTarget(target_id);
    CHECK(outbox.size() == 1U && outbox[0].state == core::DecisionState::Accepted);
    st.close();
}

// --- Test (e): Digest coalescing, missing-blob fail-closed, multi-profile identity & restart state ---
void testDispatchDigestMissingBlobMultiProfileAndRestart() {
    std::cout << "[RUN] testDispatchDigestMissingBlobMultiProfileAndRestart\n";

    TempDir tmp("digest_restart");
    const auto data_dir = tmp.path / "data";

    const auto cert = test::generateSelfSignedCert("localhost", "DNS:localhost,IP:127.0.0.1", 43);
    test::LoopbackSmtpConfig scfg;
    scfg.tls_mode = core::TlsMode::StartTls;
    scfg.cert = cert;
    scfg.expected_username = "second-reporter@test.local";
    scfg.expected_password = "digest-secret-password-42";
    test::LoopbackSmtpServer smtp_server(scfg);
    CHECK(smtp_server.port() > 0);

    int64_t profile1_id = 0;
    int64_t profile2_id = 0;
    std::vector<int64_t> msg_ids;
    std::vector<int64_t> target_ids;

    {
        store::Store st;
        CHECK(st.open(data_dir));
        store::BlobStore blobs(data_dir / "blobs");
        CHECK(blobs.init());
        core::SecretVault vault;
        CHECK(vault.unlockWithKeyfile(data_dir / "vault.key", true));

        core::ProfileRecord prof1;
        prof1.kind = core::ProfileKind::Smtp;
        prof1.label = "First SMTP identity";
        prof1.host = "127.0.0.1";
        prof1.port = smtp_server.port();
        prof1.tls_mode = core::TlsMode::StartTls;
        prof1.username = "first-reporter@test.local";
        prof1.rate_preset = "high_volume";
        const auto p1 = st.insertProfile(prof1);
        CHECK(p1.has_value());
        if (p1.has_value()) profile1_id = *p1;

        core::ProfileRecord prof2 = prof1;
        prof2.id = 0;
        prof2.label = "Second SMTP identity";
        prof2.username = "second-reporter@test.local";
        const auto p2 = st.insertProfile(prof2);
        CHECK(p2.has_value());
        if (p2.has_value()) profile2_id = *p2;

        const auto enc = vault.encrypt(
            profile2_id, cli::EngineFacade::kVaultPasswordField, "digest-secret-password-42");
        CHECK(enc.has_value());
        prof2.id = profile2_id;
        prof2.secret_ref = enc.value_or("");
        CHECK(st.updateProfile(prof2));

        for (int i = 0; i < 4; ++i) {
            const std::string raw =
                "From: spammer" + std::to_string(i) + "@evil.test\r\n"
                "To: victim@example.org\r\n"
                "Subject: Digest Campaign Spam " + std::to_string(i) + "\r\n"
                "\r\n"
                "Digest campaign body " + std::to_string(i) + ".\r\n";
            const auto blob_sha = blobs.put(raw);
            CHECK(blob_sha.has_value());

            core::MessageRecord msg;
            msg.sha256 = core::sha256Hex(raw);
            msg.blob_sha256 = blob_sha.value_or("");
            msg.ingest_source = core::IngestSource::Cli;
            msg.ingest_origin_trust = core::IngestOriginTrust::UserConfirmed;
            msg.state = core::MessageState::Approved;
            msg.cluster_id = "cmp-digest-001";
            msg.arrived_at = nowUnixUtc() - 120 + i;
            msg.subject_utf8 = "Digest Campaign Spam " + std::to_string(i);
            msg.injection_ip = "198.51.100." + std::to_string(90 + i);
            const auto mid = st.insertMessage(msg);
            CHECK(mid.has_value());

            core::TargetRecord target;
            target.msg_id = mid.value_or(0);
            target.cluster_id = "cmp-digest-001";
            target.role = core::TargetRole::OriginNetwork;
            target.operator_name = "Example Operator";
            target.abuse_contact = "abuse@example-operator.test";
            target.contact_kind = core::ContactKind::EmailArf;
            target.evidence_class = core::EvidenceClass::ClassA_TrustedIngress;
            target.confidence = 0.98;
            target.eligibility_flags = 0x3FFULL;
            target.decision_state = core::DecisionState::Approved;
            target.frozen_evidence_sha256 = core::sha256Hex("digest-evidence-" + std::to_string(i));
            const auto tid = st.insertTarget(target);
            CHECK(tid.has_value());
            if (mid.has_value()) msg_ids.push_back(*mid);
            if (tid.has_value()) target_ids.push_back(*tid);
        }

        vault.lock();
        st.close();
    }

    CHECK(profile1_id > 0);
    CHECK(profile2_id > 0);
    CHECK(msg_ids.size() == 4U);
    CHECK(target_ids.size() == 4U);

    cli::EngineOptions opts;
    opts.data_dir = data_dir;
    opts.auto_start_whodis = false;
    dispatch::TlsClientConfig tls_cfg;
    tls_cfg.ca_pem = cert.cert_pem;
    tls_cfg.use_default_verify_paths = false;
    tls_cfg.verify_hostname = "localhost";
    opts.smtp_tls_override = tls_cfg;

    cli::EngineFacade engine(opts);
    CHECK(engine.initialize());

    std::vector<cli::DispatchItemResult> results;
    std::string send_err;
    CHECK(engine.sendApprovedBatchSync(profile2_id, false, &results, &send_err));
    if (!send_err.empty()) {
        std::cerr << "  send error: " << send_err << "\n";
    }
    CHECK(results.size() == 4U);

    const auto delivered = smtp_server.receivedMessages();
    CHECK(delivered.size() == 4U);
    for (const auto& msg : delivered) {
        CHECK(msg.mail_from.find("second-reporter@test.local") != std::string::npos);
        CHECK(msg.raw_data.find("From: second-reporter@test.local") != std::string::npos);
    }

    std::string digest_arf_message_id;
    std::size_t individual_outbox_count = 0;
    std::size_t digest_outbox_count = 0;
    for (const int64_t tid : target_ids) {
        const auto target = engine.store().getTargetById(tid);
        CHECK(target.has_value() && target->decision_state == core::DecisionState::Accepted);
        const auto rows = engine.store().listOutboxForTarget(tid);
        for (const auto& row : rows) {
            if (row.dedup_key.rfind("digest:", 0) == 0U) {
                ++digest_outbox_count;
                digest_arf_message_id = row.arf_message_id;
            } else if (row.dedup_key.rfind("target:", 0) == 0U) {
                ++individual_outbox_count;
            }
        }
    }
    CHECK(individual_outbox_count == 3U);
    CHECK(digest_outbox_count == 1U);
    CHECK(!digest_arf_message_id.empty());

    bool found_digest_delivery = false;
    for (const auto& msg : delivered) {
        if (msg.raw_data.find(digest_arf_message_id) == std::string::npos) {
            continue;
        }
        found_digest_delivery = true;
        CHECK(msg.raw_data.find("Incidents:") != std::string::npos);
        std::size_t part3_count = 0;
        std::size_t pos = 0;
        while ((pos = msg.raw_data.find("Content-Type: message/rfc822", pos)) != std::string::npos) {
            ++part3_count;
            pos += 1U;
        }
        CHECK(part3_count == 1U);
    }
    CHECK(found_digest_delivery);

    // Missing original blobs must fail closed: no synthetic placeholder report is built or sent.
    int64_t missing_target_id = 0;
    {
        core::MessageRecord missing_msg;
        missing_msg.sha256 = core::sha256Hex("missing-blob-message");
        missing_msg.blob_sha256 = missing_msg.sha256;
        missing_msg.ingest_source = core::IngestSource::Cli;
        missing_msg.ingest_origin_trust = core::IngestOriginTrust::UserConfirmed;
        missing_msg.state = core::MessageState::Approved;
        missing_msg.cluster_id = "cmp-missing-blob";
        missing_msg.arrived_at = nowUnixUtc() - 30;
        missing_msg.subject_utf8 = "Missing Blob Spam";
        missing_msg.injection_ip = "198.51.100.190";
        const auto mid = engine.store().insertMessage(missing_msg);
        CHECK(mid.has_value());

        core::TargetRecord target;
        target.msg_id = mid.value_or(0);
        target.cluster_id = "cmp-missing-blob";
        target.role = core::TargetRole::OriginNetwork;
        target.operator_name = "Missing Blob Operator";
        target.abuse_contact = "missing-abuse@example-operator.test";
        target.contact_kind = core::ContactKind::EmailArf;
        target.evidence_class = core::EvidenceClass::ClassA_TrustedIngress;
        target.confidence = 0.98;
        target.decision_state = core::DecisionState::Approved;
        target.frozen_evidence_sha256 = core::sha256Hex("missing-blob-evidence");
        const auto tid = engine.store().insertTarget(target);
        CHECK(tid.has_value());
        missing_target_id = tid.value_or(0);
    }

    const auto missing_arf = engine.buildArfForTarget(
        missing_target_id, std::nullopt, true, false, profile2_id);
    CHECK(!missing_arf.ok);
    CHECK(missing_arf.error == "original raw message blob unavailable");

    const std::size_t deliveries_before_missing = smtp_server.receivedMessages().size();
    std::vector<cli::DispatchItemResult> missing_results;
    std::string missing_send_err;
    CHECK(engine.sendApprovedBatchSync(profile2_id, false, &missing_results, &missing_send_err));
    CHECK(smtp_server.receivedMessages().size() == deliveries_before_missing);
    CHECK(missing_results.size() == 1U);
    if (!missing_results.empty()) {
        CHECK(missing_results[0].smtp_result.error_detail.find("original raw message blob unavailable") != std::string::npos);
    }

    engine.shutdown();

    // A fresh EngineFacade on the same data_dir must reload persisted MessageState::Reported rows.
    cli::EngineFacade reopened(opts);
    CHECK(reopened.initialize());
    const auto rows = reopened.listRowSummaries();
    for (const int64_t msg_id : msg_ids) {
        const auto it = std::find_if(rows.begin(), rows.end(), [msg_id](const core::RowSummary& row) {
            return row.msg_id == msg_id;
        });
        CHECK(it != rows.end());
        if (it != rows.end()) {
            CHECK(it->state == core::MessageState::Reported);
        }
    }
    reopened.shutdown();
}

// --- Test (e): DirectoryWatcher Debounce, O_NOFOLLOW Symlink Trap, Collision & IN_Q_OVERFLOW ---
void testDirectoryWatcherHardening() {
    std::cout << "[RUN] testDirectoryWatcherHardening\n";

    net::NetReactor reactor;
    CHECK(reactor.start());

    // Subtests 1-3: 250 ms stability debounce, symlink trap rejection, processed/ collision suffixing
    {
        TempDir tmp("watcher");
        const auto watch_dir = tmp.path / "watch";
        const auto outside_file = tmp.path / "secret_outside.eml";
        std::filesystem::create_directories(watch_dir);
        writeFileText(outside_file, "Subject: Secret Outside\r\n\r\nMust never be read via symlink!\r\n");

        std::mutex mu;
        struct Ingested {
            std::filesystem::path path;
            std::string bytes;
            std::string orig_name;
        };
        std::vector<Ingested> ingested;

        cli::DirectoryWatcherOptions wopts;
        wopts.watch_dir = watch_dir;
        wopts.debounce_ms = 250ms;
        wopts.scan_existing_on_start = false;

        cli::DirectoryWatcher watcher(
            reactor,
            wopts,
            [&](std::filesystem::path moved_path, std::string raw, std::string orig) {
                std::lock_guard<std::mutex> lock(mu);
                ingested.push_back(Ingested{std::move(moved_path), std::move(raw), std::move(orig)});
            });
        CHECK(watcher.start());

        // 1. Write .eml in two delayed chunks (spaced 100 ms apart < 250 ms debounce)
        const auto chunked_path = watch_dir / "chunked.eml";
        const std::string chunk1 = "From: a@evil.test\r\nSubject: Chunked\r\n\r\nPart1-";
        const std::string chunk2 = "Part2-Complete\r\n";
        writeFileText(chunked_path, chunk1);
        std::this_thread::sleep_for(100ms);
        {
            std::lock_guard<std::mutex> lock(mu);
            CHECK(ingested.empty()); // Must NOT ingest before 250 ms quiescence!
        }
        {
            std::ofstream ofs(chunked_path, std::ios::binary | std::ios::app);
            ofs.write(chunk2.data(), static_cast<std::streamsize>(chunk2.size()));
        }

        CHECK(waitFor([&]() {
            std::lock_guard<std::mutex> lock(mu);
            return ingested.size() == 1U;
        }, 3s));
        {
            std::lock_guard<std::mutex> lock(mu);
            if (ingested.size() == 1U) {
                CHECK(ingested[0].bytes == chunk1 + chunk2);
                CHECK(ingested[0].orig_name == "chunked.eml");
            }
        }
        CHECK(!std::filesystem::exists(chunked_path));
        CHECK(std::filesystem::exists(watch_dir / "processed" / "chunked.eml"));

        // 2. Drop a symlink trap (moved into watch_dir to trigger IN_MOVED_TO) -> rejected by O_NOFOLLOW!
        const auto tmp_link = tmp.path / "tmp_trap.eml";
        std::filesystem::create_symlink(outside_file, tmp_link);
        std::filesystem::rename(tmp_link, watch_dir / "trap.eml");
        std::this_thread::sleep_for(400ms);
        {
            std::lock_guard<std::mutex> lock(mu);
            CHECK(ingested.size() == 1U);
        }
        CHECK(watcher.stats().rejected_symlink_count >= 1U);
        CHECK(std::filesystem::exists(outside_file));

        // 3. Collision-safe naming in processed/ (never overwrites existing processed file!)
        writeFileText(watch_dir / "processed" / "dup.eml", "EXISTING-SENTINEL-0");
        writeFileText(watch_dir / "dup.eml", "NEW-PAYLOAD-1");
        CHECK(waitFor([&]() {
            std::lock_guard<std::mutex> lock(mu);
            return ingested.size() == 2U;
        }, 3s));

        writeFileText(watch_dir / "dup.eml", "NEW-PAYLOAD-2");
        CHECK(waitFor([&]() {
            std::lock_guard<std::mutex> lock(mu);
            return ingested.size() == 3U;
        }, 3s));

        CHECK(readFileText(watch_dir / "processed" / "dup.eml") == "EXISTING-SENTINEL-0");
        CHECK(readFileText(watch_dir / "processed" / "dup-1.eml") == "NEW-PAYLOAD-1");
        CHECK(readFileText(watch_dir / "processed" / "dup-2.eml") == "NEW-PAYLOAD-2");

        watcher.stop();
    }

    // Subtest 4: IN_Q_OVERFLOW full rescan via triggerOverflowRescanForTest()
    {
        TempDir tmp("watcher_overflow");
        const auto watch_dir = tmp.path / "watch";
        std::filesystem::create_directories(watch_dir);

        // Pre-write file before watcher starts (with scan_existing_on_start = false)
        // to simulate a file whose inotify event was dropped during IN_Q_OVERFLOW.
        writeFileText(watch_dir / "missed_by_overflow.eml", "Subject: Overflow\r\n\r\nRescan me!\r\n");

        std::atomic<int> count{0};
        cli::DirectoryWatcherOptions wopts;
        wopts.watch_dir = watch_dir;
        wopts.debounce_ms = 250ms;
        wopts.scan_existing_on_start = false;

        cli::DirectoryWatcher watcher(
            reactor,
            wopts,
            [&](std::filesystem::path /*moved*/, std::string /*raw*/, std::string /*orig*/) {
                count.fetch_add(1, std::memory_order_relaxed);
            });
        CHECK(watcher.start());
        std::this_thread::sleep_for(350ms);
        CHECK(count.load() == 0);

        watcher.triggerOverflowRescanForTest();
        CHECK(waitFor([&]() { return count.load() == 1; }, 3s));
        CHECK(watcher.stats().overflow_rescan_count >= 1U);
        CHECK(std::filesystem::exists(watch_dir / "processed" / "missed_by_overflow.eml"));

        watcher.stop();
    }

    reactor.stop();
}

// --- Test (f): Zero-Config First Paste, DKIM _domainkey Passive Safety, ESP/SaaS Dedup & Trust Mailhost ---
void testZeroConfigEspSaasDedupAndDkimCanary() {
    std::cout << "[RUN] testZeroConfigEspSaasDedupAndDkimCanary\n";

    // 1. Standard DNS service underscore labels (_domainkey, _dmarc) must NOT trigger canary false positives,
    //    while high-entropy per-recipient selectors MUST still be flagged!
    {
        const auto clean_dkim = core::detectCanarySubdomain("s1._domainkey", {});
        CHECK(!clean_dkim.is_canary);
        const auto clean_dmarc = core::detectCanarySubdomain("_dmarc", {});
        CHECK(!clean_dmarc.is_canary);
        const auto real_canary = core::detectCanarySubdomain("9f8e7d6c5b4a._domainkey", {});
        CHECK(real_canary.is_canary);
    }

    // 2. Zero-config first paste (0 configured mailhosts):
    //    - Top LMTP hop skipped, external injection IP inferred (198.51.100.77 -> mx.myhost.example)
    //    - SendGrid numeric account ID (118475432) extracted into operator_name & ARF X-ESP-Account-Ref
    //    - Calendly + Telegram matched as SaaS abuse desks (not registrar lookups)
    //    - Clean targets deduplicated & pre-approved while Auto-Send remains strictly locked!
    TempDir tmp("zero_config_dedup");
    const int64_t now_ts = nowUnixUtc();
    const std::string recent_date = dispatch::formatRfc5322UtcDate(now_ts - 90);

    const std::string raw_spam =
        "Return-Path: <bounces+118475432-abcd-victim=example.org@em5106.spammershop.example>\r\n"
        "Delivered-To: victim@example.org\r\n"
        "Received: from mx.myhost.example\r\n"
        " by mx.myhost.example with LMTP id LMTP001\r\n"
        " for <victim@example.org>; " + recent_date + "\r\n"
        "Received: from o1.outbound-mail.sendgrid.net ([198.51.100.77])\r\n"
        " by mx.myhost.example with esmtps id QZCFG77\r\n"
        " for victim@example.org; " + recent_date + "\r\n"
        "Received: from MTE4NDc1NDMy (unknown) by geopod-ismtpd-25 (SG) with HTTP\r\n"
        " id sg-test-1; " + recent_date + "\r\n"
        "From: Promo <noreply@spammershop.example>\r\n"
        "To: victim@example.org\r\n"
        "Subject: Partnership offer\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <zcfg-1@geopod-ismtpd-25>\r\n"
        "X-SG-EID: u001.test-eid-token\r\n"
        "\r\n"
        "Book a call: https://calendly.com/spammeracct/30min\r\n"
        "Telegram: https://t.me/spammer_handle\r\n";

    test::MockDnsResolver mock_dns;
    mock_dns.addTxt("em5106.spammershop.example", "v=spf1 ip4:198.51.100.0/24 -all");
    mock_dns.addMx("sendgrid.com", "mx.sendgrid.com", 10);
    mock_dns.addA("mx.sendgrid.com", "192.0.2.10");
    mock_dns.addMx("calendly.com", "mx.calendly.com", 10);
    mock_dns.addA("mx.calendly.com", "192.0.2.11");
    mock_dns.addMx("telegram.org", "mx.telegram.org", 10);
    mock_dns.addA("mx.telegram.org", "192.0.2.12");
    mock_dns.addMx("example-operator.test", "mx.example-operator.test", 10);
    mock_dns.addA("mx.example-operator.test", "192.0.2.13");

    cli::EngineOptions opts;
    opts.data_dir = tmp.path / "data";
    opts.dns_override = &mock_dns;
    opts.whodis_engine_path = SPAMKILLER_MOCK_WHODIS;
    opts.evaluation_time_override = now_ts;

    cli::EngineFacade engine(opts);
    CHECK(engine.initialize());
    CHECK(engine.listMailhosts().empty());

    engine.ingestRawBytes(raw_spam, core::IngestSource::Paste);
    CHECK(engine.waitUntilIdle(15s));

    // Auto-Send MUST remain locked until mailhost is trusted + Canary verified!
    CHECK(!engine.canEnableAutoSend(0));

    const auto rows = engine.listRowSummaries();
    CHECK(rows.size() == 1U);
    if (!rows.empty()) {
        CHECK(rows[0].injection_ip == "198.51.100.77");
        const auto detail = engine.getMessageDetail(rows[0].msg_id);
        CHECK(detail.has_value());
        if (detail.has_value()) {
            bool saw_sendgrid = false;
            bool saw_calendly = false;
            bool saw_telegram = false;
            int64_t sendgrid_tid = 0;
            std::unordered_set<std::string> seen_contacts;
            for (const auto& t : detail->targets) {
                CHECK(!t.abuse_contact.empty());
                CHECK(seen_contacts.insert(core::toLowerAscii(t.abuse_contact)).second);
                if (t.abuse_contact == "abuse@sendgrid.com") {
                    saw_sendgrid = true;
                    sendgrid_tid = t.id;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                    CHECK(t.operator_name.find("118475432") != std::string::npos);
                } else if (t.abuse_contact == "abuse@calendly.com") {
                    saw_calendly = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                } else if (t.abuse_contact == "abuse@telegram.org") {
                    saw_telegram = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                }
            }
            CHECK(saw_sendgrid);
            CHECK(saw_calendly);
            CHECK(saw_telegram);

            if (sendgrid_tid > 0) {
                const auto arf = engine.buildArfForTarget(sendgrid_tid);
                CHECK(arf.ok);
                CHECK(arf.rfc5322_message.find("X-ESP-Account-Ref: 118475432") != std::string::npos);
                CHECK(arf.rfc5322_message.find("Source-IP: 198.51.100.77") != std::string::npos);
            }
        }
    }

    // 1-click trustMailhostDomain saves DirectIngress mailhost without duplicating on repeat call.
    const auto mh_id = engine.trustMailhostDomain("mx.myhost.example");
    CHECK(mh_id.has_value());
    const auto mh_id_dup = engine.trustMailhostDomain("MX.MYHOST.EXAMPLE.");
    CHECK(mh_id_dup.has_value() && mh_id.has_value() && *mh_id_dup == *mh_id);
    CHECK(engine.listMailhosts().size() == 1U);

    engine.shutdown();
}

} // namespace

int main() {
    spamkiller::core::initProcessRuntime();

    testHeadlessBothBinariesAnalyze();
    testEndToEndDkimSafeArfCryptoVerification();
    testCalibrateMailhostsCli();
    testConcurrentTwoProcessDispatchRace();
    testDispatchDigestMissingBlobMultiProfileAndRestart();
    testDirectoryWatcherHardening();
    testZeroConfigEspSaasDedupAndDkimCanary();

    if (g_failures > 0) {
        std::cerr << "test_cli_e2e FAILED with " << g_failures << " failure(s).\n";
        return 1;
    }
    std::cout << "test_cli_e2e PASSED (all tests green).\n";
    return 0;
}
