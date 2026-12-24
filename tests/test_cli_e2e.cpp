#include "cli/dir_watcher.h"
#include "cli/engine_facade.h"
#include "core/paths.h"
#include "core/sanitize.h"
#include "core/vault.h"
#include "dispatch/arf_builder.h"
#include "forensics/dkim_arc.h"
#include "mocks/loopback_servers.h"
#include "mocks/mock_dns.h"
#include "net/child_process.h"
#include "net/platform_socket.h"
#include "net/reactor.h"
#include "parser/mime_parser.h"
#include "store/blob_store.h"
#include "store/db.h"
#include "test_platform.h"

#include <nuski/core/json.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#ifdef _WIN32
#include <shlobj.h>
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <memory>
#include <mutex>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

using namespace std::chrono_literals;
using namespace spamsheriff;
using nuski::core::JsonValue;

std::atomic<int> g_failures{0};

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
               ("spamsheriff_cli_e2e_" + tag + "_" + std::to_string(test::currentPid()) + "_" +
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
        thread_ = std::thread([this] {
            udp_.serveUdp(stopping_, [this](const auto& query) { return buildResp(query); });
        });
    }

    ~LoopbackDnsResponder() {
        stopping_ = true;
        thread_.join();
    }

    [[nodiscard]] uint16_t port() const noexcept { return udp_.port(); }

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
                uint8_t bytes[4]{};
                if (net::parseIpv4Address(a.value, bytes)) {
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

    test::LoopbackDnsSocket udp_;
    std::atomic<bool> stopping_{false};
    std::thread thread_;
    std::mutex mu_;
    std::unordered_map<std::string, std::vector<Answer>> answers_;
};

// --- Headless Subprocess Helpers (DISPLAY and WAYLAND_DISPLAY explicitly unset) ---

net::ChildProcessResult runHeadlessProcess(
    const std::string& binary,
    const std::vector<std::string>& args,
    const std::unordered_map<std::string, std::string>& env_overrides) {
    net::ChildProcessOptions opts;
    opts.executable = core::utf8ToPath(binary);
    opts.args = args;
    opts.env_unset = {"DISPLAY", "WAYLAND_DISPLAY"};
    opts.env_overrides.assign(env_overrides.begin(), env_overrides.end());
    net::ChildProcessResult result;
    if (!net::ChildProcess::runAndCapture(opts, {}, 16U * 1024U * 1024U, 1024U * 1024U, 60s, &result) ||
        result.stdout_truncated || result.stderr_truncated) {
        std::cerr << "Child process failed or output was truncated: " << result.error << "\n";
        result.exit_code = -1;
    }
    return result;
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

void testPortalLauncherAndUtc() {
    CHECK(dispatch::formatRfc5322UtcDate(946684800) == "Sat, 01 Jan 2000 00:00:00 +0000");
    const std::string url = "https://example.test/portal?one=1&two=2";
    std::vector<std::string> argv;
    const auto capture = [&](const auto& args) {
        argv = args;
        return 0;
    };
    CHECK(dispatch::WebformDossierExporter::openCuratedPortal(url, {url}, nullptr, capture));
#ifdef _WIN32
    constexpr auto launcher = "ShellExecuteExW";
#elif defined(__APPLE__)
    constexpr auto launcher = "open";
#else
    constexpr auto launcher = "xdg-open";
#endif
    CHECK(argv.size() == 2 && argv[0] == launcher && argv[1] == url);
    argv.clear();
    const auto invalid = url + std::string(1, '\0');
    CHECK(!dispatch::WebformDossierExporter::openCuratedPortal(invalid, {invalid}, nullptr, capture));
    CHECK(argv.empty());
    std::string error;
    CHECK(!dispatch::WebformDossierExporter::openCuratedPortal(
        url, {url}, &error, [](const auto&) { return 1; }));
    CHECK(!error.empty());
}

void testStateDirectories() {
    TempDir tmp("state_paths");
    const auto xdg = tmp.path / "xdg";
    const auto custom = tmp.path / "custom";
    const auto explicit_dir = tmp.path / "explicit";
    std::unordered_map<std::string, std::string> env = {
        {"HOME", core::pathToUtf8(tmp.path)},
        {"XDG_DATA_HOME", core::pathToUtf8(xdg)},
        {"SPAMSHERIFF_STATE_DIR", core::pathToUtf8(custom)},
    };
    const auto override = runHeadlessProcess(
        SPAMSHERIFF_CLI_BIN, {"--data-dir", core::pathToUtf8(explicit_dir), "--json"}, env);
    CHECK(override.exit_code == 0);
    CHECK(std::filesystem::exists(explicit_dir / "state.db"));
    CHECK(!std::filesystem::exists(custom));
    CHECK(runHeadlessProcess(SPAMSHERIFF_CLI_BIN, {"--json"}, env).exit_code == 0);
    CHECK(std::filesystem::exists(custom / "state.db"));
    CHECK(!std::filesystem::exists(xdg));
#ifdef _WIN32
    // The known folder API ignores HOME. Avoid writing to the real profile.
    test::ScopedEnvVar state("SPAMSHERIFF_STATE_DIR", nullptr);
    PWSTR base = nullptr;
    const auto rc = ::SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &base);
    CHECK(SUCCEEDED(rc) && base);
    if (SUCCEEDED(rc) && base) {
        CHECK(core::defaultDataDir() == std::filesystem::path(base) / L"SpamSheriff");
    }
    ::CoTaskMemFree(base);
#else
    env["SPAMSHERIFF_STATE_DIR"] = "";
    CHECK(runHeadlessProcess(SPAMSHERIFF_CLI_BIN, {"--json"}, env).exit_code == 0);
#ifdef __APPLE__
    CHECK(std::filesystem::exists(tmp.path / "Library" / "Application Support" / "SpamSheriff" / "state.db"));
#else
    CHECK(std::filesystem::exists(xdg / "spamsheriff" / "state.db"));
    env["XDG_DATA_HOME"] = "";
    CHECK(runHeadlessProcess(SPAMSHERIFF_CLI_BIN, {"--json"}, env).exit_code == 0);
    CHECK(std::filesystem::exists(tmp.path / ".local" / "share" / "spamsheriff" / "state.db"));
#endif
#endif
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
        {"spamsheriff-cli", SPAMSHERIFF_CLI_BIN},
        {"spamsheriff", SPAMSHERIFF_GUI_BIN},
    };

    for (const auto& [label, bin_path] : binaries) {
        const auto help = runHeadlessProcess(bin_path, {"--help"}, {});
        CHECK(help.exit_code == 0);
        CHECK(help.stdout_data.starts_with("SpamSheriff " SPAMSHERIFF_VERSION));
        const auto basename = core::pathToUtf8(core::utf8ToPath(bin_path).filename());
        CHECK(help.stdout_data.find("Usage: " + basename + " [options]") != std::string::npos ||
              help.stdout_data.find("Usage: " + label + " [options]") != std::string::npos);
        const auto version = runHeadlessProcess(bin_path, {"--version"}, {});
        CHECK(version.exit_code == 0);
        CHECK(version.stdout_data == "SpamSheriff " SPAMSHERIFF_VERSION "\n" ||
              version.stdout_data == "SpamSheriff " SPAMSHERIFF_VERSION "\r\n");

        TempDir tmp("headless_" + label);
        const auto data_dir = tmp.path / "data";
        const auto fix_dir = tmp.path / "fixtures";
        const auto arf_dir = tmp.path / "arf_out";
        const auto invalid_watch = runHeadlessProcess(
            bin_path, {"--data-dir", core::pathToUtf8(data_dir), "--watch-dir", core::pathToUtf8(fix_dir)}, {});
        CHECK(invalid_watch.exit_code == 2);
        CHECK(invalid_watch.stderr_data.find("--watch-dir requires --watch") != std::string::npos);
        CHECK(!std::filesystem::exists(data_dir));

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
            {"SPAMSHERIFF_WHODIS_ENGINE", SPAMSHERIFF_MOCK_WHODIS},
            {"SPAMSHERIFF_DNS_SERVERS", "127.0.0.1:" + std::to_string(dns.port())},
            {"MOCK_WHODIS_RUN_DELAY", "0.002"},
        };

        const auto res = runHeadlessProcess(
            bin_path,
            {"--data-dir", core::pathToUtf8(data_dir),
             "--analyze", core::pathToUtf8(fix_dir),
             "--dry-run", "--include-chain",
             "--json",
             "--arf-out", core::pathToUtf8(arf_dir)},
            env);

        CHECK(res.exit_code == 0);
        if (res.exit_code != 0) {
            std::cerr << "  [" << label << "] stderr: " << res.stderr_data << "\n";
        }

        const auto parsed = JsonValue::parse(res.stdout_data);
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
        const auto blocked_dir = tmp.path / "blocked";
        std::size_t eml_files = 0;
        bool saw_arf_marker = false;
        std::error_code ec;
        for (const auto& ent : std::filesystem::directory_iterator(arf_dir, ec)) {
            if (ent.is_regular_file(ec) && ent.path().extension() == ".eml") {
                ++eml_files;
                // A directory with the draft's filename prevents the next export from opening it.
                CHECK(std::filesystem::create_directories(blocked_dir / ent.path().filename()));
                const std::string body = readFileText(ent.path());
                if (body.find("report-type=feedback-report") != std::string::npos &&
                    body.find("Source-IP: 198.51.100.42") != std::string::npos) {
                    CHECK(body.find("Report chain") != std::string::npos);
                    saw_arf_marker = true;
                }
            }
        }
        CHECK(eml_files >= 1U);
        CHECK(saw_arf_marker);
        const auto blocked = runHeadlessProcess(
            bin_path, {"--data-dir", core::pathToUtf8(data_dir), "--arf-out", core::pathToUtf8(blocked_dir)}, env);
        CHECK(blocked.exit_code == 1);
        CHECK(blocked.stderr_data.find("ARF draft export failed") != std::string::npos);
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
    opts.whodis_engine_path = core::utf8ToPath(SPAMSHERIFF_MOCK_WHODIS);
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
        SPAMSHERIFF_CLI_BIN,
        {"--data-dir", core::pathToUtf8(data_dir),
         "--calibrate-mailhosts", core::pathToUtf8(good_dir),
         "--json"},
        {});

    CHECK(res.exit_code == 0);
    const auto parsed = JsonValue::parse(res.stdout_data);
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
        "--data-dir", core::pathToUtf8(data_dir),
        "--send",
        "--smtp-profile", std::to_string(smtp_profile_id),
        "--smtp-ca-file", core::pathToUtf8(ca_path),
        "--smtp-verify-host", "localhost",
        "--json",
    };

    // Launch TWO concurrent spamsheriff-cli --send processes simultaneously!
    auto send = [&] { return runHeadlessProcess(SPAMSHERIFF_CLI_BIN, send_args, {}); };
    auto p1 = std::async(std::launch::async, send);
    auto p2 = std::async(std::launch::async, send);
    const auto r1 = p1.get();
    const auto r2 = p2.get();

    CHECK(r1.exit_code == 0);
    CHECK(r2.exit_code == 0);
    if (r1.exit_code != 0) std::cerr << "  p1 stderr: " << r1.stderr_data << "\n";
    if (r2.exit_code != 0) std::cerr << "  p2 stderr: " << r2.stderr_data << "\n";
    CHECK(JsonValue::parse(r1.stdout_data).has_value());
    CHECK(JsonValue::parse(r2.stdout_data).has_value());

    auto resume_args = send_args;
    resume_args[2] = "--resume";
    const auto resumed = runHeadlessProcess(SPAMSHERIFF_CLI_BIN, resume_args, {});
    CHECK(resumed.exit_code == 0);
    CHECK(resumed.stdout_data.find("quota_exceeded") != std::string::npos);
    CHECK(resumed.stdout_data.find("retry_after_seconds") != std::string::npos);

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
    constexpr int64_t quota_now = 1766001026;
    opts.evaluation_time_override = quota_now;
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

    auto& db = engine.store();
    engine.approveTarget(target_ids.front());
    CHECK(db.getTargetById(target_ids.front())->decision_state == core::DecisionState::Accepted);
    auto seed = *db.getTargetById(target_ids.front());
    auto add_target = [&](std::string contact, core::DecisionState state) {
        seed.id = 0;
        seed.abuse_contact = std::move(contact);
        seed.decision_state = state;
        seed.frozen_evidence_sha256 = core::sha256Hex(seed.abuse_contact);
        return db.insertTarget(seed).value_or(0);
    };
    const auto first = add_target("one@quota.example", core::DecisionState::Approved);
    const auto second = add_target("two@quota.example", core::DecisionState::Approved);
    CHECK(db.incrementSmtpQuota(profile1_id, "minute", quota_now / 60, 60));
    cli::BatchDispatchSummary summary;
    int completions = 0;
    cli::EngineObservers observers;
    using Stage = core::ReportStage;
    std::vector<Stage> stages;
    std::mutex progress_mutex;
    observers.on_report_progress = [&](cli::ReportProgress report) {
        if (report.target_id != first) return;
        std::lock_guard lock(progress_mutex);
        stages.push_back(report.stage);
    };
    observers.on_batch_complete = [&](const auto& result) {
        summary = result;
        ++completions;
    };
    engine.setObservers(std::move(observers));
    results.clear();
    CHECK(engine.sendApprovedBatchSync(profile1_id, false, &results));
    CHECK(completions == 1 && summary.quota_exceeded && summary.deferred_count == 2);
    CHECK(summary.retry_after_seconds == 60 - quota_now % 60);
    {
        std::lock_guard lock(progress_mutex);
        CHECK(!stages.empty() && stages.front() == Stage::Preparing && stages.back() == Stage::Deferred);
        stages.clear();
    }
    CHECK(results.size() == 1 && results.front().smtp_result.quota_exceeded);
    CHECK(db.getTargetById(first)->decision_state == core::DecisionState::Deferred);
    CHECK(db.getTargetById(second)->decision_state == core::DecisionState::Deferred);
    CHECK(db.listOutboxForTarget(first).front().attempts + db.listOutboxForTarget(second).front().attempts == 1);
    CHECK(engine.resumableTargetCount(seed.msg_id) == 2);
    CHECK(engine.resumeFailedBatchSync(profile2_id, true));
    CHECK(engine.resumableTargetCount() == 2);
    CHECK(engine.resumeFailedBatchSync(profile2_id, false));
    CHECK(summary.sent_count == 2 && !summary.quota_exceeded);
    {
        std::lock_guard lock(progress_mutex);
        const std::vector<Stage> expected{Stage::Preparing, Stage::Queued, Stage::Connecting, Stage::Envelope,
                                          Stage::Recipient, Stage::Transmitting, Stage::AwaitingReply, Stage::Accepted};
        CHECK(stages == expected);
    }
    CHECK(engine.resumableTargetCount() == 0);

    const auto cooldown = add_target("one@quota.example", core::DecisionState::Approved);
    CHECK(engine.sendApprovedBatchSync(profile2_id, false));
    CHECK(db.getTargetById(cooldown)->decision_state == core::DecisionState::Suppressed);
    const auto blocked = add_target("desk@blocked.example", core::DecisionState::Suppressed);
    engine.suppressContact("blocked.example", "domain", "operator");
    const auto unknown = add_target("desk@unknown.example", core::DecisionState::DeliveryUnknown);
    engine.approveTarget(unknown);
    CHECK(db.getTargetById(unknown)->decision_state == core::DecisionState::DeliveryUnknown);
    CHECK(engine.resumableTargetCount() == 1);
    CHECK(engine.resumeFailedBatchSync(profile2_id, false));
    CHECK(db.getTargetById(cooldown)->decision_state == core::DecisionState::Accepted);
    CHECK(db.getTargetById(blocked)->decision_state == core::DecisionState::Suppressed);
    engine.approveTarget(blocked);
    CHECK(!engine.isContactPermanentlySuppressed("desk@blocked.example"));
    CHECK(engine.resumeFailedBatchSync(profile2_id, false));
    CHECK(db.getTargetById(blocked)->decision_state == core::DecisionState::Accepted);
    CHECK(engine.resumeFailedBatchSync(profile2_id, false));
    CHECK(smtp_server.receivedMessages().size() == delivered.size() + 4);

    const auto rejected = add_target("desk@retry.example", core::DecisionState::Rejected);
    CHECK(engine.resumeFailedBatchSync(profile2_id, false, false));
    CHECK(db.getTargetById(rejected)->decision_state == core::DecisionState::Rejected);
    CHECK(engine.resumeFailedBatchSync(profile2_id, false, true, nullptr, nullptr, seed.msg_id));
    CHECK(db.getTargetById(rejected)->decision_state == core::DecisionState::Accepted);
    CHECK(smtp_server.receivedMessages().size() == delivered.size() + 5);
    engine.setObservers({});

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

    // A URL-based provider wants one ticket even if several messages carry that link.
    auto add_url_target = [&](store::Store& store, int64_t msg_id, const std::string& path) {
        auto t = seed;
        t.id = 0;
        t.msg_id = msg_id;
        t.role = core::TargetRole::SaasBackend;
        t.operator_name = "Vercel";
        t.abuse_contact = "abuse@vercel.com";
        t.decision_state = core::DecisionState::Approved;
        t.reasons_json = R"({"target_resources":["https://site.example/)" + path + R"("]})";
        t.frozen_evidence_sha256 = core::sha256Hex(t.reasons_json + std::to_string(msg_id));
        return store.insertTarget(t).value_or(0);
    };
    const auto url_target = add_url_target(db, msg_ids[0], "Offer");
    CHECK(engine.sendApprovedBatchSync(profile2_id, false, nullptr, nullptr, msg_ids[0]));
    CHECK(db.getTargetById(url_target)->decision_state == core::DecisionState::Accepted);
    const auto url_rows = db.listOutboxForTarget(url_target);
    CHECK(url_rows.size() == 1);
    CHECK(!url_rows.empty() && url_rows[0].dedup_key.starts_with("urls:"));
    CHECK(!url_rows.empty() && url_rows[0].dedup_key.find("Offer") == std::string::npos);

    const auto distinct = add_url_target(db, msg_ids[2], "offer");
    CHECK(engine.setMessagesArchived({msg_ids[2]}, true));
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
            CHECK(it->archived == (msg_id == msg_ids[2]));
        }
    }
    const auto before_repeat = smtp_server.receivedMessages().size();
    CHECK(reopened.sendApprovedBatchSync(profile2_id, false, nullptr, nullptr, msg_ids[2]));
    CHECK(reopened.store().getTargetById(distinct)->decision_state == core::DecisionState::Approved);
    CHECK(reopened.store().listOutboxForTarget(distinct).empty());
    CHECK(smtp_server.receivedMessages().size() == before_repeat);
    const auto repeated = add_url_target(reopened.store(), msg_ids[1], "Offer");
    results.clear();
    CHECK(reopened.sendApprovedBatchSync(profile2_id, false, &results, nullptr, msg_ids[1]));
    CHECK(results.size() == 1 && results[0].smtp_result.error_detail.find("Repeat URL") != std::string::npos);
    CHECK(reopened.store().getTargetById(repeated)->decision_state == core::DecisionState::ReviewHold);
    CHECK(reopened.store().listOutboxForTarget(repeated).empty());
    CHECK(smtp_server.receivedMessages().size() == before_repeat);
    CHECK(reopened.setMessagesArchived({msg_ids[2]}, false));
    CHECK(reopened.sendApprovedBatchSync(profile2_id, false, nullptr, nullptr, msg_ids[2]));
    CHECK(reopened.store().getTargetById(distinct)->decision_state == core::DecisionState::Accepted);
    CHECK(smtp_server.receivedMessages().size() == before_repeat + 1);
    reopened.shutdown();
}

// --- Test (e): DirectoryWatcher Debounce, O_NOFOLLOW Symlink Trap, Collision & IN_Q_OVERFLOW ---
void testDirectoryWatcherHardening() {
    std::cout << "[RUN] testDirectoryWatcherHardening\n";

    net::NetReactor reactor;
    CHECK(reactor.start());
#ifdef __linux__
    const auto before = test::openDescriptorCount();
#endif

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
        std::error_code link_error;
        std::filesystem::create_symlink(outside_file, tmp_link, link_error);
#ifdef _WIN32
        if (link_error.value() == ERROR_PRIVILEGE_NOT_HELD ||
            link_error == std::errc::permission_denied) {
            std::cout << "[SKIP] Creating symlinks requires a Windows privilege\n";
        } else
#endif
        {
            CHECK(!link_error);
            if (!link_error) {
                std::filesystem::rename(tmp_link, watch_dir / "trap.eml");
                CHECK(waitFor([&] { return watcher.stats().rejected_symlink_count >= 1U; }, 3s));
                std::lock_guard<std::mutex> lock(mu);
                CHECK(ingested.size() == 1U);
            }
        }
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
        CHECK(watcher.stats().rejected_other_count == 0);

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

    // A retained file is ingested once per change. Stop must discard a pending
    // debounce, including when the next session watches the same path.
    {
        TempDir tmp("watcher_restart");
        cli::DirectoryWatcherOptions opts;
        opts.watch_dir = tmp.path;
        opts.move_to_processed = false;
        opts.max_file_bytes = 5;
        const std::string filename = "mail-\xe9\x9b\xaa.MBOX";
        const auto path = tmp.path / core::utf8ToPath(filename);
        const std::string binary("a\0b\r\n", 5);
        writeFileText(path, binary);
        writeFileText(tmp.path / "too-big.eml", "123456");
        std::atomic<int> calls{0};
        cli::DirectoryWatcher watcher(reactor, opts, [&](auto received, auto raw, auto original) {
            CHECK(reactor.isReactorThread());
            CHECK(received == path && original == filename);
            CHECK(raw == binary || raw == "new");
            if (calls.load() == 1) {
                watcher.stop();
            }
            ++calls;
        });
        CHECK(watcher.start());
        CHECK(waitFor([&] { return calls.load() == 1; }));
        CHECK(watcher.stats().rejected_other_count >= 1U);
        std::this_thread::sleep_for(400ms);
        CHECK(calls.load() == 1);
        writeFileText(path, "new");
        CHECK(waitFor([&] { return watcher.stats().pending_count == 1; }));
        watcher.stop();
        CHECK(watcher.stats().pending_count == 0);
        CHECK(watcher.start());
        CHECK(waitFor([&] { return calls.load() == 2; }));
        CHECK(!watcher.isRunning());
        CHECK(std::filesystem::exists(path));
    }

    // An exception must release the worker for the next file. A stop from
    // that next callback must still be visible to off-thread teardown.
    for (const bool restart : {false, true}) {
        TempDir tmp("watcher_retire");
        cli::DirectoryWatcherOptions opts;
        opts.watch_dir = tmp.path;
        opts.debounce_ms = 10ms;
        writeFileText(tmp.path / "one.eml", "one");
        writeFileText(tmp.path / "two.eml", "two");
        std::promise<void> retired, release, stopping;
        std::atomic<int> calls{0};
        std::unique_ptr<cli::DirectoryWatcher> watcher;
        watcher = std::make_unique<cli::DirectoryWatcher>(reactor, opts, [&](auto, auto, auto) {
            if (++calls == 1) {
                throw std::runtime_error("test ingest failure");
            }
            watcher->stop();
            if (restart) {
                CHECK(watcher->start());
            }
            retired.set_value();
            CHECK(release.get_future().wait_for(5s) == std::future_status::ready);
        });
        CHECK(watcher->start());
        const auto ready = retired.get_future().wait_for(3s);
        CHECK(ready == std::future_status::ready);
        if (ready == std::future_status::ready) {
            auto teardown = std::async(std::launch::async, [&] {
                stopping.set_value();
                if (restart) {
                    watcher->stop();
                } else {
                    watcher.reset();
                }
            });
            stopping.get_future().wait();
            CHECK(teardown.wait_for(50ms) == std::future_status::timeout);
            release.set_value();
            teardown.get();
        } else {
            release.set_value();
        }
        CHECK(calls == 2);
    }

#ifdef __linux__
    // Delay removal in the task queue. The still-registered fd must not be
    // recycled when the worker exits, even if the watcher is already stopped.
    {
        TempDir tmp("watcher_fd");
        cli::DirectoryWatcherOptions opts;
        opts.watch_dir = tmp.path;
        cli::DirectoryWatcher watcher(reactor, opts, {});
        CHECK(waitFor([&] {
            return reactor.watchCountForTest() == 0 && test::openDescriptorCount() == before;
        }));
        CHECK(watcher.start());
        std::promise<void> entered, release;
        reactor.post([&] {
            entered.set_value();
            CHECK(release.get_future().wait_for(5s) == std::future_status::ready);
        });
        entered.get_future().wait();
        watcher.stop();
        CHECK(reactor.watchCountForTest() == 1);
        CHECK(test::openDescriptorCount() > before);
        release.set_value();
        CHECK(waitFor([&] {
            return reactor.watchCountForTest() == 0 && test::openDescriptorCount() == before;
        }));
    }
#elif defined(_WIN32)
    // A reader that denies delete access should delay the move without
    // counting a rejected file or requiring another write to trigger a retry.
    {
        TempDir tmp("watcher_sharing");
        cli::DirectoryWatcherOptions opts;
        opts.watch_dir = tmp.path;
        opts.debounce_ms = 50ms;
        const auto source = tmp.path / "busy.eml";
        writeFileText(source, "busy");
        const auto reader = ::CreateFileW(source.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                          nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        CHECK(reader != INVALID_HANDLE_VALUE);
        if (reader != INVALID_HANDLE_VALUE) {
            cli::DirectoryWatcher watcher(reactor, opts, {});
            CHECK(watcher.start());
            CHECK(waitFor([&] { return std::filesystem::exists(tmp.path / "processed"); }));
            CHECK(watcher.stats().ingested_count == 0);
            ::CloseHandle(reader);
            CHECK(waitFor([&] { return watcher.stats().ingested_count == 1; }));
            CHECK(watcher.stats().rejected_other_count == 0);
            CHECK(readFileText(tmp.path / "processed" / "busy.eml") == "busy");
        }
    }
#endif
    CHECK(waitFor([&] { return reactor.watchCountForTest() == 0 && reactor.timerCountForTest() == 0; }));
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
    //    - SendGrid numeric account ID (118475432) extracted into operator_name & ARF ESP-Account-Ref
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
    opts.whodis_engine_path = core::utf8ToPath(SPAMSHERIFF_MOCK_WHODIS);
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
                    // Only the sender's custom domain passed SPF. Neither the mock
                    // network nor that domain corroborates the claimed SendGrid ID.
                    CHECK(t.decision_state == core::DecisionState::ReviewHold);
                    CHECK(t.evidence_class == core::EvidenceClass::ClassC_Unauthenticated);
                    CHECK(t.reasons_json.find("CLASS_C_UNAUTHENTICATED_REJECTED") != std::string::npos);
                    CHECK(t.operator_name.find("118475432") != std::string::npos);
                } else if (t.abuse_contact == "trust@calendly.com") {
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
                CHECK(arf.rfc5322_message.find("ESP-Account-Ref: 118475432") != std::string::npos);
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

// Deterministic offline IWhodisClient stub for multi-operator hosting/FCrDNS tests.
class StubWhodisClient final : public core::IWhodisClient {
public:
    void addResult(std::string target, core::WhodisResult res) {
        std::lock_guard<std::mutex> lock(mu_);
        res.target = target;
        results_[core::toLowerAscii(target)] = std::move(res);
    }

    uint64_t lookupRegistration(
        std::vector<std::string> targets,
        core::OpSecMode /*mode*/,
        core::WhodisBatchCallback cb) override {
        std::vector<core::WhodisResult> out;
        out.reserve(targets.size());
        {
            std::lock_guard<std::mutex> lock(mu_);
            for (const auto& t : targets) {
                const std::string key = core::toLowerAscii(t);
                queried_targets_.push_back(key);
                if (const auto it = results_.find(key); it != results_.end()) {
                    core::WhodisResult r = it->second;
                    r.target = t;
                    out.push_back(std::move(r));
                } else {
                    core::WhodisResult err;
                    err.target = t;
                    err.ok = false;
                    err.error = "not configured in stub";
                    out.push_back(std::move(err));
                }
            }
        }
        if (cb) {
            cb(std::move(out));
        }
        return next_handle_.fetch_add(1, std::memory_order_relaxed);
    }

    uint64_t runOperation(
        std::string /*operation*/,
        std::vector<std::string> targets,
        core::OpSecMode mode,
        core::WhodisBatchCallback cb) override {
        return lookupRegistration(std::move(targets), mode, std::move(cb));
    }

    void cancelRun(uint64_t /*run_handle*/) override {}

    [[nodiscard]] bool isAvailable() const override { return true; }

    [[nodiscard]] bool wasQueried(std::string_view target) const {
        const std::string key = core::toLowerAscii(target);
        std::lock_guard<std::mutex> lock(mu_);
        return std::find(queried_targets_.begin(), queried_targets_.end(), key) !=
               queried_targets_.end();
    }

private:
    mutable std::mutex mu_;
    std::unordered_map<std::string, core::WhodisResult> results_;
    std::vector<std::string> queried_targets_;
    std::atomic<uint64_t> next_handle_{1};
};

core::WhodisResult makeStubIpWhodis(
    const std::string& ip,
    const std::string& cidr,
    uint32_t asn,
    const std::string& org,
    const std::string& abuse_email) {
    core::WhodisResult r;
    r.target = ip;
    r.ok = true;
    r.source_protocol = "rdap";
    r.rir = "arin";
    r.cidr = cidr;
    r.block_type = core::CidrBlockType::Assigned;
    r.asn = asn;
    r.org_name = org;
    r.abuse_emails = {abuse_email};
    core::WhodisEntity ent;
    ent.name = org;
    ent.roles = {"abuse"};
    ent.emails = {abuse_email};
    r.entities.push_back(std::move(ent));
    return r;
}

core::WhodisResult makeStubDomainWhodis(
    const std::string& domain,
    const std::string& registrar_name,
    const std::string& abuse_email) {
    core::WhodisResult r;
    r.target = domain;
    r.ok = true;
    r.source_protocol = "rdap";
    r.registrar_name = registrar_name;
    r.org_name = registrar_name;
    r.abuse_emails = {abuse_email};
    core::WhodisEntity ent;
    ent.name = registrar_name;
    ent.roles = {"registrar", "abuse"};
    ent.emails = {abuse_email};
    r.entities.push_back(std::move(ent));
    return r;
}

// Wraps MockDnsResolver to force reverse completion order for specified A-record pairs,
// verifying that Phase C hosting-domain labels never depend on async DNS completion order.
class ReorderingDnsWrapper final : public core::IDnsResolver {
public:
    explicit ReorderingDnsWrapper(test::MockDnsResolver& inner) : inner_(inner) {}

    void deferUntil(std::string defer_host, std::string trigger_host) {
        std::lock_guard<std::mutex> lock(mu_);
        defer_to_trigger_[core::toLowerAscii(defer_host)] = core::toLowerAscii(trigger_host);
    }

    void resolve(
        std::string name,
        core::DnsRecordType type,
        core::OpSecMode mode,
        core::DnsCallback cb) override {
        const std::string low = core::toLowerAscii(name);
        if (type == core::DnsRecordType::A) {
            std::lock_guard<std::mutex> lock(mu_);
            if (const auto it = defer_to_trigger_.find(low); it != defer_to_trigger_.end()) {
                const std::string trigger = it->second;
                defer_to_trigger_.erase(it);
                deferred_[trigger].push_back(PendingQuery{std::move(name), type, mode, std::move(cb)});
                return;
            }
        }

        inner_.resolve(std::move(name), type, mode, std::move(cb));

        if (type == core::DnsRecordType::A) {
            std::vector<PendingQuery> ready;
            {
                std::lock_guard<std::mutex> lock(mu_);
                if (const auto it = deferred_.find(low); it != deferred_.end()) {
                    ready = std::move(it->second);
                    deferred_.erase(it);
                }
            }
            for (auto& q : ready) {
                inner_.resolve(std::move(q.name), q.type, q.mode, std::move(q.cb));
            }
        }
    }

    void queryDnsbl(
        std::string provider,
        std::string target,
        core::OpSecMode mode,
        core::DnsblCallback cb) override {
        inner_.queryDnsbl(std::move(provider), std::move(target), mode, std::move(cb));
    }

    void cancelAll() override {
        {
            std::lock_guard<std::mutex> lock(mu_);
            deferred_.clear();
            defer_to_trigger_.clear();
        }
        inner_.cancelAll();
    }

private:
    struct PendingQuery {
        std::string name;
        core::DnsRecordType type = core::DnsRecordType::A;
        core::OpSecMode mode = core::OpSecMode::Passive;
        core::DnsCallback cb;
    };

    test::MockDnsResolver& inner_;
    mutable std::mutex mu_;
    std::unordered_map<std::string, std::string> defer_to_trigger_;
    std::unordered_map<std::string, std::vector<PendingQuery>> deferred_;
};

// --- Test (g): HostingProvider IP Attribution & Forward-Confirmed HELO Registrar Attribution ---
void testHostingIpAndFcrdnsHeloAttribution() {
    std::cout << "[RUN] testHostingIpAndFcrdnsHeloAttribution\n";

    TempDir tmp("hosting_fcrdns");
    const int64_t now_ts = nowUnixUtc();
    const std::string recent_date = dispatch::formatRfc5322UtcDate(now_ts - 90);

    test::MockDnsResolver mock_dns;
    ReorderingDnsWrapper reordering_dns(mock_dns);
    StubWhodisClient stub_whodis;

    // (a) Distinct website hosting IP (even when URL has a long tracking/unsubscribe path)
    //     Force reverse A-record completion (apex before subdomain) to verify deterministic ordering.
    stub_whodis.addResult(
        "198.51.100.11",
        makeStubIpWhodis("198.51.100.11", "198.51.100.11/32", 64510U,
                         "Origin Transit Corp", "abuse@origin-transit.example"));
    stub_whodis.addResult(
        "203.0.113.44",
        makeStubIpWhodis("203.0.113.44", "203.0.113.44/32", 64520U,
                         "CloudWeb Hosting Inc", "abuse@cloudweb-host.example"));
    stub_whodis.addResult(
        "spammer-a.example",
        makeStubDomainWhodis("spammer-a.example", "Alpha Registrar LLC", "abuse@alpha-registrar.example"));
    mock_dns.addA("mails.spammer-a.example", "203.0.113.44");
    mock_dns.addA("spammer-a.example", "203.0.113.44");
    reordering_dns.deferUntil("mails.spammer-a.example", "spammer-a.example");
    mock_dns.addMx("origin-transit.example", "mx.origin-transit.example", 10);
    mock_dns.addA("mx.origin-transit.example", "192.0.2.10");
    mock_dns.addMx("cloudweb-host.example", "mx.cloudweb-host.example", 10);
    mock_dns.addA("mx.cloudweb-host.example", "192.0.2.11");
    mock_dns.addMx("alpha-registrar.example", "mx.alpha-registrar.example", 10);
    mock_dns.addA("mx.alpha-registrar.example", "192.0.2.12");

    // (b) Same-as-origin website host annotates OriginNetwork without duplicating
    //     Force reverse A-record completion (apex before subdomain) to verify deterministic 'hosts ...' order.
    stub_whodis.addResult(
        "198.51.100.22",
        makeStubIpWhodis("198.51.100.22", "198.51.100.22/32", 64511U,
                         "Shared Box Hosting LLC", "abuse@sharedbox-host.example"));
    mock_dns.addA("mails.samebox.example", "198.51.100.22");
    mock_dns.addA("samebox.example", "198.51.100.22");
    reordering_dns.deferUntil("mails.samebox.example", "samebox.example");
    mock_dns.addMx("sharedbox-host.example", "mx.sharedbox-host.example", 10);
    mock_dns.addA("mx.sharedbox-host.example", "192.0.2.13");

    // (c) Forward-Confirmed HELO domain attributes its registrar
    stub_whodis.addResult(
        "198.51.100.33",
        makeStubIpWhodis("198.51.100.33", "198.51.100.33/32", 64512U,
                         "Bulk Mail Transit LLC", "abuse@bulk-transit.example"));
    stub_whodis.addResult(
        "spammer-mta.example",
        makeStubDomainWhodis("spammer-mta.example", "Acme Domain Registrar", "abuse@acme-registrar.example"));
    mock_dns.addA("mta1.spammer-mta.example", "198.51.100.33");
    mock_dns.addMx("bulk-transit.example", "mx.bulk-transit.example", 10);
    mock_dns.addA("mx.bulk-transit.example", "192.0.2.14");
    mock_dns.addMx("acme-registrar.example", "mx.acme-registrar.example", 10);
    mock_dns.addA("mx.acme-registrar.example", "192.0.2.15");

    // (d) Spoofed HELO whose A record != injection_ip produces ZERO targets for victim domain
    stub_whodis.addResult(
        "198.51.100.44",
        makeStubIpWhodis("198.51.100.44", "198.51.100.44/32", 64513U,
                         "Rogue Sender Net", "abuse@rogue-sender.example"));
    stub_whodis.addResult(
        "victim-corp.example",
        makeStubDomainWhodis("victim-corp.example", "Victim Registrar Inc", "abuse@victim-registrar.example"));
    mock_dns.addA("mail.victim-corp.example", "203.0.113.99");
    mock_dns.addMx("rogue-sender.example", "mx.rogue-sender.example", 10);
    mock_dns.addA("mx.rogue-sender.example", "192.0.2.16");
    mock_dns.addMx("victim-registrar.example", "mx.victim-registrar.example", 10);
    mock_dns.addA("mx.victim-registrar.example", "192.0.2.17");

    // (e1) Unrelated Return-Path SPF Fail (-all) must NOT suppress HostingProvider for payload URL host
    stub_whodis.addResult(
        "198.51.100.51",
        makeStubIpWhodis("198.51.100.51", "198.51.100.51/32", 64514U,
                         "Origin Net E1", "abuse@origin-e1.example"));
    stub_whodis.addResult(
        "203.0.113.51",
        makeStubIpWhodis("203.0.113.51", "203.0.113.51/32", 64521U,
                         "WebHost E1 Corp", "abuse@hosting-e1.example"));
    mock_dns.addTxt("unrelated-fail.example", "v=spf1 ip4:192.0.2.250 -all");
    mock_dns.addA("mails.spammer-e1.example", "203.0.113.51");
    mock_dns.addMx("origin-e1.example", "mx.origin-e1.example", 10);
    mock_dns.addA("mx.origin-e1.example", "192.0.2.18");
    mock_dns.addMx("hosting-e1.example", "mx.hosting-e1.example", 10);
    mock_dns.addA("mx.hosting-e1.example", "192.0.2.19");

    // (e2) Unrelated Return-Path SPF SoftFail (~all) must NOT suppress HostingProvider for payload URL host
    stub_whodis.addResult(
        "198.51.100.52",
        makeStubIpWhodis("198.51.100.52", "198.51.100.52/32", 64515U,
                         "Origin Net E2", "abuse@origin-e2.example"));
    stub_whodis.addResult(
        "203.0.113.52",
        makeStubIpWhodis("203.0.113.52", "203.0.113.52/32", 64522U,
                         "WebHost E2 Corp", "abuse@hosting-e2.example"));
    mock_dns.addTxt("unrelated-softfail.example", "v=spf1 ip4:192.0.2.251 ~all");
    mock_dns.addA("mails.spammer-e2.example", "203.0.113.52");
    mock_dns.addMx("origin-e2.example", "mx.origin-e2.example", 10);
    mock_dns.addA("mx.origin-e2.example", "192.0.2.20");
    mock_dns.addMx("hosting-e2.example", "mx.hosting-e2.example", 10);
    mock_dns.addA("mx.hosting-e2.example", "192.0.2.21");

    // (f) Spoofed From: with DMARC Fail produces ZERO HostingProvider targets for victim host
    stub_whodis.addResult(
        "198.51.100.60",
        makeStubIpWhodis("198.51.100.60", "198.51.100.60/32", 64516U,
                         "Origin Net F", "abuse@origin-f.example"));
    stub_whodis.addResult(
        "203.0.113.60",
        makeStubIpWhodis("203.0.113.60", "203.0.113.60/32", 64523U,
                         "Victim WebHost Inc", "abuse@victim-host.example"));
    mock_dns.addTxt("_dmarc.victim-brand.example", "v=DMARC1; p=reject;");
    mock_dns.addA("www.victim-brand.example", "203.0.113.60");
    mock_dns.addA("victim-brand.example", "203.0.113.60");
    mock_dns.addMx("origin-f.example", "mx.origin-f.example", 10);
    mock_dns.addA("mx.origin-f.example", "192.0.2.22");
    mock_dns.addMx("victim-host.example", "mx.victim-host.example", 10);
    mock_dns.addA("mx.victim-host.example", "192.0.2.23");

    // (g) Passive mode: clean host with high-entropy tracking URL path resolves HostingProvider,
    //     while a high-entropy canary subdomain host is skipped without DNS/Whodis leakage.
    stub_whodis.addResult(
        "198.51.100.70",
        makeStubIpWhodis("198.51.100.70", "198.51.100.70/32", 64517U,
                         "Origin Net G", "abuse@origin-g.example"));
    stub_whodis.addResult(
        "203.0.113.70",
        makeStubIpWhodis("203.0.113.70", "203.0.113.70/32", 64524U,
                         "Clean Promo Host LLC", "abuse@clean-promo-host.example"));
    stub_whodis.addResult(
        "203.0.113.71",
        makeStubIpWhodis("203.0.113.71", "203.0.113.71/32", 64525U,
                         "Canary Trap Host LLC", "abuse@canary-host.example"));
    mock_dns.addA("track.clean-promo.example", "203.0.113.70");
    mock_dns.addA("9f8e7d6c5b4a3210.canary-pixel.example", "203.0.113.71");
    mock_dns.addA("canary-pixel.example", "203.0.113.71");
    mock_dns.addMx("origin-g.example", "mx.origin-g.example", 10);
    mock_dns.addA("mx.origin-g.example", "192.0.2.24");
    mock_dns.addMx("clean-promo-host.example", "mx.clean-promo-host.example", 10);
    mock_dns.addA("mx.clean-promo-host.example", "192.0.2.25");
    mock_dns.addMx("canary-host.example", "mx.canary-host.example", 10);
    mock_dns.addA("mx.canary-host.example", "192.0.2.26");

    // (h) Exim/rDNS-only Received (empty injection_helo, populated injection_rdns) FCrDNS-verifies
    //     registrar, AND curated Google User Content (lh3.googleusercontent.com) routes to Google SaaS
    //     without triggering a bogus corporate registrar lookup (e.g. MarkMonitor).
    stub_whodis.addResult(
        "198.51.100.80",
        makeStubIpWhodis("198.51.100.80", "198.51.100.80/32", 64518U,
                         "Origin Net H", "abuse@origin-h.example"));
    stub_whodis.addResult(
        "exim-rdns.example",
        makeStubDomainWhodis("exim-rdns.example", "Exim Registrar LLC", "abuse@exim-registrar.example"));
    stub_whodis.addResult(
        "googleusercontent.com",
        makeStubDomainWhodis("googleusercontent.com", "Corporate Registrar Inc", "abuse@corp-reg-should-not-fire.example"));
    mock_dns.addA("mta2.exim-rdns.example", "198.51.100.80");
    mock_dns.addMx("origin-h.example", "mx.origin-h.example", 10);
    mock_dns.addA("mx.origin-h.example", "192.0.2.27");
    mock_dns.addMx("exim-registrar.example", "mx.exim-registrar.example", 10);
    mock_dns.addA("mx.exim-registrar.example", "192.0.2.28");
    mock_dns.addMx("google.com", "mx.google.example", 10);
    mock_dns.addA("mx.google.example", "192.0.2.29");
    mock_dns.addMx("corp-reg-should-not-fire.example", "mx.corp-reg.example", 10);
    mock_dns.addA("mx.corp-reg.example", "192.0.2.30");

    cli::EngineOptions opts;
    opts.data_dir = tmp.path / "data";
    opts.dns_override = &reordering_dns;
    opts.whodis_override = &stub_whodis;
    opts.auto_start_whodis = false;
    opts.evaluation_time_override = now_ts;

    cli::EngineFacade engine(opts);
    CHECK(engine.initialize());
    CHECK(engine.status().opsec_mode == core::OpSecMode::Passive);

    core::MailhostRecord mh;
    mh.kind = core::MailhostKind::DirectIngress;
    mh.label = "Test MX";
    mh.trusted_domains = {"mx.example.org"};
    mh.authserv_ids = {"mx.example.org"};
    mh.calibrated_at = now_ts;
    CHECK(engine.addMailhost(mh).has_value());

    const std::string eml_a =
        "Received: from relay-a.example ([198.51.100.11])\r\n"
        " by mx.example.org with ESMTPS id QHOSTA;\r\n"
        " " + recent_date + "\r\n"
        "From: promo@mails.spammer-a.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: Case A Distinct Web Host\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <case-a@spammer-a.example>\r\n"
        "\r\n"
        "Unsubscribe: https://mails.spammer-a.example/track/unsub/aGVsbG8td29ybGQtdHJhY2tpbmctdG9rZW4tMTIzNDU2Nzg5MA==\r\n";

    const std::string eml_b =
        "Received: from relay-b.example ([198.51.100.22])\r\n"
        " by mx.example.org with ESMTPS id QHOSTB;\r\n"
        " " + recent_date + "\r\n"
        "From: deals@mails.samebox.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: Case B Same Origin Web Host\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <case-b@samebox.example>\r\n"
        "\r\n"
        "Visit https://mails.samebox.example/offer today.\r\n";

    const std::string eml_c =
        "Received: from mta1.spammer-mta.example ([198.51.100.33])\r\n"
        " by mx.example.org with ESMTPS id QFCRDNSC;\r\n"
        " " + recent_date + "\r\n"
        "From: bulk@promo-sender.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: Case C Confirmed HELO Registrar\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <case-c@spammer-mta.example>\r\n"
        "\r\n"
        "Plain text unsolicited message with no website link.\r\n";

    const std::string eml_d =
        "Received: from mail.victim-corp.example ([198.51.100.44])\r\n"
        " by mx.example.org with ESMTPS id QSPOOFD;\r\n"
        " " + recent_date + "\r\n"
        "From: alert@promo-sender.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: Case D Spoofed HELO Victim\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <case-d@rogue.example>\r\n"
        "\r\n"
        "Plain text unsolicited message spoofing victim HELO.\r\n";

    const std::string eml_e1 =
        "Return-Path: <bounce@unrelated-fail.example>\r\n"
        "Received: from relay-e1.example ([198.51.100.51])\r\n"
        " by mx.example.org with ESMTPS id QSPFE1;\r\n"
        " " + recent_date + "\r\n"
        "From: promo@mails.spammer-e1.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: Case E1 Unrelated Return-Path SPF Fail\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <case-e1@spammer-e1.example>\r\n"
        "\r\n"
        "Visit https://mails.spammer-e1.example/promo today.\r\n";

    const std::string eml_e2 =
        "Return-Path: <bounce@unrelated-softfail.example>\r\n"
        "Received: from relay-e2.example ([198.51.100.52])\r\n"
        " by mx.example.org with ESMTPS id QSPFE2;\r\n"
        " " + recent_date + "\r\n"
        "From: offers@mails.spammer-e2.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: Case E2 Unrelated Return-Path SPF SoftFail\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <case-e2@spammer-e2.example>\r\n"
        "\r\n"
        "Visit https://mails.spammer-e2.example/deals today.\r\n";

    const std::string eml_f =
        "Return-Path: <bounce@spoof-sender.example>\r\n"
        "Received: from relay-f.example ([198.51.100.60])\r\n"
        " by mx.example.org with ESMTPS id QDMARCF;\r\n"
        " " + recent_date + "\r\n"
        "From: security@victim-brand.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: Case F Spoofed From DMARC Fail\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <case-f@spoof-sender.example>\r\n"
        "\r\n"
        "Verify your account at https://www.victim-brand.example/login immediately.\r\n";

    const std::string eml_g =
        "Received: from relay-g.example ([198.51.100.70])\r\n"
        " by mx.example.org with ESMTPS id QCANARYG;\r\n"
        " " + recent_date + "\r\n"
        "From: newsletter@promo-sender.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: Case G Passive Canary Subdomain vs Tracking Path\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <case-g@clean-promo.example>\r\n"
        "\r\n"
        "Beacon: https://9f8e7d6c5b4a3210.canary-pixel.example/open.gif\r\n"
        "Offer: https://track.clean-promo.example/c/9f8e7d6c5b4a3210fedcba9876543210/unsub?tok=aGVsbG8td29ybGQtdHJhY2tpbmctdG9rZW4tMTIzNDU2Nzg5MA==\r\n";

    const std::string eml_h =
        "Received: from [198.51.100.80] (mta2.exim-rdns.example [198.51.100.80])\r\n"
        " by mx.example.org with ESMTPS id QRDNSH;\r\n"
        " " + recent_date + "\r\n"
        "From: promo@promo-sender.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: Case H Exim rDNS FCrDNS and Google UserContent SaaS\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <case-h@exim-rdns.example>\r\n"
        "\r\n"
        "Logo: https://lh3.googleusercontent.com/d/synthetic_asset_id_12345\r\n";

    engine.ingestRawBytes(eml_a, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_b, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_c, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_d, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_e1, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_e2, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_f, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_g, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_h, core::IngestSource::Cli);
    CHECK(engine.waitUntilIdle(15s));

    // Only the 9 origin IPs should increment total_ip_lookups (not the distinct hosting IPs).
    CHECK(engine.whodisMetrics().total_ip_lookups == 9U);

    const auto rows = engine.listRowSummaries();
    CHECK(rows.size() == 9U);

    bool verified_a = false;
    bool verified_b = false;
    bool verified_c = false;
    bool verified_d = false;
    bool verified_e1 = false;
    bool verified_e2 = false;
    bool verified_f = false;
    bool verified_g = false;
    bool verified_h = false;

    for (const auto& row : rows) {
        const auto detail = engine.getMessageDetail(row.msg_id);
        CHECK(detail.has_value());
        if (!detail.has_value()) {
            continue;
        }

        if (row.subject_utf8 == "Case A Distinct Web Host") {
            verified_a = true;
            bool saw_origin = false;
            bool saw_hosting = false;
            for (const auto& t : detail->targets) {
                if (t.role == core::TargetRole::OriginNetwork &&
                    t.abuse_contact == "abuse@origin-transit.example") {
                    saw_origin = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                } else if (t.role == core::TargetRole::HostingProvider &&
                           t.abuse_contact == "abuse@cloudweb-host.example") {
                    saw_hosting = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                    CHECK(t.evidence_class == core::EvidenceClass::ClassB_CryptoOrAuthoritative);
                    CHECK(t.operator_name.find("CloudWeb Hosting Inc") != std::string::npos);
                    CHECK(t.operator_name.find("Hosts mails.spammer-a.example @ 203.0.113.44") !=
                          std::string::npos);
                }
            }
            CHECK(saw_origin);
            CHECK(saw_hosting);
        } else if (row.subject_utf8 == "Case B Same Origin Web Host") {
            verified_b = true;
            bool saw_origin = false;
            std::size_t hosting_count = 0;
            for (const auto& t : detail->targets) {
                if (t.role == core::TargetRole::OriginNetwork &&
                    t.abuse_contact == "abuse@sharedbox-host.example") {
                    saw_origin = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                    CHECK(t.operator_name.find("Shared Box Hosting LLC") != std::string::npos);
                    CHECK(t.operator_name.find("198.51.100.22") != std::string::npos);
                    CHECK(t.operator_name.find("hosts mails.samebox.example, samebox.example") !=
                          std::string::npos);
                } else if (t.role == core::TargetRole::HostingProvider) {
                    ++hosting_count;
                }
            }
            CHECK(saw_origin);
            CHECK(hosting_count == 0U);
        } else if (row.subject_utf8 == "Case C Confirmed HELO Registrar") {
            verified_c = true;
            bool saw_origin = false;
            bool saw_fcrdns_registrar = false;
            for (const auto& t : detail->targets) {
                if (t.role == core::TargetRole::OriginNetwork &&
                    t.abuse_contact == "abuse@bulk-transit.example") {
                    saw_origin = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                } else if (t.role == core::TargetRole::Registrar &&
                           t.abuse_contact == "abuse@acme-registrar.example") {
                    saw_fcrdns_registrar = true;
                    CHECK(t.decision_state == core::DecisionState::ReviewHold);
                    CHECK(t.reasons_json.find("ICANN_DNS_ABUSE_PHISHING_ONLY_HOLD") != std::string::npos);
                    CHECK(t.operator_name.find("Acme Domain Registrar") != std::string::npos);
                    CHECK(t.operator_name.find("spammer-mta.example") != std::string::npos);
                }
            }
            CHECK(saw_origin);
            CHECK(saw_fcrdns_registrar);
        } else if (row.subject_utf8 == "Case D Spoofed HELO Victim") {
            verified_d = true;
            bool saw_origin = false;
            bool saw_victim_target = false;
            for (const auto& t : detail->targets) {
                if (t.role == core::TargetRole::OriginNetwork &&
                    t.abuse_contact == "abuse@rogue-sender.example") {
                    saw_origin = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                }
                const std::string op_low = core::toLowerAscii(t.operator_name);
                const std::string contact_low = core::toLowerAscii(t.abuse_contact);
                if (op_low.find("victim") != std::string::npos ||
                    contact_low.find("victim") != std::string::npos) {
                    saw_victim_target = true;
                }
            }
            CHECK(saw_origin);
            CHECK(!saw_victim_target);
        } else if (row.subject_utf8 == "Case E1 Unrelated Return-Path SPF Fail") {
            verified_e1 = true;
            CHECK(detail->auth.spf_verdict == core::AuthVerdict::Fail);
            CHECK(detail->auth.spf_domain == "unrelated-fail.example");
            bool saw_origin = false;
            bool saw_hosting = false;
            for (const auto& t : detail->targets) {
                if (t.role == core::TargetRole::OriginNetwork &&
                    t.abuse_contact == "abuse@origin-e1.example") {
                    saw_origin = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                } else if (t.role == core::TargetRole::HostingProvider &&
                           t.abuse_contact == "abuse@hosting-e1.example") {
                    saw_hosting = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                    CHECK(t.operator_name.find("WebHost E1 Corp") != std::string::npos);
                    CHECK(t.operator_name.find("Hosts mails.spammer-e1.example @ 203.0.113.51") !=
                          std::string::npos);
                }
            }
            CHECK(saw_origin);
            CHECK(saw_hosting);
        } else if (row.subject_utf8 == "Case E2 Unrelated Return-Path SPF SoftFail") {
            verified_e2 = true;
            CHECK(detail->auth.spf_verdict == core::AuthVerdict::SoftFail);
            CHECK(detail->auth.spf_domain == "unrelated-softfail.example");
            bool saw_origin = false;
            bool saw_hosting = false;
            for (const auto& t : detail->targets) {
                if (t.role == core::TargetRole::OriginNetwork &&
                    t.abuse_contact == "abuse@origin-e2.example") {
                    saw_origin = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                } else if (t.role == core::TargetRole::HostingProvider &&
                           t.abuse_contact == "abuse@hosting-e2.example") {
                    saw_hosting = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                    CHECK(t.operator_name.find("WebHost E2 Corp") != std::string::npos);
                    CHECK(t.operator_name.find("Hosts mails.spammer-e2.example @ 203.0.113.52") !=
                          std::string::npos);
                }
            }
            CHECK(saw_origin);
            CHECK(saw_hosting);
        } else if (row.subject_utf8 == "Case F Spoofed From DMARC Fail") {
            verified_f = true;
            CHECK(detail->auth.dmarc_verdict == core::AuthVerdict::Fail);
            bool saw_origin = false;
            std::size_t hosting_count = 0;
            bool saw_victim_host = false;
            for (const auto& t : detail->targets) {
                if (t.role == core::TargetRole::OriginNetwork &&
                    t.abuse_contact == "abuse@origin-f.example") {
                    saw_origin = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                }
                if (t.role == core::TargetRole::HostingProvider) {
                    ++hosting_count;
                }
                const std::string op_low = core::toLowerAscii(t.operator_name);
                const std::string contact_low = core::toLowerAscii(t.abuse_contact);
                if (op_low.find("victim") != std::string::npos ||
                    contact_low.find("victim") != std::string::npos) {
                    saw_victim_host = true;
                }
            }
            CHECK(saw_origin);
            CHECK(hosting_count == 0U);
            CHECK(!saw_victim_host);
        } else if (row.subject_utf8 == "Case G Passive Canary Subdomain vs Tracking Path") {
            verified_g = true;
            bool saw_origin = false;
            bool saw_clean_hosting = false;
            bool saw_canary_hosting = false;
            for (const auto& t : detail->targets) {
                if (t.role == core::TargetRole::OriginNetwork &&
                    t.abuse_contact == "abuse@origin-g.example") {
                    saw_origin = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                } else if (t.role == core::TargetRole::HostingProvider &&
                           t.abuse_contact == "abuse@clean-promo-host.example") {
                    saw_clean_hosting = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                    CHECK(t.operator_name.find("Clean Promo Host LLC") != std::string::npos);
                    CHECK(t.operator_name.find("Hosts track.clean-promo.example @ 203.0.113.70") !=
                          std::string::npos);
                } else if (t.abuse_contact == "abuse@canary-host.example" ||
                           t.operator_name.find("203.0.113.71") != std::string::npos) {
                    saw_canary_hosting = true;
                }
            }
            CHECK(saw_origin);
            CHECK(saw_clean_hosting);
            CHECK(!saw_canary_hosting);
        } else if (row.subject_utf8 == "Case H Exim rDNS FCrDNS and Google UserContent SaaS") {
            verified_h = true;
            bool saw_origin = false;
            bool saw_exim_rdns_registrar = false;
            bool saw_google_saas = false;
            bool saw_corp_registrar = false;
            for (const auto& t : detail->targets) {
                if (t.role == core::TargetRole::OriginNetwork &&
                    t.abuse_contact == "abuse@origin-h.example") {
                    saw_origin = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                } else if (t.role == core::TargetRole::Registrar &&
                           t.abuse_contact == "abuse@exim-registrar.example") {
                    saw_exim_rdns_registrar = true;
                    CHECK(t.decision_state == core::DecisionState::ReviewHold);
                    CHECK(t.reasons_json.find("ICANN_DNS_ABUSE_PHISHING_ONLY_HOLD") != std::string::npos);
                    CHECK(t.operator_name.find("Exim Registrar LLC") != std::string::npos);
                    CHECK(t.operator_name.find("exim-rdns.example") != std::string::npos);
                } else if (t.role == core::TargetRole::SaasBackend &&
                           t.abuse_contact == "abuse@google.com") {
                    saw_google_saas = true;
                    CHECK(engine.reportPortal(t) != "https://support.google.com/mail/contact/abuse");
                    CHECK(t.decision_state == core::DecisionState::Approved);
                    CHECK(t.operator_name.find("Google LLC") != std::string::npos);
                } else if (t.abuse_contact == "abuse@corp-reg-should-not-fire.example") {
                    saw_corp_registrar = true;
                }
            }
            CHECK(saw_origin);
            CHECK(saw_exim_rdns_registrar);
            CHECK(saw_google_saas);
            CHECK(!saw_corp_registrar);
        }
    }

    CHECK(verified_a);
    CHECK(verified_b);
    CHECK(verified_c);
    CHECK(verified_d);
    CHECK(verified_e1);
    CHECK(verified_e2);
    CHECK(verified_f);
    CHECK(verified_g);
    CHECK(verified_h);
    CHECK(!stub_whodis.wasQueried("victim-corp.example"));
    CHECK(!stub_whodis.wasQueried("googleusercontent.com"));
    CHECK(!mock_dns.queriedContaining("9f8e7d6c5b4a3210"));
    CHECK(!mock_dns.queriedContaining("canary-pixel.example"));
    CHECK(!stub_whodis.wasQueried("203.0.113.71"));

    engine.shutdown();
}

// --- Test (h): Tracking-Token Registrar Recovery, Zero-Config Recipient Self-Report Guard,
//               NDR Backscatter Safety, M365 Corroboration & Same-Operator Consolidation,
//               Hosting+Registrar Role Merge, and 14-Day Interactive Pre-Approval ---
void testCorpusAttributionConsolidationAndUxGaps() {
    std::cout << "[RUN] testCorpusAttributionConsolidationAndUxGaps\n";

    TempDir tmp("corpus_ux_gaps");
    const int64_t now_ts = nowUnixUtc();
    const std::string recent_date = dispatch::formatRfc5322UtcDate(now_ts - 120);
    const std::string five_days_ago = dispatch::formatRfc5322UtcDate(now_ts - (5LL * 86400LL));
    const std::string twenty_days_ago = dispatch::formatRfc5322UtcDate(now_ts - (20LL * 86400LL));

    test::MockDnsResolver mock_dns;
    StubWhodisClient stub_whodis;

    // 1. Tracking-token URL on clean host recovers payload domain registrar,
    //    while high-entropy canary subdomain suppresses both host & apex.
    stub_whodis.addResult(
        "198.51.100.81",
        makeStubIpWhodis("198.51.100.81", "198.51.100.81/32", 64541U,
                         "Origin Net Track", "abuse@origin-track.example"));
    stub_whodis.addResult(
        "203.0.113.81",
        makeStubIpWhodis("203.0.113.81", "203.0.113.81/32", 64551U,
                         "Track WebHost LLC", "abuse@track-host.example"));
    stub_whodis.addResult(
        "track-spam.example",
        makeStubDomainWhodis("track-spam.example", "Track Registrar Inc", "abuse@track-registrar.example"));
    stub_whodis.addResult(
        "secret-canary.example",
        makeStubDomainWhodis("secret-canary.example", "Canary Reg Inc", "abuse@canary-reg.example"));
    mock_dns.addA("click.track-spam.example", "203.0.113.81");
    mock_dns.addA("track-spam.example", "203.0.113.81");
    mock_dns.addMx("origin-track.example", "mx.origin-track.example", 10);
    mock_dns.addA("mx.origin-track.example", "192.0.2.41");
    mock_dns.addMx("track-host.example", "mx.track-host.example", 10);
    mock_dns.addA("mx.track-host.example", "192.0.2.42");
    mock_dns.addMx("track-registrar.example", "mx.track-registrar.example", 10);
    mock_dns.addA("mx.track-registrar.example", "192.0.2.43");

    // 2. Zero-config recipient_domain self-report guard (victim-own.example never queried/reported)
    stub_whodis.addResult(
        "198.51.100.82",
        makeStubIpWhodis("198.51.100.82", "198.51.100.82/32", 64542U,
                         "Origin Net Recip", "abuse@origin-recip.example"));
    stub_whodis.addResult(
        "victim-own.example",
        makeStubDomainWhodis("victim-own.example", "Victim Own Reg", "abuse@victim-own-reg.example"));
    stub_whodis.addResult(
        "evil-promo.example",
        makeStubDomainWhodis("evil-promo.example", "Evil Promo Reg", "abuse@evil-promo-reg.example"));
    mock_dns.addA("portal.victim-own.example", "203.0.113.82");
    mock_dns.addA("victim-own.example", "203.0.113.82");
    mock_dns.addMx("origin-recip.example", "mx.origin-recip.example", 10);
    mock_dns.addA("mx.origin-recip.example", "192.0.2.44");
    mock_dns.addMx("victim-own-reg.example", "mx.victim-own-reg.example", 10);
    mock_dns.addA("mx.victim-own-reg.example", "192.0.2.45");
    mock_dns.addMx("evil-promo-reg.example", "mx.evil-promo-reg.example", 10);
    mock_dns.addA("mx.evil-promo-reg.example", "192.0.2.46");

    // 3. Backscatter / NDR bounce: skip outer bouncing victim MTA + clear forwarder hold,
    //    approve embedded SaaS & website spam payloads.
    stub_whodis.addResult(
        "198.51.100.83",
        makeStubIpWhodis("198.51.100.83", "198.51.100.83/32", 64543U,
                         "Innocent Bouncing ISP", "abuse@bouncing-victim-isp.example"));
    stub_whodis.addResult(
        "ndr-spam-site.example",
        makeStubDomainWhodis("ndr-spam-site.example", "NDR Spam Registrar", "abuse@ndr-reg.example"));
    mock_dns.addMx("bouncing-victim-isp.example", "mx.bouncing-victim-isp.example", 10);
    mock_dns.addA("mx.bouncing-victim-isp.example", "192.0.2.47");
    mock_dns.addMx("calendly.com", "mx.calendly.example", 10);
    mock_dns.addA("mx.calendly.example", "192.0.2.48");
    mock_dns.addMx("ndr-reg.example", "mx.ndr-reg.example", 10);
    mock_dns.addA("mx.ndr-reg.example", "192.0.2.49");

    // 4A. Real M365 IP + m365 header + SPF PermError -> corroborated & consolidated into ONE
    //     junk@office365.microsoft.com Class A target with IP + Acct!
    stub_whodis.addResult(
        "198.51.100.84",
        makeStubIpWhodis("198.51.100.84", "198.51.100.84/32", 8075U,
                         "Microsoft Corporation", "abuse@microsoft.com"));
    mock_dns.addTxt("broken-spf.example", "v=spf1 include:broken-spf.example -all");
    mock_dns.addMx("microsoft.com", "mx.microsoft.example", 10);
    mock_dns.addMx("office365.microsoft.com", "mx.microsoft.example", 10);
    mock_dns.addA("mx.microsoft.example", "192.0.2.50");

    // 4B. Spoofed M365 X-header from unrelated rogue IP + SPF PermError -> NOT corroborated!
    stub_whodis.addResult(
        "198.51.100.85",
        makeStubIpWhodis("198.51.100.85", "198.51.100.85/32", 64545U,
                         "Rogue Bulletproof Net", "abuse@rogue-bp.example"));
    mock_dns.addMx("rogue-bp.example", "mx.rogue-bp.example", 10);
    mock_dns.addA("mx.rogue-bp.example", "192.0.2.52");

    // 4C. Duplicate verified-operator HostingProvider dedup (prefer curated abuse@amazonaws.com)
    //     + HostingProvider & Registrar exact-contact merge preserving both roles (GoDaddy)
    stub_whodis.addResult(
        "198.51.100.86",
        makeStubIpWhodis("198.51.100.86", "198.51.100.86/32", 64546U,
                         "Origin Net Consolidate", "abuse@origin-consol.example"));
    stub_whodis.addResult(
        "203.0.113.86",
        makeStubIpWhodis("203.0.113.86", "203.0.113.86/32", 16509U,
                         "Amazon Web Services", "ec2-alt@amazonaws.com"));
    stub_whodis.addResult(
        "203.0.113.87",
        makeStubIpWhodis("203.0.113.87", "203.0.113.87/32", 16509U,
                         "Amazon Web Services", "abuse@amazonaws.com"));
    stub_whodis.addResult(
        "203.0.113.88",
        makeStubIpWhodis("203.0.113.88", "203.0.113.88/32", 26496U,
                         "GoDaddy", "abuse@godaddy.com"));
    stub_whodis.addResult(
        "both-role.example",
        makeStubDomainWhodis("both-role.example", "GoDaddy.com, LLC", "abuse@godaddy.com"));
    mock_dns.addA("cdn1.aws-dup.example", "203.0.113.86");
    mock_dns.addA("cdn2.aws-dup.example", "203.0.113.87");
    mock_dns.addA("www.both-role.example", "203.0.113.88");
    mock_dns.addMx("origin-consol.example", "mx.origin-consol.example", 10);
    mock_dns.addA("mx.origin-consol.example", "192.0.2.53");
    mock_dns.addMx("amazonaws.com", "mx.amazonaws.example", 10);
    mock_dns.addA("mx.amazonaws.example", "192.0.2.54");
    mock_dns.addMx("godaddy.com", "mx.godaddy.example", 10);
    mock_dns.addA("mx.godaddy.example", "192.0.2.55");

    // 5. 5-day-old UserConfirmed (pre-approved) vs 20-day-old UserConfirmed (REVIEW_HOLD)
    //    vs 5-day-old CuratedFolder (REVIEW_HOLD)
    stub_whodis.addResult(
        "198.51.100.89",
        makeStubIpWhodis("198.51.100.89", "198.51.100.89/32", 64549U,
                         "Aging Origin Net", "abuse@aging-origin.example"));
    stub_whodis.addResult(
        "aging-spam.example",
        makeStubDomainWhodis("aging-spam.example", "Aging Registrar LLC", "abuse@aging-reg.example"));
    mock_dns.addMx("aging-origin.example", "mx.aging-origin.example", 10);
    mock_dns.addA("mx.aging-origin.example", "192.0.2.56");
    mock_dns.addMx("aging-reg.example", "mx.aging-reg.example", 10);
    mock_dns.addA("mx.aging-reg.example", "192.0.2.57");

    cli::EngineOptions opts;
    opts.data_dir = tmp.path / "data";
    opts.dns_override = &mock_dns;
    opts.whodis_override = &stub_whodis;
    opts.auto_start_whodis = false;
    opts.evaluation_time_override = now_ts;

    cli::EngineFacade engine(opts);
    CHECK(engine.initialize());
    CHECK(engine.listMailhosts().empty());
    CHECK(engine.listUserIdentities().empty());

    // Add DirectIngress mailhost for mx.example.org (note: victim-own.example is NOT added!)
    core::MailhostRecord mh;
    mh.kind = core::MailhostKind::DirectIngress;
    mh.label = "Test MX";
    mh.trusted_domains = {"mx.example.org"};
    mh.authserv_ids = {"mx.example.org"};
    mh.calibrated_at = now_ts;
    CHECK(engine.addMailhost(mh).has_value());

    const std::string eml_track =
        "Received: from relay.track-spam.example ([198.51.100.81])\r\n"
        " by mx.example.org with ESMTPS id QTRK81;\r\n"
        " " + recent_date + "\r\n"
        "From: newsletter@unrelated-sender.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: Gap1a Tracking Token Registrar\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <gap1a@unrelated-sender.example>\r\n"
        "\r\n"
        "Click: https://click.track-spam.example/r/9f8e7d6c5b4a3210fedcba9876543210?tok=aGVsbG8td29ybGQtdHJhY2tpbmctdG9rZW4tMTIzNDU2Nzg5MA==\r\n"
        "Pixel: https://a1b2c3d4e5f60708.secret-canary.example/open.gif\r\n";

    const std::string eml_recip_guard =
        "Delivered-To: alice@victim-own.example\r\n"
        "Received: from mailer.evil-promo.example ([198.51.100.82])\r\n"
        " by mx.example.org with ESMTPS id QREC82;\r\n"
        " " + recent_date + "\r\n"
        "From: billing@evil-promo.example\r\n"
        "To: alice@victim-own.example\r\n"
        "Subject: Gap1b Recipient Self-Report Guard\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <gap1b@evil-promo.example>\r\n"
        "\r\n"
        "Your portal https://portal.victim-own.example/pay and https://victim-own.example/home\r\n"
        "Offer: https://evil-promo.example/deal\r\n";

    const std::string eml_ndr =
        "Return-Path: <>\r\n"
        "Received: from mail.bouncing-victim.example ([198.51.100.83])\r\n"
        " by mx.example.org with ESMTPS id QNDR83;\r\n"
        " " + recent_date + "\r\n"
        "X-Forwarded-To: srs0=abcd=ef=bouncing-victim.example=user@fwd.example\r\n"
        "From: MAILER-DAEMON@bouncing-victim.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: Gap2 Undelivered Mail Returned to Sender\r\n"
        "Date: " + recent_date + "\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/report; report-type=delivery-status; boundary=\"NDR_BND_83\"\r\n"
        "\r\n"
        "--NDR_BND_83\r\n"
        "Content-Type: text/plain\r\n\r\n"
        "Delivery to recipient failed permanently.\r\n"
        "--NDR_BND_83\r\n"
        "Content-Type: message/delivery-status\r\n\r\n"
        "Reporting-MTA: dns; mail.bouncing-victim.example\r\n"
        "Action: failed\r\n"
        "Status: 5.1.1\r\n"
        "--NDR_BND_83\r\n"
        "Content-Type: message/rfc822\r\n\r\n"
        "From: spammer@ndr-spam-site.example\r\n"
        "To: innocent@bouncing-victim.example\r\n"
        "Subject: Embedded Backscatter Spam\r\n\r\n"
        "Book call: https://calendly.com/backscatter-spammer/30min\r\n"
        "Site: https://ndr-spam-site.example/offer\r\n"
        "--NDR_BND_83--\r\n";

    const std::string eml_m365_ok =
        "Return-Path: <bounce@broken-spf.example>\r\n"
        "Received: from mail-nam01.outbound.protection.outlook.com ([198.51.100.84])\r\n"
        " by mx.example.org with ESMTPS id QM36584;\r\n"
        " " + recent_date + "\r\n"
        "From: deals@broken-spf.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: Gap34a M365 Corroborated Consolidated\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <gap34a@broken-spf.example>\r\n"
        "X-MS-Exchange-CrossTenant-Id: 11112222-3333-4444-5555-666677778888\r\n"
        "\r\n"
        "Unsolicited M365 tenant spam with broken SPF.\r\n";

    const std::string eml_m365_spoof =
        "Return-Path: <bounce@broken-spf.example>\r\n"
        "Received: from rogue.bulletproof.example ([198.51.100.85])\r\n"
        " by mx.example.org with ESMTPS id QSPOOF85;\r\n"
        " " + recent_date + "\r\n"
        "From: deals@broken-spf.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: Gap3 Spoofed M365 Header Unrelated IP\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <gap3spoof@broken-spf.example>\r\n"
        "X-MS-Exchange-CrossTenant-Id: deadbeef-0000-0000-0000-000000000000\r\n"
        "\r\n"
        "Forged X-MS-Exchange header from unrelated rogue IP.\r\n";

    const std::string eml_consol_hosting =
        "Received: from mta.origin-consol.example ([198.51.100.86])\r\n"
        " by mx.example.org with ESMTPS id QCON86;\r\n"
        " " + recent_date + "\r\n"
        "From: sales@origin-consol.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: Gap4bc Hosting Dedup And Registrar Role Merge\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <gap4bc@origin-consol.example>\r\n"
        "\r\n"
        "A1: https://cdn1.aws-dup.example/a\r\n"
        "A2: https://cdn2.aws-dup.example/b\r\n"
        "GD: https://www.both-role.example/promo\r\n";

    const std::string eml_5d_user =
        "Received: from mta.aging-spam.example ([198.51.100.89])\r\n"
        " by mx.example.org with ESMTPS id QAGE5D;\r\n"
        " " + five_days_ago + "\r\n"
        "From: bulk@aging-spam.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: Gap5 Five Day Old UserConfirmed\r\n"
        "Date: " + five_days_ago + "\r\n"
        "Message-ID: <gap5-5d@aging-spam.example>\r\n"
        "\r\n"
        "Visit https://aging-spam.example/offer\r\n";

    const std::string eml_20d_user =
        "Received: from mta.aging-spam.example ([198.51.100.89])\r\n"
        " by mx.example.org with ESMTPS id QAGE20D;\r\n"
        " " + twenty_days_ago + "\r\n"
        "From: bulk@aging-spam.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: Gap5 Twenty Day Old UserConfirmed\r\n"
        "Date: " + twenty_days_ago + "\r\n"
        "Message-ID: <gap5-20d@aging-spam.example>\r\n"
        "\r\n"
        "Visit https://aging-spam.example/old-offer\r\n";

    const std::string eml_5d_curated =
        "Received: from mta.aging-spam.example ([198.51.100.89])\r\n"
        " by mx.example.org with ESMTPS id QAGE5DCUR;\r\n"
        " " + five_days_ago + "\r\n"
        "From: bulk@aging-spam.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: Gap5 Five Day Old CuratedFolder\r\n"
        "Date: " + five_days_ago + "\r\n"
        "Message-ID: <gap5-5d-cur@aging-spam.example>\r\n"
        "\r\n"
        "Visit https://aging-spam.example/curated-offer\r\n";

    engine.ingestRawBytes(eml_track, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_recip_guard, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_ndr, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_m365_ok, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_m365_spoof, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_consol_hosting, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_5d_user, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_20d_user, core::IngestSource::Cli);
    engine.ingestRawBytesWithTrust(
        eml_5d_curated, core::IngestSource::ImapPull, core::IngestOriginTrust::CuratedFolder);
    CHECK(engine.waitUntilIdle(15s));

    // Auto-Send remains strictly locked throughout!
    CHECK(!engine.canEnableAutoSend(0));

    const auto rows = engine.listRowSummaries();
    CHECK(rows.size() == 9U);

    bool ok_track = false;
    bool ok_recip = false;
    bool ok_ndr = false;
    bool ok_m365 = false;
    bool ok_m365_spoof = false;
    bool ok_consol = false;
    bool ok_5d = false;
    bool ok_20d = false;
    bool ok_5d_cur = false;

    for (const auto& row : rows) {
        const auto detail = engine.getMessageDetail(row.msg_id);
        CHECK(detail.has_value());
        if (!detail.has_value()) continue;

        if (row.subject_utf8 == "Gap1a Tracking Token Registrar") {
            ok_track = true;
            bool saw_registrar = false;
            bool saw_hosting = false;
            for (const auto& t : detail->targets) {
                if (t.role == core::TargetRole::Registrar &&
                    t.abuse_contact == "abuse@track-registrar.example") {
                    saw_registrar = true;
                    CHECK(t.decision_state == core::DecisionState::ReviewHold);
                    CHECK(t.reasons_json.find("ICANN_DNS_ABUSE_PHISHING_ONLY_HOLD") != std::string::npos);
                } else if (t.role == core::TargetRole::HostingProvider &&
                           t.abuse_contact == "abuse@track-host.example") {
                    saw_hosting = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                }
                CHECK(t.abuse_contact != "abuse@canary-reg.example");
            }
            CHECK(saw_registrar);
            CHECK(saw_hosting);
        } else if (row.subject_utf8 == "Gap1b Recipient Self-Report Guard") {
            ok_recip = true;
            bool saw_evil_reg = false;
            bool saw_victim_own = false;
            for (const auto& t : detail->targets) {
                if (t.role == core::TargetRole::Registrar &&
                    t.abuse_contact == "abuse@evil-promo-reg.example") {
                    saw_evil_reg = true;
                    CHECK(t.decision_state == core::DecisionState::ReviewHold);
                    CHECK(t.reasons_json.find("ICANN_DNS_ABUSE_PHISHING_ONLY_HOLD") != std::string::npos);
                }
                if (t.abuse_contact == "abuse@victim-own-reg.example" ||
                    core::toLowerAscii(t.operator_name).find("victim-own") != std::string::npos) {
                    saw_victim_own = true;
                }
            }
            CHECK(saw_evil_reg);
            CHECK(!saw_victim_own);
        } else if (row.subject_utf8 == "Gap2 Undelivered Mail Returned to Sender") {
            ok_ndr = true;
            CHECK(row.injection_ip.empty());
            CHECK(detail->message.injection_ip.empty());
            for (const auto& art : detail->artifacts) {
                CHECK(!(art.kind == core::ArtifactKind::IpAddress &&
                        art.canonical_value == "198.51.100.83"));
            }
            bool saw_outer_origin = false;
            bool saw_outer_esp = false;
            bool saw_calendly = false;
            bool saw_ndr_reg = false;
            for (const auto& t : detail->targets) {
                if (t.role == core::TargetRole::OriginNetwork ||
                    t.abuse_contact == "abuse@bouncing-victim-isp.example") {
                    saw_outer_origin = true;
                }
                if (t.role == core::TargetRole::EspOperator) {
                    saw_outer_esp = true;
                }
                if (t.role == core::TargetRole::SaasBackend &&
                    t.abuse_contact == "trust@calendly.com") {
                    saw_calendly = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                    const auto arf = engine.buildArfForTarget(t.id);
                    CHECK(arf.ok);
                    CHECK(arf.part2_feedback_report.find("Source-IP:") == std::string::npos);
                    CHECK(arf.part2_feedback_report.find("198.51.100.83") == std::string::npos);
                    CHECK(arf.part1_brief.find("198.51.100.83") == std::string::npos);
                }
                if (t.role == core::TargetRole::Registrar &&
                    t.abuse_contact == "abuse@ndr-reg.example") {
                    saw_ndr_reg = true;
                    CHECK(t.decision_state == core::DecisionState::ReviewHold);
                    CHECK(t.reasons_json.find("ICANN_DNS_ABUSE_PHISHING_ONLY_HOLD") != std::string::npos);
                }
            }
            CHECK(!saw_outer_origin);
            CHECK(!saw_outer_esp);
            CHECK(saw_calendly);
            CHECK(saw_ndr_reg);
        } else if (row.subject_utf8 == "Gap34a M365 Corroborated Consolidated") {
            ok_m365 = true;
            CHECK(detail->auth.spf_verdict == core::AuthVerdict::PermError);
            std::size_t ms_targets = 0;
            for (const auto& t : detail->targets) {
                if (t.abuse_contact.find("microsoft.com") != std::string::npos) {
                    ++ms_targets;
                    CHECK(t.abuse_contact == "junk@office365.microsoft.com");
                    CHECK(t.evidence_class == core::EvidenceClass::ClassA_TrustedIngress);
                    CHECK(t.confidence >= 0.97);
                    CHECK(t.decision_state == core::DecisionState::Approved);
                    CHECK(t.operator_name.find("Microsoft 365 / Exchange Online") != std::string::npos);
                    CHECK(t.operator_name.find("198.51.100.84") != std::string::npos);
                    CHECK(t.operator_name.find("11112222-3333-4444-5555-666677778888") != std::string::npos);
                }
            }
            CHECK(ms_targets == 1U);
        } else if (row.subject_utf8 == "Gap3 Spoofed M365 Header Unrelated IP") {
            ok_m365_spoof = true;
            CHECK(detail->auth.spf_verdict == core::AuthVerdict::PermError);
            bool saw_rogue = false;
            bool saw_spoof_approved = false;
            for (const auto& t : detail->targets) {
                if (t.abuse_contact == "abuse@rogue-bp.example") {
                    saw_rogue = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                } else if (t.abuse_contact == "junk@office365.microsoft.com") {
                    CHECK(t.evidence_class == core::EvidenceClass::ClassC_Unauthenticated);
                    CHECK(t.decision_state == core::DecisionState::ReviewHold);
                    if (t.decision_state == core::DecisionState::Approved) {
                        saw_spoof_approved = true;
                    }
                }
            }
            CHECK(saw_rogue);
            CHECK(!saw_spoof_approved);
        } else if (row.subject_utf8 == "Gap4bc Hosting Dedup And Registrar Role Merge") {
            ok_consol = true;
            std::size_t aws_count = 0;
            bool saw_aws_curated = false;
            std::size_t gd_count = 0;
            bool saw_gd_both_roles = false;
            for (const auto& t : detail->targets) {
                if (t.abuse_contact.find("amazonaws.com") != std::string::npos) {
                    ++aws_count;
                    if (t.abuse_contact == "abuse@amazonaws.com") {
                        saw_aws_curated = true;
                    }
                } else if (t.abuse_contact == "abuse@godaddy.com") {
                    ++gd_count;
                    if (t.operator_name.find("Hosts & Registers") != std::string::npos ||
                        t.operator_name.find("Registrar") != std::string::npos) {
                        saw_gd_both_roles = true;
                    }
                }
            }
            CHECK(aws_count == 1U);
            CHECK(saw_aws_curated);
            CHECK(gd_count == 1U);
            CHECK(saw_gd_both_roles);
        } else if (row.subject_utf8 == "Gap5 Five Day Old UserConfirmed") {
            ok_5d = true;
            bool saw_origin_approved = false;
            bool saw_reg_held = false;
            for (const auto& t : detail->targets) {
                CHECK((t.eligibility_flags & forensics::EligibilityFlags::kFlagAutoSendAllowed) == 0ULL);
                if (t.role == core::TargetRole::OriginNetwork &&
                    t.abuse_contact == "abuse@aging-origin.example") {
                    CHECK(t.decision_state == core::DecisionState::Approved);
                    CHECK(t.confidence >= 0.85);
                    saw_origin_approved = true;
                } else if (t.role == core::TargetRole::Registrar &&
                           t.abuse_contact == "abuse@aging-reg.example") {
                    CHECK(t.decision_state == core::DecisionState::ReviewHold);
                    CHECK(t.reasons_json.find("ICANN_DNS_ABUSE_PHISHING_ONLY_HOLD") != std::string::npos);
                    saw_reg_held = true;
                }
            }
            CHECK(saw_origin_approved);
            CHECK(saw_reg_held);
        } else if (row.subject_utf8 == "Gap5 Twenty Day Old UserConfirmed") {
            ok_20d = true;
            CHECK(!detail->targets.empty());
            for (const auto& t : detail->targets) {
                CHECK(t.decision_state == core::DecisionState::ReviewHold);
            }
        } else if (row.subject_utf8 == "Gap5 Five Day Old CuratedFolder") {
            ok_5d_cur = true;
            CHECK(!detail->targets.empty());
            for (const auto& t : detail->targets) {
                CHECK(t.decision_state == core::DecisionState::ReviewHold);
            }
        }
    }

    CHECK(ok_track);
    CHECK(ok_recip);
    CHECK(ok_ndr);
    CHECK(ok_m365);
    CHECK(ok_m365_spoof);
    CHECK(ok_consol);
    CHECK(ok_5d);
    CHECK(ok_20d);
    CHECK(ok_5d_cur);

    CHECK(stub_whodis.wasQueried("track-spam.example"));
    CHECK(!stub_whodis.wasQueried("secret-canary.example"));
    CHECK(!mock_dns.queriedContaining("a1b2c3d4e5f60708"));
    CHECK(!stub_whodis.wasQueried("victim-own.example"));
    CHECK(!mock_dns.queriedContaining("victim-own.example"));

    engine.shutdown();

    // 4A negative check: when EspOperator fails Gate 5 MX (NXDOMAIN), OriginNetwork must NOT be dropped!
    {
        TempDir tmp_neg("m365_esp_mx_fail");
        test::MockDnsResolver neg_dns;
        StubWhodisClient neg_whodis;
        neg_whodis.addResult(
            "198.51.100.84",
            makeStubIpWhodis("198.51.100.84", "198.51.100.84/32", 8075U,
                             "Microsoft Corporation", "abuse@microsoft.com"));
        // No MX for microsoft.com, shared by the origin and ESP.

        cli::EngineOptions nopts;
        nopts.data_dir = tmp_neg.path / "data";
        nopts.dns_override = &neg_dns;
        nopts.whodis_override = &neg_whodis;
        nopts.auto_start_whodis = false;
        nopts.evaluation_time_override = now_ts;

        cli::EngineFacade neg_engine(nopts);
        CHECK(neg_engine.initialize());
        CHECK(neg_engine.addMailhost(mh).has_value());

        neg_engine.ingestRawBytes(eml_m365_ok, core::IngestSource::Cli);
        CHECK(neg_engine.waitUntilIdle(15s));

        const auto neg_rows = neg_engine.listRowSummaries();
        CHECK(neg_rows.size() == 1U);
        if (!neg_rows.empty()) {
            const auto neg_detail = neg_engine.getMessageDetail(neg_rows[0].msg_id);
            CHECK(neg_detail.has_value());
            if (neg_detail.has_value()) {
                bool saw_origin_ms = false;
                for (const auto& t : neg_detail->targets) {
                    if (t.role == core::TargetRole::OriginNetwork &&
                        t.abuse_contact == "cert@microsoft.com") {
                        saw_origin_ms = true;
                        CHECK(t.decision_state == core::DecisionState::ReviewHold);
                        CHECK((t.eligibility_flags & forensics::EligibilityFlags::kGate5_ValidatedContact) == 0ULL);
                        CHECK(t.reasons_json.find("ABUSE_CONTACT_NXDOMAIN_HOLD") != std::string::npos);
                    }
                }
                CHECK(saw_origin_ms);
            }
        }
        neg_engine.shutdown();
    }
}

void testSlice3HardeningRegressions() {
    std::cout << "[test_cli_e2e] Running testSlice3HardeningRegressions...\n";
    TempDir tmp("slice3_hardening");

    const int64_t now_ts = 1761100000;
    const std::string recent_date = dispatch::formatRfc5322UtcDate(now_ts - 900);

    test::MockDnsResolver mock_dns;
    StubWhodisClient stub_whodis;

    // (a) Non-bounce email with Return-Path: <> + From: sender@spam.example + message/rfc822 attachment
    stub_whodis.addResult(
        "198.51.100.91",
        makeStubIpWhodis("198.51.100.91", "198.51.100.91/32", 64591U,
                         "Non-NDR Origin Net", "abuse@non-ndr-origin.example"));
    mock_dns.addMx("non-ndr-origin.example", "mx.non-ndr-origin.example", 10);
    mock_dns.addA("mx.non-ndr-origin.example", "192.0.2.91");

    // (b) Real NDR with embedded SaaS target
    stub_whodis.addResult(
        "198.51.100.92",
        makeStubIpWhodis("198.51.100.92", "198.51.100.92/32", 64592U,
                         "Bouncing Victim ISP", "abuse@bouncing-mta-isp.example"));
    mock_dns.addMx("bouncing-mta-isp.example", "mx.bouncing-mta-isp.example", 10);
    mock_dns.addA("mx.bouncing-mta-isp.example", "192.0.2.92");
    mock_dns.addMx("calendly.com", "mx.calendly.example", 10);
    mock_dns.addA("mx.calendly.example", "192.0.2.98");

    // (c) Untrusted To: deals@evil-promo.example without Delivered-To
    stub_whodis.addResult(
        "198.51.100.93",
        makeStubIpWhodis("198.51.100.93", "198.51.100.93/32", 64593U,
                         "To-Spoof Origin Net", "abuse@to-spoof-origin.example"));
    stub_whodis.addResult(
        "evil-promo.example",
        makeStubDomainWhodis("evil-promo.example", "Evil Promo Registrar", "abuse@evil-promo-reg.example"));
    mock_dns.addMx("to-spoof-origin.example", "mx.to-spoof-origin.example", 10);
    mock_dns.addA("mx.to-spoof-origin.example", "192.0.2.93");
    mock_dns.addMx("evil-promo-reg.example", "mx.evil-promo-reg.example", 10);
    mock_dns.addA("mx.evil-promo-reg.example", "192.0.2.94");

    // (d) Unrelated IP with non-abuse technical entity email noc@microsoft.com + spoofed M365 X-header
    {
        core::WhodisResult wr = makeStubIpWhodis(
            "198.51.100.94", "198.51.100.94/32", 64594U,
            "Unrelated Rogue Net", "abuse@unrelated-rogue.example");
        core::WhodisEntity tech_ent;
        tech_ent.handle = "TECH-MS-94";
        tech_ent.name = "Technical Contact";
        tech_ent.roles = {"technical"};
        tech_ent.emails = {"noc@microsoft.com"};
        wr.entities.push_back(std::move(tech_ent));
        stub_whodis.addResult("198.51.100.94", std::move(wr));
    }
    mock_dns.addTxt("broken-spf-reg.example", "v=spf1 include:broken-spf-reg.example -all");
    mock_dns.addMx("unrelated-rogue.example", "mx.unrelated-rogue.example", 10);
    mock_dns.addA("mx.unrelated-rogue.example", "192.0.2.95");
    mock_dns.addMx("microsoft.com", "mx.microsoft.example", 10);
    mock_dns.addMx("office365.microsoft.com", "mx.microsoft.example", 10);
    mock_dns.addA("mx.microsoft.example", "192.0.2.96");

    mock_dns.addMx("fixture.microsoft.com", "mx.microsoft.example", 10);

    // (e) Same-operator OriginNetwork with CDN_CLOAKED_NOT_ORIGIN (ASN 13335) + passing M365 EspOperator:
    //     both distinct-contact (4b.2) and exact-contact (4b.1) variants!
    stub_whodis.addResult(
        "198.51.100.95",
        makeStubIpWhodis("198.51.100.95", "198.51.100.95/32", 13335U,
                         "Microsoft Corporation", "abuse@fixture.microsoft.com"));
    stub_whodis.addResult(
        "198.51.100.96",
        makeStubIpWhodis("198.51.100.96", "198.51.100.96/32", 13335U,
                         "Microsoft Corporation", "abuse@microsoft.com"));

    cli::EngineOptions opts;
    opts.data_dir = tmp.path / "data";
    opts.dns_override = &mock_dns;
    opts.whodis_override = &stub_whodis;
    opts.auto_start_whodis = false;
    opts.evaluation_time_override = now_ts;

    cli::EngineFacade engine(opts);
    CHECK(engine.initialize());

    core::MailhostRecord mh;
    mh.kind = core::MailhostKind::DirectIngress;
    mh.label = "Test MX";
    mh.trusted_domains = {"mx.example.org"};
    mh.authserv_ids = {"mx.example.org"};
    mh.calibrated_at = now_ts;
    CHECK(engine.addMailhost(mh).has_value());

    const std::string eml_non_ndr_rfc822 =
        "Return-Path: <>\r\n"
        "Received: from mta.spam.example ([198.51.100.91])\r\n"
        " by mx.example.org with ESMTPS id QNONNDR91;\r\n"
        " " + recent_date + "\r\n"
        "From: sender@spam.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: RegA Non-NDR Null Return-Path With RFC822 Attachment\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <rega-91@spam.example>\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/mixed; boundary=\"NON_NDR_91\"\r\n"
        "\r\n"
        "--NON_NDR_91\r\n"
        "Content-Type: text/plain\r\n\r\n"
        "Forwarded spam pitch with empty Return-Path.\r\n"
        "--NON_NDR_91\r\n"
        "Content-Type: message/rfc822\r\n\r\n"
        "From: nested@spam.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: Nested Spam\r\n\r\n"
        "Buy now!\r\n"
        "--NON_NDR_91--\r\n";

    const std::string eml_real_ndr =
        "Return-Path: <>\r\n"
        "Received: from mta.bouncing-mta.example ([198.51.100.92])\r\n"
        " by mx.example.org with ESMTPS id QNDR92;\r\n"
        " " + recent_date + "\r\n"
        "From: MAILER-DAEMON@bouncing-mta.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: RegB Real NDR ARF Source-IP Hygiene\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <regb-92@bouncing-mta.example>\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/report; report-type=delivery-status; boundary=\"NDR_92\"\r\n"
        "\r\n"
        "--NDR_92\r\n"
        "Content-Type: text/plain\r\n\r\n"
        "Undeliverable.\r\n"
        "--NDR_92\r\n"
        "Content-Type: message/delivery-status\r\n\r\n"
        "Reporting-MTA: dns; mta.bouncing-mta.example\r\n"
        "Action: failed\r\n"
        "Status: 5.1.1\r\n"
        "--NDR_92\r\n"
        "Content-Type: message/rfc822\r\n\r\n"
        "From: spammer@embedded.example\r\n"
        "To: innocent@bouncing-mta.example\r\n"
        "Subject: Embedded SaaS Spam\r\n\r\n"
        "Schedule: https://calendly.com/ndr-leak-test/15min\r\n"
        "--NDR_92--\r\n";

    const std::string eml_to_untrusted =
        "Received: from mta.to-spoof.example ([198.51.100.93])\r\n"
        " by mx.example.org with ESMTPS id QTOSPF93;\r\n"
        " " + recent_date + "\r\n"
        "From: promo@unrelated-mailer.example\r\n"
        "To: deals@evil-promo.example\r\n"
        "Subject: RegC Untrusted To Header Never Suppresses Domain\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <regc-93@unrelated-mailer.example>\r\n"
        "\r\n"
        "Visit https://evil-promo.example/deal\r\n";

    const std::string eml_tech_email_spoof =
        "Return-Path: <b@broken-spf-reg.example>\r\n"
        "Received: from rogue.unrelated.example ([198.51.100.94])\r\n"
        " by mx.example.org with ESMTPS id QTECH94;\r\n"
        " " + recent_date + "\r\n"
        "From: deals@broken-spf-reg.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: RegD Technical Entity Email Never Corroborates M365\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <regd-94@broken-spf-reg.example>\r\n"
        "X-MS-Exchange-CrossTenant-Id: 99998888-7777-6666-5555-444433332222\r\n"
        "\r\n"
        "Forged M365 header from IP with non-abuse technical contact noc@microsoft.com.\r\n";

    const std::string eml_cdn_hold_4b2 =
        "Return-Path: <b@broken-spf-reg.example>\r\n"
        "Received: from edge.cdn-ms.example ([198.51.100.95])\r\n"
        " by mx.example.org with ESMTPS id QCDN95;\r\n"
        " " + recent_date + "\r\n"
        "From: deals@broken-spf-reg.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: RegE1 Same-Operator CDN Hold Preserved 4b2\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <rege1-95@broken-spf-reg.example>\r\n"
        "X-MS-Exchange-CrossTenant-Id: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\r\n"
        "\r\n"
        "Origin has CDN_CLOAKED_NOT_ORIGIN while ESP passes.\r\n";

    const std::string eml_cdn_hold_4b1 =
        "Return-Path: <b@broken-spf-reg.example>\r\n"
        "Received: from edge2.cdn-ms.example ([198.51.100.96])\r\n"
        " by mx.example.org with ESMTPS id QCDN96;\r\n"
        " " + recent_date + "\r\n"
        "From: deals@broken-spf-reg.example\r\n"
        "To: victim@example.org\r\n"
        "Subject: RegE2 Same-Operator CDN Hold Preserved 4b1\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <rege2-96@broken-spf-reg.example>\r\n"
        "X-MS-Exchange-CrossTenant-Id: ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee\r\n"
        "\r\n"
        "Origin and ESP share exact abuse contact while Origin has CDN_CLOAKED_NOT_ORIGIN.\r\n";

    engine.ingestRawBytes(eml_non_ndr_rfc822, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_real_ndr, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_to_untrusted, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_tech_email_spoof, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_cdn_hold_4b2, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_cdn_hold_4b1, core::IngestSource::Cli);
    CHECK(engine.waitUntilIdle(15s));

    const auto rows = engine.listRowSummaries();
    CHECK(rows.size() == 6U);

    bool ok_a = false;
    bool ok_b = false;
    bool ok_c = false;
    bool ok_d = false;
    bool ok_e1 = false;
    bool ok_e2 = false;

    for (const auto& row : rows) {
        const auto detail = engine.getMessageDetail(row.msg_id);
        CHECK(detail.has_value());
        if (!detail.has_value()) continue;

        if (row.subject_utf8 == "RegA Non-NDR Null Return-Path With RFC822 Attachment") {
            ok_a = true;
            CHECK(detail->message.injection_ip == "198.51.100.91");
            bool saw_origin_approved = false;
            for (const auto& t : detail->targets) {
                if (t.role == core::TargetRole::OriginNetwork &&
                    t.abuse_contact == "abuse@non-ndr-origin.example" &&
                    t.decision_state == core::DecisionState::Approved) {
                    saw_origin_approved = true;
                }
            }
            CHECK(saw_origin_approved);
        } else if (row.subject_utf8 == "RegB Real NDR ARF Source-IP Hygiene") {
            ok_b = true;
            CHECK(row.injection_ip.empty());
            CHECK(detail->message.injection_ip.empty());
            for (const auto& art : detail->artifacts) {
                CHECK(!(art.kind == core::ArtifactKind::IpAddress &&
                        art.canonical_value == "198.51.100.92"));
            }
            bool saw_calendly = false;
            for (const auto& t : detail->targets) {
                CHECK(t.role != core::TargetRole::OriginNetwork);
                CHECK(t.abuse_contact != "abuse@bouncing-mta-isp.example");
                if (t.role == core::TargetRole::SaasBackend &&
                    t.abuse_contact == "trust@calendly.com") {
                    saw_calendly = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                    const auto arf = engine.buildArfForTarget(t.id);
                    CHECK(arf.ok);
                    CHECK(arf.part2_feedback_report.find("Source-IP:") == std::string::npos);
                    CHECK(arf.part2_feedback_report.find("198.51.100.92") == std::string::npos);
                    CHECK(arf.part1_brief.find("198.51.100.92") == std::string::npos);
                    CHECK(arf.part1_brief.find("A delivery notice returned") != std::string::npos);
                    CHECK(engine.buildFormForTarget(t.id).description.find("delivery notice") != std::string::npos);
                    engine.setMessageChainEnabled(row.msg_id, true);
                    const auto notice = engine.buildFormForTarget(t.id);
                    CHECK(notice.description.find("Original sender unconfirmed") != std::string::npos);
                    CHECK(notice.description.find("198.51.100.92") == std::string::npos);
                }
            }
            CHECK(saw_calendly);
        } else if (row.subject_utf8 == "RegC Untrusted To Header Never Suppresses Domain") {
            ok_c = true;
            bool saw_evil_reg_held = false;
            for (const auto& t : detail->targets) {
                if (t.role == core::TargetRole::Registrar &&
                    t.abuse_contact == "abuse@evil-promo-reg.example" &&
                    t.decision_state == core::DecisionState::ReviewHold) {
                    saw_evil_reg_held = true;
                }
            }
            CHECK(saw_evil_reg_held);
        } else if (row.subject_utf8 == "RegD Technical Entity Email Never Corroborates M365") {
            ok_d = true;
            CHECK(detail->auth.spf_verdict == core::AuthVerdict::PermError);
            bool saw_rogue_origin = false;
            bool saw_m365_held = false;
            for (const auto& t : detail->targets) {
                if (t.role == core::TargetRole::OriginNetwork &&
                    t.abuse_contact == "abuse@unrelated-rogue.example") {
                    saw_rogue_origin = true;
                    CHECK(t.decision_state == core::DecisionState::Approved);
                } else if (t.role == core::TargetRole::EspOperator &&
                           t.abuse_contact == "junk@office365.microsoft.com") {
                    saw_m365_held = true;
                    CHECK(t.evidence_class == core::EvidenceClass::ClassC_Unauthenticated);
                    CHECK(t.decision_state == core::DecisionState::ReviewHold);
                }
            }
            CHECK(saw_rogue_origin);
            CHECK(saw_m365_held);
        } else if (row.subject_utf8 == "RegE1 Same-Operator CDN Hold Preserved 4b2" ||
                   row.subject_utf8 == "RegE2 Same-Operator CDN Hold Preserved 4b1") {
            if (row.subject_utf8 == "RegE1 Same-Operator CDN Hold Preserved 4b2") {
                ok_e1 = true;
            } else {
                ok_e2 = true;
            }
            std::size_t ms_count = 0;
            for (const auto& t : detail->targets) {
                if (t.abuse_contact.find("microsoft.com") != std::string::npos) {
                    ++ms_count;
                    CHECK(t.decision_state == core::DecisionState::ReviewHold);
                    CHECK((t.eligibility_flags & forensics::EligibilityFlags::kGate4_IndependentOperator) == 0ULL);
                    CHECK((t.eligibility_flags & forensics::EligibilityFlags::kFlagCdnCloaked) != 0ULL);
                    CHECK(t.reasons_json.find("CDN_CLOAKED_NOT_ORIGIN") != std::string::npos);
                }
            }
            CHECK(ms_count == 1U);
        }
    }

    CHECK(ok_a);
    CHECK(ok_b);
    CHECK(ok_c);
    CHECK(ok_d);
    CHECK(ok_e1);
    CHECK(ok_e2);
    CHECK(stub_whodis.wasQueried("evil-promo.example"));

    engine.shutdown();
}

void testCorpusExpansionSpfDropboxAndMergeRegressions() {
    std::cout << "[test_cli_e2e] Running testCorpusExpansionSpfDropboxAndMergeRegressions...\n";
    TempDir tmp("corpus_expansion_regs");
    const auto data_dir = tmp.path / "data";
    const int64_t now_ts = nowUnixUtc();
    const std::string recent_date = dispatch::formatRfc5322UtcDate(now_ts - 600);

    test::MockDnsResolver mock_dns;
    StubWhodisClient stub_whodis;

    // A: SPF-only sender (no DKIM) + separate landing domain + stale info@dynadot.com contact
    mock_dns.addTxt("spf-sender.example", "v=spf1 ip4:198.51.100.110 -all");
    mock_dns.addA("spf-sender.example", "203.0.113.51");
    mock_dns.addA("landing-shop.example", "203.0.113.52");
    stub_whodis.addResult(
        "198.51.100.110",
        makeStubIpWhodis("198.51.100.110", "198.51.100.110/32", 8075U,
                         "Microsoft Corporation", "abuse@microsoft.com"));
    stub_whodis.addResult(
        "203.0.113.51",
        makeStubIpWhodis("203.0.113.51", "203.0.113.51/32", 64611U,
                         "Sender Host LLC", "abuse@sender-host.example"));
    stub_whodis.addResult(
        "203.0.113.52",
        makeStubIpWhodis("203.0.113.52", "203.0.113.52/32", 64612U,
                         "Landing Host LLC", "abuse@landing-host.example"));
    stub_whodis.addResult(
        "spf-sender.example",
        makeStubDomainWhodis("spf-sender.example", "Dynadot, LLC", "info@dynadot.com"));
    stub_whodis.addResult(
        "landing-shop.example",
        makeStubDomainWhodis("landing-shop.example", "GoDaddy.com, LLC", "abuse@godaddy.com"));

    // B: Same-registrar & same-hosting multi-domain consolidation
    mock_dns.addTxt("sender-two.example", "v=spf1 ip4:198.51.100.111 -all");
    mock_dns.addA("sender-two.example", "203.0.113.61");
    mock_dns.addA("landing-two.example", "203.0.113.62");
    stub_whodis.addResult(
        "198.51.100.111",
        makeStubIpWhodis("198.51.100.111", "198.51.100.111/32", 64613U,
                         "Origin Net Two", "abuse@origin-two.example"));
    stub_whodis.addResult(
        "203.0.113.61",
        makeStubIpWhodis("203.0.113.61", "203.0.113.61/32", 64614U,
                         "Shared Host Corp", "abuse@shared-host.example"));
    stub_whodis.addResult(
        "203.0.113.62",
        makeStubIpWhodis("203.0.113.62", "203.0.113.62/32", 64614U,
                         "Shared Host Corp", "abuse@shared-host.example"));
    stub_whodis.addResult(
        "sender-two.example",
        makeStubDomainWhodis("sender-two.example", "GoDaddy.com, LLC", "abuse@godaddy.com"));
    stub_whodis.addResult(
        "landing-two.example",
        makeStubDomainWhodis("landing-two.example", "GoDaddy.com, LLC", "abuse@godaddy.com"));

    // C: 419 consumer Outlook scam with cross-account Gmail drop-box delivered to @gmail.com
    stub_whodis.addResult(
        "198.51.100.112",
        makeStubIpWhodis("198.51.100.112", "198.51.100.112/32", 8075U,
                         "Microsoft Corporation", "abuse@microsoft.com"));

    // MX + A records for all abuse contact domains
    const std::vector<std::string> contact_domains = {
        "microsoft.com", "office365.microsoft.com", "outlook.com", "dynadot.com", "godaddy.com",
        "sender-host.example", "landing-host.example", "origin-two.example",
        "shared-host.example", "google.com"};
    for (const auto& cd : contact_domains) {
        mock_dns.addMx(cd, "mx." + cd, 10);
        mock_dns.addA("mx." + cd, "192.0.2.210");
    }

    cli::EngineOptions eopts;
    eopts.data_dir = data_dir;
    eopts.dns_override = &mock_dns;
    eopts.whodis_override = &stub_whodis;
    eopts.auto_start_whodis = false;
    eopts.evaluation_time_override = now_ts;

    cli::EngineFacade engine(eopts);
    CHECK(engine.initialize());

    core::MailhostRecord mh;
    mh.label = "Victim MX";
    mh.kind = core::MailhostKind::DirectIngress;
    mh.trusted_domains = {"mx.example.org", "mx.google.example"};
    mh.trusted_cidrs = {"192.0.2.0/24"};
    CHECK(engine.addMailhost(mh).has_value());

    const std::string eml_spf_only =
        "Return-Path: <bounce@spf-sender.example>\r\n"
        "Received: from m365.outbound.example ([198.51.100.110])\r\n"
        " by mx.example.org with ESMTPS id QSPF110;\r\n"
        " " + recent_date + "\r\n"
        "From: Deals <deals@spf-sender.example>\r\n"
        "To: victim@example.org\r\n"
        "Subject: ExpA SPF-Only Sender Registrar Hosting And Dynadot Upgrade\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <expa-110@spf-sender.example>\r\n"
        "X-MS-Exchange-CrossTenant-Id: 12345678-aaaa-bbbb-cccc-1234567890ab\r\n"
        "\r\n"
        "Shop now at https://landing-shop.example/go\r\n";

    const std::string eml_merge_both =
        "Return-Path: <bounce@sender-two.example>\r\n"
        "Received: from mta.origin-two.example ([198.51.100.111])\r\n"
        " by mx.example.org with ESMTPS id QMRG111;\r\n"
        " " + recent_date + "\r\n"
        "From: Deals <deals@sender-two.example>\r\n"
        "To: victim@example.org\r\n"
        "Subject: ExpB Multi-Domain Same-Registrar And Same-Host Label Merge\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <expb-111@sender-two.example>\r\n"
        "\r\n"
        "Click https://landing-two.example/promo or opt out at https://sender-two.example/optout\r\n";

    const std::string eml_dropbox_419 =
        "Delivered-To: victim.user@gmail.com\r\n"
        "Return-Path: <lottery.scam@outlook.com>\r\n"
        "Received: from m365.consumer.example ([198.51.100.112])\r\n"
        " by mx.google.example with ESMTPS id Q419112;\r\n"
        " " + recent_date + "\r\n"
        "From: Award Board <lottery.scam@outlook.com>\r\n"
        "To: victim.user@gmail.com\r\n"
        "Subject: ExpC Consumer Outlook And Cross-Account Gmail Drop-box\r\n"
        "Date: " + recent_date + "\r\n"
        "Message-ID: <expc-112@outlook.com>\r\n"
        "X-MS-Exchange-CrossTenant-Id: 84df9e7f-e9f6-40af-b435-aaaaaaaaaaaa\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "\r\n"
        "<p>Claim prize via <a href=\"mailto:Email%3Aclaim.agent@gmail.com\">Email:claim.agent@gmail.com</a></p>\r\n";

    engine.ingestRawBytes(eml_spf_only, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_merge_both, core::IngestSource::Cli);
    engine.ingestRawBytes(eml_dropbox_419, core::IngestSource::Cli);
    CHECK(engine.waitUntilIdle(15s));

    const auto rows = engine.listRowSummaries();
    CHECK(rows.size() == 3U);

    bool ok_exp_a = false;
    bool ok_exp_b = false;
    bool ok_exp_c = false;
    for (const auto& row : rows) {
        const auto detail = engine.getMessageDetail(row.msg_id);
        CHECK(detail.has_value());
        if (!detail.has_value()) continue;

        if (row.subject_utf8 == "ExpA SPF-Only Sender Registrar Hosting And Dynadot Upgrade") {
            ok_exp_a = true;
            bool saw_ms = false, saw_sender_host = false, saw_landing_host = false;
            bool saw_godaddy = false, saw_dynadot_portal = false, saw_dynadot_email = false;
            for (const auto& t : detail->targets) {
                if (t.abuse_contact == "junk@office365.microsoft.com" &&
                    t.decision_state == core::DecisionState::Approved) saw_ms = true;
                if (t.abuse_contact == "abuse@sender-host.example") saw_sender_host = true;
                if (t.abuse_contact == "abuse@landing-host.example" &&
                    t.decision_state == core::DecisionState::Approved) saw_landing_host = true;
                if (t.abuse_contact == "abuse@godaddy.com" &&
                    t.decision_state == core::DecisionState::ReviewHold) saw_godaddy = true;
                if (t.abuse_contact == "https://www.dynadot.com/report-abuse" &&
                    t.contact_kind == core::ContactKind::WebformDossier &&
                    t.decision_state == core::DecisionState::Draft) saw_dynadot_portal = true;
                if (t.abuse_contact == "info@dynadot.com" || t.abuse_contact == "abuse@dynadot.com") {
                    saw_dynadot_email = true;
                }
            }
            CHECK(saw_ms);
            CHECK(!saw_sender_host); // Unlinked From: domain must NOT trigger HostingProvider lookup!
            CHECK(saw_landing_host);
            CHECK(saw_godaddy);
            CHECK(saw_dynadot_portal);
            CHECK(!saw_dynadot_email);
        } else if (row.subject_utf8 == "ExpB Multi-Domain Same-Registrar And Same-Host Label Merge") {
            ok_exp_b = true;
            std::size_t gd_count = 0;
            std::size_t sh_count = 0;
            for (const auto& t : detail->targets) {
                if (t.abuse_contact == "abuse@godaddy.com") {
                    ++gd_count;
                    CHECK(t.operator_name.find("landing-two.example") != std::string::npos);
                    CHECK(t.operator_name.find("sender-two.example") != std::string::npos);
                } else if (t.abuse_contact == "abuse@shared-host.example") {
                    ++sh_count;
                    CHECK(t.operator_name.find("landing-two.example") != std::string::npos);
                    CHECK(t.operator_name.find("sender-two.example") != std::string::npos);
                }
            }
            CHECK(gd_count == 1U);
            CHECK(sh_count == 1U);
        } else if (row.subject_utf8 == "ExpC Consumer Outlook And Cross-Account Gmail Drop-box") {
            ok_exp_c = true;
            bool saw_outlook_acct = false;
            bool saw_gmail_dropbox = false;
            bool leaked_victim = false;
            for (const auto& t : detail->targets) {
                if (t.abuse_contact == "abuse@outlook.com" &&
                    t.decision_state == core::DecisionState::Approved &&
                    t.operator_name.find("lottery.scam@outlook.com") != std::string::npos) {
                    saw_outlook_acct = true;
                }
                if (t.role == core::TargetRole::SaasBackend &&
                    t.abuse_contact == "abuse@google.com" &&
                    t.decision_state == core::DecisionState::Approved &&
                    t.operator_name.find("claim.agent@gmail.com") != std::string::npos) {
                    saw_gmail_dropbox = true;
                }
                if (t.operator_name.find("victim.user@gmail.com") != std::string::npos) {
                    leaked_victim = true;
                }
            }
            CHECK(saw_outlook_acct);
            CHECK(saw_gmail_dropbox);
            CHECK(!leaked_victim);
        }
    }

    CHECK(ok_exp_a);
    CHECK(ok_exp_b);
    CHECK(ok_exp_c);
    engine.shutdown();
}

void testQueueActions() {
    using core::DecisionState;
    using core::MessageState;
    TempDir tmp("queue_actions");
    test::MockDnsResolver dns;
    cli::EngineOptions opts;
    StubWhodisClient whodis;
    whodis.addResult("198.51.100.77", makeStubIpWhodis("198.51.100.77", "198.51.100.77/32", 64510U,
                                                       "Origin Network", "abuse@origin.example"));
    dns.addMx("origin.example", "mx.origin.example", 10);
    dns.addA("mx.origin.example", "192.0.2.88");
    opts.evaluation_time_override = 1766001086;
    opts.whodis_override = &whodis;
    opts.data_dir = tmp.path / "state";
    opts.dns_override = &dns;
    opts.auto_start_whodis = false;
    opts.enable_whodis_cli_fallback = false;
    writeFileText(tmp.path / "abuse_routing.json", R"({"freemail_domains":["mail.example"]})");
    auto initialize = [&](cli::EngineFacade& engine) {
        test::ScopedEnvVar data("SPAMSHERIFF_DATA_DIR", core::pathToUtf8(tmp.path));
        CHECK(engine.initialize());
    };
    auto ingest = [](cli::EngineFacade& engine, const std::string& sender, const std::string& subject) {
        const std::string raw =
            "Received: from mx.sender.example ([198.51.100.77]) by mx.inbox.example with ESMTP; " +
            dispatch::formatRfc5322UtcDate(1766001026) + "\r\nFrom: Sender <" + sender +
            ">\r\nTo: user@inbox.example\r\nSubject: " + subject + "\r\n\r\nSample\r\n";
        engine.ingestRawBytes(raw, core::IngestSource::Cli);
        CHECK(engine.waitUntilIdle(15s));
        const auto msg = engine.store().getMessageBySha256(core::sha256Hex(raw));
        CHECK(msg.has_value());
        return msg ? msg->id : int64_t{0};
    };

    int64_t corp = 0;
    int64_t personal = 0;
    int64_t held_msg = 0;
    int64_t reported_msg = 0;
    int64_t held_target = 0;
    constexpr auto gates = forensics::EligibilityFlags::kAllTenGatesMask;
    constexpr auto missing_gate8 = gates & ~forensics::EligibilityFlags::kGate8_AntiSelfReport;
    {
        cli::EngineFacade engine(opts);
        initialize(engine);
        auto& db = engine.store();
        corp = ingest(engine, "news@info.corp.example", "First");
        if (!corp) return;
        auto add = [&](DecisionState state, std::string contact = "desk@reports.example",
                       uint64_t flags = forensics::EligibilityFlags::kAllTenGatesMask,
                       core::ContactKind kind = core::ContactKind::EmailArf) {
            core::TargetRecord t;
            t.msg_id = corp;
            t.decision_state = state;
            t.abuse_contact = std::move(contact);
            t.eligibility_flags = flags;
            t.contact_kind = kind;
            return db.insertTarget(t).value_or(0);
        };
        std::vector<std::pair<int64_t, DecisionState>> unsent;
        for (auto state : {DecisionState::Draft, DecisionState::Approved, DecisionState::ReviewHold,
                           DecisionState::Deferred, DecisionState::Rejected, DecisionState::Suppressed}) {
            unsent.emplace_back(add(state), state);
        }
        const auto accepted = add(DecisionState::Accepted);
        const auto unknown = add(DecisionState::DeliveryUnknown);
        // Skipped without an operator decision uses the same fallback as whitelist ingestion.
        const auto invalid = add(DecisionState::Skipped, "");
        const auto blocked = add(DecisionState::Skipped, "desk@blocked.example");
        const auto self = add(DecisionState::Skipped, "self@reports.example", missing_gate8);
        const auto web =
            add(DecisionState::Skipped, "web@reports.example", gates, core::ContactKind::WebformDossier);
        const auto eligible = add(DecisionState::Skipped);
        engine.suppressContact("blocked.example", "domain", "blocked");
        const auto busy = add(DecisionState::Queued);
        CHECK(!engine.ignoreMessage(corp));
        CHECK(db.getTargetById(unsent.front().first)->decision_state == DecisionState::Draft);
        CHECK(db.updateTargetDecision(busy, DecisionState::Sending));
        CHECK(!engine.whitelistMessage(corp).ok && engine.listWhitelist().empty());
        CHECK(db.updateTargetDecision(busy, DecisionState::Draft));
        CHECK(engine.ignoreMessage(corp));
        for (const auto& [id, original] : unsent) {
            const auto skipped = db.getTargetById(id);
            CHECK(skipped && skipped->decision_state == DecisionState::Skipped);
            CHECK(skipped && skipped->reasons_json.find(core::toString(original)) != std::string::npos);
        }
        CHECK(db.getTargetById(accepted)->decision_state == DecisionState::Accepted);
        CHECK(db.getTargetById(unknown)->decision_state == DecisionState::DeliveryUnknown);
        CHECK(engine.listRowSummaries().front().state == MessageState::Ignored);
        CHECK(db.updateTargetDecision(busy, DecisionState::Deferred));
        CHECK(add(DecisionState::Approved) > 0);
        CHECK(engine.resumableTargetCount() == 0);
        std::vector<cli::DispatchItemResult> results;
        CHECK(engine.sendApprovedBatchSync(0, true, &results));
        CHECK(engine.resumeFailedBatchSync(0, true, true, &results));
        CHECK(results.empty());
        CHECK(engine.writeArfDraftsToDir(tmp.path / "drafts") == 0);
        CHECK(engine.unignoreMessage(corp));
        for (const auto& [id, original] : unsent) {
            const auto restored = db.getTargetById(id);
            CHECK(restored && restored->decision_state == original);
            CHECK(restored && restored->reasons_json.find("pre_ignore_decision_state") == std::string::npos);
            CHECK(restored && restored->reasons_json.find("operator_ignore_reason") == std::string::npos);
        }
        for (auto id : {invalid, blocked, self, web}) {
            const auto held = db.getTargetById(id);
            CHECK(held && held->decision_state == DecisionState::ReviewHold);
        }
        const auto approved = db.getTargetById(eligible);
        CHECK(approved && approved->decision_state == DecisionState::Approved);
        CHECK(db.getMessageById(corp)->state == MessageState::Approved);
        CHECK(engine.ignoreMessage(corp));
        engine.approveTarget(busy);
        CHECK(db.getMessageById(corp)->state == MessageState::Approved);
        const auto other = ingest(engine, "team@Sub.CORP.example.", "Second");
        personal = ingest(engine, "one@mail.example", "Personal");
        const auto trusted = engine.whitelistMessage(corp);
        CHECK(trusted.ok && trusted.entry == "corp.example" && trusted.kind == "domain");
        CHECK(trusted.ignored_msg_ids.size() == 2);
        CHECK(db.getMessageById(other)->state == MessageState::Ignored);
        CHECK(db.getMessageById(personal)->state != MessageState::Ignored);
        CHECK(!engine.addWhitelist("MAIL.EXAMPLE", "domain"));
        CHECK(!engine.addWhitelist("sub.mail.example", "domain"));
        CHECK(!engine.addWhitelist("not-an-address", "address"));
        CHECK(engine.addWhitelist("sub.team.example", "domain"));
        CHECK(engine.isSenderWhitelisted("person@deep.sub.team.example", ""));
        CHECK(engine.isSenderWhitelisted("", "a.b.SUB.Team.example."));
        CHECK(!engine.isSenderWhitelisted("", "team.example"));
        CHECK(!engine.isSenderWhitelisted("", "othersub.team.example"));
        CHECK(engine.removeWhitelist("sub.team.example"));
        CHECK(engine.addWhitelist("bücher.example", "domain"));
        CHECK(engine.isSenderWhitelisted("", "news.XN--BCHER-KVA.example."));
        CHECK(engine.removeWhitelist("xn--bcher-kva.example"));

        // Persist two ignored messages without blobs to exercise auth fallback and undo after restart.
        core::MessageRecord msg;
        msg.sha256 = msg.blob_sha256 = core::sha256Hex("held-without-blob");
        msg.auth_json = R"({"dmarc_domain":"held.example","spf_domain":"relay.example"})";
        held_msg = db.insertMessage(msg).value_or(0);
        core::TargetRecord t;
        t.msg_id = held_msg;
        t.decision_state = DecisionState::ReviewHold;
        t.abuse_contact = "self@reports.example";
        t.eligibility_flags = missing_gate8;
        t.reasons_json = R"({"why_held":["SELF_REPORT"]})";
        held_target = db.insertTarget(t).value_or(0);
        CHECK(held_target && engine.ignoreMessage(held_msg));
        msg.sha256 = msg.blob_sha256 = core::sha256Hex("reported-without-blob");
        msg.auth_json = R"({"spf_domain":"relay.example"})";
        msg.state = MessageState::Reported;
        reported_msg = db.insertMessage(msg).value_or(0);
        t.msg_id = reported_msg;
        t.decision_state = DecisionState::Accepted;
        CHECK(db.insertTarget(t));
        t.decision_state = DecisionState::Deferred;
        CHECK(db.insertTarget(t));
        CHECK(engine.ignoreMessage(reported_msg));
    }
    {
        cli::EngineFacade engine(opts);
        initialize(engine);
        auto& db = engine.store();
        CHECK(engine.listWhitelist().size() == 1);
        CHECK(engine.isSenderWhitelisted("person@other.corp.example", "other.corp.example"));
        CHECK(db.getMessageById(corp)->state == MessageState::Ignored);
        const auto rows = engine.listRowSummaries();
        CHECK(std::any_of(rows.begin(), rows.end(), [&](const auto& row) {
            return row.msg_id == held_msg && row.from_address.empty() && row.from_domain == "held.example";
        }));
        CHECK(std::any_of(rows.begin(), rows.end(), [&](const auto& row) {
            return row.msg_id == reported_msg && row.from_address.empty() &&
                   row.from_domain == "relay.example";
        }));
        CHECK(engine.unignoreMessage(held_msg));
        const auto restored = db.getTargetById(held_target);
        CHECK(restored && restored->decision_state == DecisionState::ReviewHold);
        CHECK(restored && restored->reasons_json.find("SELF_REPORT") != std::string::npos);
        const auto held = db.getMessageById(held_msg);
        CHECK(held && held->state == MessageState::Held);
        CHECK(engine.unignoreMessage(reported_msg));
        const auto reported = db.getMessageById(reported_msg);
        CHECK(reported && reported->state == MessageState::Reported);
        CHECK(std::any_of(rows.begin(), rows.end(), [&](const auto& row) {
            return row.msg_id == corp && row.state == MessageState::Ignored &&
                   row.from_address == "news@info.corp.example" && row.from_domain == "info.corp.example";
        }));
        const auto target = engine.resolveWhitelistTargetForMessage(personal);
        CHECK(target.ok && target.kind == "address" && target.entry == "one@mail.example");
        CHECK(engine.whitelistMessage(personal).ok);
        CHECK(engine.isSenderWhitelisted("  ONE@MAIL.example\t", ""));
        CHECK(!engine.isSenderWhitelisted("two@mail.example", "mail.example"));
        const auto other = ingest(engine, "two@mail.example", "Other");
        CHECK(db.getMessageById(other)->state != MessageState::Ignored);
        const auto fresh = ingest(engine, "one@mail.example", "New");
        CHECK(db.getMessageById(fresh)->state == MessageState::Ignored);
        const auto fresh_targets = db.listTargetsForMessage(fresh);
        CHECK(!fresh_targets.empty());
        for (const auto& t : fresh_targets) {
            CHECK(t.decision_state == DecisionState::Skipped);
            CHECK(t.reasons_json.find("WHITELISTED_SENDER") != std::string::npos);
            CHECK((t.eligibility_flags & forensics::EligibilityFlags::kFlagAutoSendAllowed) == 0);
        }
        CHECK(engine.removeWhitelist("ONE@mail.example"));
        CHECK(!engine.isSenderWhitelisted("one@mail.example", "mail.example"));
        const auto targets = db.listTargetsForMessage(corp);
        CHECK(!targets.empty());
        if (targets.empty()) return;
        const auto tid = targets.front().id;
        engine.setTargetMungeMode(tid, core::MungeMode::StrictPrivacy);
        core::ProfileRecord profile;
        const auto profile_id = db.insertProfile(profile).value_or(0);
        core::OutboxDispatchRecord out;
        out.target_id = tid;
        out.profile_id = profile_id;
        out.state = DecisionState::Queued;
        out.arf_message_id = "<queued@reports.example>";
        out.dedup_key = "queued";
        CHECK(!db.enqueueOutbox(out));
        CHECK(engine.unignoreMessage(corp));
        const auto oid = db.enqueueOutbox(out);
        CHECK(oid.has_value());
        CHECK(!engine.deleteMessage(corp));
        CHECK(!engine.ignoreMessage(corp));
        CHECK(engine.targetMungeMode(tid).has_value());
        CHECK(db.updateOutboxState(oid.value_or(0), DecisionState::Deferred, 0, "deferred", 0));
        CHECK(engine.deleteMessage(corp));
        CHECK(!engine.targetMungeMode(tid));
        CHECK(!db.getMessageById(corp) && !db.getTargetById(tid));
        CHECK(!engine.resolveWhitelistTargetForMessage(corp).ok);
        const auto again = ingest(engine, "news@info.corp.example", "First");
        CHECK(again != corp && db.getMessageById(again)->state == MessageState::Ignored);
    }
}

void testRepliesAuditParkingArfScopeAndMigrationRegressions() {
    std::cout << "[RUN] testRepliesAuditParkingArfScopeAndMigrationRegressions\n";

    TempDir tmp("replies_audit_regressions");
    const auto data_dir = tmp.path / "data";
    const int64_t now_ts = nowUnixUtc();
    const std::string recent_date = dispatch::formatRfc5322UtcDate(now_ts - 600);

    test::MockDnsResolver mock_dns;
    StubWhodisClient stub_whodis;

    // Msg 1: Unlinked GoDaddy From: domain parked on AWS Global Accelerator (15.197.148.33),
    //        linked Porkbun parked domain (207.207.210.107), and real VPS landing (203.0.113.99).
    mock_dns.addA("from-parked.example", "15.197.148.33");
    mock_dns.addA("parked-link.example", "207.207.210.107");
    mock_dns.addA("vps-landing.example", "203.0.113.99");
    stub_whodis.addResult(
        "198.51.100.120",
        makeStubIpWhodis("198.51.100.120", "198.51.100.120/32", 8075U,
                         "Microsoft Corporation", "abuse@messaging.microsoft.com"));
    stub_whodis.addResult(
        "15.197.148.33",
        makeStubIpWhodis("15.197.148.33", "15.197.148.0/24", 16509U,
                         "Amazon.com, Inc.", "abuse@amazonaws.com"));
    stub_whodis.addResult(
        "207.207.210.107",
        makeStubIpWhodis("207.207.210.107", "207.207.210.0/24", 398101U,
                         "Porkbun, LLC", "abuse@porkbun.com"));
    stub_whodis.addResult(
        "203.0.113.99",
        makeStubIpWhodis("203.0.113.99", "203.0.113.99/32", 204957U,
                         "MT FINANCE LLC", "support@ruvds.com"));
    stub_whodis.addResult(
        "from-parked.example",
        makeStubDomainWhodis("from-parked.example", "GoDaddy.com, LLC", "abuse@godaddy.com"));
    stub_whodis.addResult(
        "parked-link.example",
        makeStubDomainWhodis("parked-link.example", "Porkbun LLC", "abuse@porkbun.com"));
    stub_whodis.addResult(
        "vps-landing.example",
        makeStubDomainWhodis("vps-landing.example", "Spaceship, Inc.", "abuse@spaceship.com"));

    // Msg 2: Zero-ASN Cloudflare RDAP hosting + Cisco IronPort FCrDNS HELO (must NOT report eNom).
    mock_dns.addA("cdn-site.example", "203.0.113.104");
    mock_dns.addA("esa3.hc1.iphmx.com", "198.51.100.121");
    stub_whodis.addResult(
        "198.51.100.121",
        makeStubIpWhodis("198.51.100.121", "198.51.100.121/32", 36444U,
                         "Cisco IronPort", "network-abuse@ironport.com"));
    stub_whodis.addResult(
        "203.0.113.104",
        makeStubIpWhodis("203.0.113.104", "203.0.113.104/32", 0U,
                         "Cloudflare, Inc.", "abuse@cloudflare.com"));
    stub_whodis.addResult(
        "cdn-site.example",
        makeStubDomainWhodis("cdn-site.example", "GoDaddy.com, LLC", "abuse@godaddy.com"));
    stub_whodis.addResult(
        "iphmx.com",
        makeStubDomainWhodis("iphmx.com", "eNom, LLC", "abuse@enom.com"));

    for (const std::string cd : {"microsoft.com", "amazonaws.com", "porkbun.com", "ruvds.com",
                                 "godaddy.com", "spaceship.com", "ironport.com", "enom.com",
                                 "cloudflare.com"}) {
        mock_dns.addMx(cd, "mx." + cd, 10);
        mock_dns.addA("mx." + cd, "192.0.2.220");
    }

    cli::EngineOptions eopts;
    eopts.data_dir = data_dir;
    eopts.dns_override = &mock_dns;
    eopts.whodis_override = &stub_whodis;
    eopts.auto_start_whodis = false;
    eopts.evaluation_time_override = now_ts;

    int64_t legacy_msg_id = 0;
    int64_t legacy_ms_tid = 0;
    int64_t legacy_m365_tid = 0;
    int64_t legacy_pb_tid = 0;
    int64_t legacy_dyn_tid = 0;
    int64_t legacy_cf_tid = 0;
    int64_t protected_pb_tid = 0;
    int64_t old_key_tid = 0, old_global_tid = 0, old_mark_tid = 0, uncertain_key_tid = 0;

    {
        cli::EngineFacade engine(eopts);
        CHECK(engine.initialize());

        core::MailhostRecord mh;
        mh.label = "Victim MX";
        mh.kind = core::MailhostKind::DirectIngress;
        mh.trusted_domains = {"mx.example.org"};
        mh.trusted_cidrs = {"192.0.2.0/24"};
        CHECK(engine.addMailhost(mh).has_value());

        const std::string eml_parking =
            "Return-Path: <bounce@from-parked.example>\r\n"
            "Received: from m365.outbound.example ([198.51.100.120])\r\n"
            " by mx.example.org with ESMTPS id QPRK120;\r\n"
            " " + recent_date + "\r\n"
            "DKIM-Signature: v=1; a=rsa-sha256; d=from-parked.example; s=s1; h=from:subject; bh=AAAA; b=BBBB\r\n"
            "From: Promo <promo@from-parked.example>\r\n"
            "To: victim@example.org\r\n"
            "Subject: RepliesAudit1 Parking And Per-Target ARF\r\n"
            "Date: " + recent_date + "\r\n"
            "Message-ID: <audit1@from-parked.example>\r\n"
            "\r\n"
            "See https://vps-landing.example/offer and https://parked-link.example/park\r\n";

        const std::string eml_cdn_ironport =
            "Return-Path: <sender@cdn-site.example>\r\n"
            "Received: from esa3.hc1.iphmx.com ([198.51.100.121])\r\n"
            " by mx.example.org with ESMTPS id QIP121;\r\n"
            " " + recent_date + "\r\n"
            "From: Appeal <sender@cdn-site.example>\r\n"
            "To: victim@example.org\r\n"
            "Subject: RepliesAudit2 ZeroAsnCdn And IronPort\r\n"
            "Date: " + recent_date + "\r\n"
            "Message-ID: <audit2@cdn-site.example>\r\n"
            "\r\n"
            "Visit https://cdn-site.example/help\r\n";

        engine.ingestRawBytes(eml_parking, core::IngestSource::Cli);
        engine.ingestRawBytes(eml_cdn_ironport, core::IngestSource::Cli);
        CHECK(engine.waitUntilIdle(15s));

        const auto rows = engine.listRowSummaries();
        CHECK(rows.size() == 2U);

        for (const auto& row : rows) {
            const auto detail = engine.getMessageDetail(row.msg_id);
            CHECK(detail.has_value());
            if (!detail.has_value()) continue;

            if (row.subject_utf8 == "RepliesAudit1 Parking And Per-Target ARF") {
                CHECK(row.portal_count == 1U);
                bool saw_aws = false;
                bool saw_ruvds = false;
                bool saw_godaddy = false;
                bool saw_porkbun_portal = false;
                bool saw_updated_ms = false;
                int64_t ruvds_tid = 0;
                int64_t godaddy_tid = 0;
                int64_t porkbun_tid = 0;
                for (const auto& t : detail->targets) {
                    if (t.abuse_contact == "abuse@amazonaws.com") saw_aws = true;
                    CHECK(t.abuse_contact != "abuse@messaging.microsoft.com");
                    CHECK(t.abuse_contact != "abuse@microsoft.com");
                    if (t.abuse_contact == "cert@microsoft.com" &&
                        t.decision_state == core::DecisionState::Approved) saw_updated_ms = true;
                    if (t.abuse_contact == "support@ruvds.com" &&
                        t.role == core::TargetRole::HostingProvider &&
                        t.decision_state == core::DecisionState::Approved) {
                        saw_ruvds = true;
                        ruvds_tid = t.id;
                    }
                    if (t.abuse_contact == "abuse@godaddy.com" &&
                        t.role == core::TargetRole::Registrar &&
                        t.decision_state == core::DecisionState::ReviewHold) {
                        saw_godaddy = true;
                        godaddy_tid = t.id;
                    }
                    if (t.abuse_contact == "https://porkbun.com/abuse" &&
                        t.contact_kind == core::ContactKind::WebformDossier &&
                        t.decision_state == core::DecisionState::Draft) {
                        saw_porkbun_portal = true;
                        porkbun_tid = t.id;
                    }
                    CHECK(t.abuse_contact != "abuse@porkbun.com");
                }
                CHECK(!saw_aws);
                CHECK(saw_ruvds);
                CHECK(saw_godaddy);
                CHECK(saw_porkbun_portal);
                CHECK(saw_updated_ms);

                // approveTarget must refuse to mark WebformDossier Approved!
                engine.approveTarget(porkbun_tid);
                const auto pb_after = engine.store().getTargetById(porkbun_tid);
                CHECK(pb_after.has_value() && pb_after->decision_state == core::DecisionState::Draft);

                // Verify RUVDS HostingProvider ARF targets THEIR IP + domain + filtered URI!
                const auto ruvds_arf = engine.buildArfForTarget(ruvds_tid);
                CHECK(ruvds_arf.ok);
                CHECK(ruvds_arf.rfc5322_message.find("Subject: FW: RepliesAudit1 Parking And Per-Target ARF\r\n") != std::string::npos);
                CHECK(ruvds_arf.part1_brief.find("Reported-Host-IP: 203.0.113.99\r\n") != std::string::npos);
                CHECK(ruvds_arf.part2_feedback_report.find("Source-IP: 198.51.100.120\r\n") == std::string::npos);
                CHECK(ruvds_arf.part2_feedback_report.find("X-Originating-Mail-IP: 198.51.100.120\r\n") == std::string::npos);
                CHECK(ruvds_arf.part2_feedback_report.find("Reported-Domain: vps-landing.example\r\n") != std::string::npos);
                CHECK(ruvds_arf.part2_feedback_report.find("Reported-Uri: https://vps-landing.example/offer\r\n") != std::string::npos);
                CHECK(ruvds_arf.part2_feedback_report.find("parked-link.example") == std::string::npos);

                CHECK(ruvds_arf.part1_brief.find("Report chain") == std::string::npos);
                engine.setMessageChainEnabled(row.msg_id, true);
                CHECK(engine.buildArfForTarget(ruvds_tid).part1_brief.find("[your role: Website host]") != std::string::npos);
                const auto contextual = engine.buildFormForTarget(porkbun_tid);
                CHECK(contextual.description.find("[your role: Domain registrar]") != std::string::npos);
                CHECK(contextual.description.find("vps-landing.example") == std::string::npos);
                CHECK(contextual.description.find("abuse@") == std::string::npos);
                CHECK(contextual.description.find("198.51.100.120") == std::string::npos);
                // Verify GoDaddy Registrar ARF for unlinked From: domain omits unrelated IPs & URIs!
                const auto gd_arf = engine.buildArfForTarget(godaddy_tid);
                CHECK(gd_arf.ok);
                CHECK(gd_arf.rfc5322_message.find("Subject: FW: RepliesAudit1 Parking And Per-Target ARF\r\n") != std::string::npos);
                CHECK(gd_arf.part2_feedback_report.find("Reported-Domain: from-parked.example\r\n") != std::string::npos);
                CHECK(gd_arf.part2_feedback_report.find("Source-IP:") == std::string::npos);
                CHECK(gd_arf.part2_feedback_report.find("vps-landing.example") == std::string::npos);

                // Verify Porkbun dossier is target-scoped to parked-link.example only!
                const std::string pb_dossier = engine.buildDossierForTarget(porkbun_tid);
                CHECK(pb_dossier.find("Reported-Domain: parked-link.example") != std::string::npos);
                CHECK(pb_dossier.find("vps-landing.example") == std::string::npos);
                CHECK(std::ranges::any_of(row.forms, [&](const auto& link) {
                    return link.target_id == porkbun_tid && link.msg_id == row.msg_id &&
                           link.url == "https://porkbun.com/abuse" && !link.rejected;
                }));
                const auto pb_form = engine.buildFormForTarget(porkbun_tid);
                CHECK(pb_form.description.find("https://parked-link.example/park") != std::string::npos);
                CHECK(pb_form.description.find("vps-landing.example") == std::string::npos);
                CHECK(pb_form.description.find("198.51.100.120") == std::string::npos);
                CHECK(pb_form.redacted_email.find("victim@example.org") == std::string::npos);
            } else if (row.subject_utf8 == "RepliesAudit2 ZeroAsnCdn And IronPort") {
                bool saw_enom = false;
                bool saw_cf_portal = false;
                bool saw_cf_email = false;
                for (const auto& t : detail->targets) {
                    if (t.abuse_contact == "abuse@enom.com") saw_enom = true;
                    if (t.abuse_contact == "abuse@cloudflare.com") saw_cf_email = true;
                    if (t.abuse_contact == "https://abuse.cloudflare.com/" &&
                        t.role == core::TargetRole::CdnOperator &&
                        t.contact_kind == core::ContactKind::WebformDossier &&
                        t.decision_state == core::DecisionState::Draft) {
                        saw_cf_portal = true;
                    }
                }
                CHECK(!saw_enom);
                CHECK(!saw_cf_email);
                CHECK(saw_cf_portal);
            }
        }

        // Seed legacy DB rows (dead messaging.microsoft.com + old webform emails) to test startup migration.
        auto& db = engine.store();
        core::MessageRecord legacy_msg;
        legacy_msg.sha256 = legacy_msg.blob_sha256 = core::sha256Hex("legacy-migration-msg");
        legacy_msg.state = core::MessageState::Failed;
        legacy_msg.subject_utf8 = "Legacy Migration Test";
        legacy_msg_id = db.insertMessage(legacy_msg).value_or(0);
        CHECK(legacy_msg_id > 0);

        auto seedLegacyTarget = [&](core::TargetRole role, const std::string& contact, core::DecisionState st,
                                    const std::string& op_name = {}) {
            core::TargetRecord t;
            t.msg_id = legacy_msg_id;
            t.role = role;
            t.operator_name = op_name;
            t.abuse_contact = contact;
            t.contact_kind = core::ContactKind::EmailArf;
            t.decision_state = st;
            return db.insertTarget(t).value_or(0);
        };
        legacy_ms_tid = seedLegacyTarget(core::TargetRole::OriginNetwork, "abuse@messaging.microsoft.com",
                                         core::DecisionState::Rejected, "Microsoft Corporation (IP 40.89.192.110)");
        legacy_m365_tid = seedLegacyTarget(core::TargetRole::OriginNetwork, "abuse@microsoft.com",
                                           core::DecisionState::Rejected, "Microsoft 365 / Exchange Online (IP 52.101.41.10)");
        legacy_pb_tid = seedLegacyTarget(core::TargetRole::Registrar, "abuse@porkbun.com", core::DecisionState::Approved);
        legacy_dyn_tid = seedLegacyTarget(core::TargetRole::Registrar, "info@dynadot.com", core::DecisionState::Approved);
        legacy_cf_tid = seedLegacyTarget(core::TargetRole::CdnOperator, "abuse@cloudflare.com", core::DecisionState::Approved);
        protected_pb_tid = seedLegacyTarget(core::TargetRole::Registrar, "abuse@porkbun.com", core::DecisionState::Accepted);
        old_key_tid = seedLegacyTarget(core::TargetRole::Registrar, "ABUSE@KEY-SYSTEMS.NET", core::DecisionState::Deferred);
        old_global_tid = seedLegacyTarget(core::TargetRole::Registrar, "abuse@globaldomaingroup.com", core::DecisionState::Approved);
        old_mark_tid = seedLegacyTarget(core::TargetRole::Registrar, "abusecomplaints@markmonitor.com", core::DecisionState::Rejected);
        uncertain_key_tid = seedLegacyTarget(core::TargetRole::Registrar, "abuse@key-systems.net", core::DecisionState::DeliveryUnknown);
    }

    // Reopen EngineFacade: hydrateStateFromStore() MUST migrate legacy non-protected rows automatically!
    {
        cli::EngineFacade engine(eopts);
        CHECK(engine.initialize());
        auto& db = engine.store();

        const auto ms_t = db.getTargetById(legacy_ms_tid);
        CHECK(ms_t.has_value() && ms_t->abuse_contact == "cert@microsoft.com" &&
              ms_t->decision_state == core::DecisionState::Approved);

        const auto m365_t = db.getTargetById(legacy_m365_tid);
        CHECK(m365_t.has_value() && m365_t->abuse_contact == "junk@office365.microsoft.com" &&
              m365_t->decision_state == core::DecisionState::Approved);

        const auto pb_t = db.getTargetById(legacy_pb_tid);
        CHECK(pb_t.has_value() && pb_t->abuse_contact == "https://porkbun.com/abuse" &&
              pb_t->contact_kind == core::ContactKind::WebformDossier &&
              pb_t->decision_state == core::DecisionState::Draft);

        const auto dyn_t = db.getTargetById(legacy_dyn_tid);
        CHECK(dyn_t.has_value() && dyn_t->abuse_contact == "https://www.dynadot.com/report-abuse" &&
              dyn_t->contact_kind == core::ContactKind::WebformDossier &&
              dyn_t->decision_state == core::DecisionState::Draft);

        const auto cf_t = db.getTargetById(legacy_cf_tid);
        CHECK(cf_t.has_value() && cf_t->abuse_contact == "https://abuse.cloudflare.com/" &&
              cf_t->contact_kind == core::ContactKind::WebformDossier &&
              cf_t->decision_state == core::DecisionState::Draft);

        const auto prot_t = db.getTargetById(protected_pb_tid);
        CHECK(prot_t.has_value() && prot_t->abuse_contact == "abuse@porkbun.com" &&
              prot_t->decision_state == core::DecisionState::Accepted);
        for (const auto id : {old_key_tid, old_mark_tid, old_global_tid}) {
            const auto migrated = db.getTargetById(id);
            CHECK(migrated && migrated->contact_kind == core::ContactKind::WebformDossier &&
                  migrated->decision_state == core::DecisionState::Draft);
            CHECK(migrated && engine.reportOperator(*migrated) &&
                  engine.reportOperator(*migrated)->webform_url == migrated->abuse_contact);
        }
        const auto reloaded = engine.listRowSummaries();
        auto hasForm = [&](int64_t id) {
            return std::ranges::any_of(reloaded, [id](const auto& row) {
                return std::ranges::any_of(row.forms, [id](const auto& link) { return link.target_id == id; });
            });
        };
        CHECK(hasForm(legacy_cf_tid) && hasForm(legacy_dyn_tid) && hasForm(legacy_pb_tid));
        CHECK(!hasForm(uncertain_key_tid) && !hasForm(protected_pb_tid));
        const auto uncertain = db.getTargetById(uncertain_key_tid);
        CHECK(uncertain && uncertain->decision_state == core::DecisionState::DeliveryUnknown &&
              uncertain->abuse_contact == "abuse@key-systems.net");
    }
}

void testResponderFeedbackRuleUpdates() {
    std::cout << "[RUN] testResponderFeedbackRuleUpdates\n";

    TempDir tmp("responder_feedback_rules");
    const auto data_dir = tmp.path / "data";
    const int64_t now_ts = nowUnixUtc();
    const std::string recent_date = dispatch::formatRfc5322UtcDate(now_ts - 600);

    test::MockDnsResolver mock_dns;
    StubWhodisClient stub_whodis;

    // 1. Exchange Online via *.outbound.protection.outlook.com WITHOUT X-MS-Exchange-CrossTenant-Id
    stub_whodis.addResult(
        "40.107.130.128",
        makeStubIpWhodis("40.107.130.128", "40.74.0.0/11", 8075U,
                         "Microsoft Corporation", "abuse@microsoft.com"));
    // 2. Genuine Azure VM on AS8075 (no O365 headers or protection.outlook.com HELO)
    stub_whodis.addResult(
        "40.89.192.110",
        makeStubIpWhodis("40.89.192.110", "40.74.0.0/11", 8075U,
                         "Microsoft Corporation", "abuse@microsoft.com"));
    // 3. Amazon SES on AWS AS16509
    stub_whodis.addResult(
        "54.240.8.237",
        makeStubIpWhodis("54.240.8.237", "54.240.0.0/18", 16509U,
                         "Amazon.com, Inc.", "abuse@amazonaws.com"));
    // 4. Proofpoint cloudfilter.net relay + benign/proxy assets in body
    mock_dns.addA("omta040.useast.a.cloudfilter.net", "198.51.100.134");
    stub_whodis.addResult(
        "198.51.100.134",
        makeStubIpWhodis("198.51.100.134", "198.51.100.134/32", 26211U,
                         "Proofpoint, Inc.", "abuse@proofpoint.com"));
    stub_whodis.addResult(
        "cloudfilter.net",
        makeStubDomainWhodis("cloudfilter.net", "MarkMonitor, Inc.", "abusecomplaints@markmonitor.com"));
    mock_dns.addA("cdn-icons-png.flaticon.com", "203.0.113.135");
    mock_dns.addA("apis.google.com", "203.0.113.136");
    stub_whodis.addResult(
        "203.0.113.135",
        makeStubIpWhodis("203.0.113.135", "203.0.113.135/32", 20940U,
                         "Akamai Technologies", "abuse@akamai.com"));
    stub_whodis.addResult(
        "203.0.113.136",
        makeStubIpWhodis("203.0.113.136", "203.0.113.136/32", 15169U,
                         "Google LLC", "network-abuse@google.com"));

    for (const std::string cd : {"microsoft.com", "office365.microsoft.com", "amazon.com",
                                 "amazonaws.com", "proofpoint.com", "akamai.com", "google.com"}) {
        mock_dns.addMx(cd, "mx." + cd, 10);
        mock_dns.addA("mx." + cd, "192.0.2.230");
    }

    const auto cert = test::generateSelfSignedCert("localhost", "DNS:localhost,IP:127.0.0.1", 49);
    test::LoopbackSmtpConfig scfg;
    scfg.tls_mode = core::TlsMode::StartTls;
    scfg.cert = cert;
    scfg.expected_username = "reporter@example.org";
    scfg.expected_password = "pass";
    test::LoopbackSmtpServer smtp_server(scfg);
    CHECK(smtp_server.port() > 0);

    dispatch::TlsClientConfig tls_cfg;
    tls_cfg.ca_pem = cert.cert_pem;
    tls_cfg.use_default_verify_paths = false;
    tls_cfg.verify_hostname = "localhost";

    // Enforce Passive-mode canary suppression exactly like DnsAresClient so curated
    // multi-label abuse desks with digits (like office365.microsoft.com) are verified end-to-end.
    core::PslLookup psl_canary;
    if (const auto psl_path = core::resolveAssetPath("public_suffix_list.dat"); psl_path.has_value()) {
        (void)psl_canary.loadFromFile(*psl_path);
    }
    struct CanaryEnforcingDns final : core::IDnsResolver {
        core::IDnsResolver& inner;
        const core::PslLookup& psl;
        CanaryEnforcingDns(core::IDnsResolver& i, const core::PslLookup& p) : inner(i), psl(p) {}
        void resolve(std::string name, core::DnsRecordType type, core::OpSecMode mode,
                     core::DnsCallback cb) override {
            if (mode == core::OpSecMode::Passive && core::detectCanaryDomain(name, psl, {}).is_canary) {
                core::DnsResponse resp;
                resp.status = core::DnsStatus::SkippedCanaryRisk;
                resp.error_message = "passive canary-risk subdomain suppressed";
                if (cb) cb(std::move(resp));
                return;
            }
            inner.resolve(std::move(name), type, mode, std::move(cb));
        }
        void queryDnsbl(std::string provider, std::string target, core::OpSecMode mode,
                        core::DnsblCallback cb) override {
            inner.queryDnsbl(std::move(provider), std::move(target), mode, std::move(cb));
        }
        void cancelAll() override { inner.cancelAll(); }
    } canary_dns(mock_dns, psl_canary);

    cli::EngineOptions eopts;
    eopts.data_dir = data_dir;
    eopts.dns_override = &canary_dns;
    eopts.whodis_override = &stub_whodis;
    eopts.auto_start_whodis = false;
    eopts.evaluation_time_override = now_ts;
    eopts.smtp_tls_override = tls_cfg;

    int64_t smtp_profile_id = 0;

    {
        cli::EngineFacade engine(eopts);
        CHECK(engine.initialize());

        core::MailhostRecord mh;
        mh.label = "Victim MX";
        mh.kind = core::MailhostKind::DirectIngress;
        mh.trusted_domains = {"mx.example.org"};
        mh.trusted_cidrs = {"192.0.2.0/24"};
        CHECK(engine.addMailhost(mh).has_value());

        core::ProfileRecord smtp;
        smtp.kind = core::ProfileKind::Smtp;
        smtp.label = "Loopback";
        smtp.host = "127.0.0.1";
        smtp.port = smtp_server.port();
        smtp.tls_mode = core::TlsMode::StartTls;
        smtp.username = "reporter@example.org";
        smtp_profile_id = engine.saveProfile(smtp, std::string_view("pass")).value_or(0);
        CHECK(smtp_profile_id > 0);

        const std::string eml_o365_helo =
            "Return-Path: <bounce@o365-tenant.example>\r\n"
            "Received: from mail-bn8nam12on2065.outbound.protection.outlook.com ([40.107.130.128])\r\n"
            " by mx.example.org with ESMTPS id QO365;\r\n"
            " " + recent_date + "\r\n"
            "From: Promo <promo@o365-tenant.example>\r\n"
            "To: victim@example.org\r\n"
            "Subject: Welcome to Renewal by Andersen Windows Savings\r\n"
            "Date: " + recent_date + "\r\n"
            "Message-ID: <o365-helo@o365-tenant.example>\r\n"
            "\r\n"
            "Special window offer.\r\n";

        // Same message with pure LF line endings (must be deduplicated!)
        std::string eml_o365_lf;
        for (char c : eml_o365_helo) {
            if (c != '\r') eml_o365_lf.push_back(c);
        }

        const std::string eml_azure_vm =
            "Return-Path: <alert@cherry.example>\r\n"
            "Received: from cherry.example ([40.89.192.110])\r\n"
            " by mx.example.org with ESMTPS id QAZVM;\r\n"
            " " + recent_date + "\r\n"
            "From: Alert <alert@cherry.example>\r\n"
            "To: victim@example.org\r\n"
            "Subject: Genuine Azure VM Spam\r\n"
            "Date: " + recent_date + "\r\n"
            "Message-ID: <azure-vm@cherry.example>\r\n"
            "\r\n"
            "Plain Azure VM spam.\r\n";

        const std::string eml_ses =
            "Return-Path: <01000194-bounce@amazonses.com>\r\n"
            "Received: from a8-237.smtp-out.amazonses.com ([54.240.8.237])\r\n"
            " by mx.example.org with ESMTPS id QSES1;\r\n"
            " " + recent_date + "\r\n"
            "From: Sales <sales@ses-customer.example>\r\n"
            "To: victim@example.org\r\n"
            "Subject: Amazon SES Consolidation Check\r\n"
            "Date: " + recent_date + "\r\n"
            "Message-ID: <01000194@email.amazonses.com>\r\n"
            "X-SES-Outgoing: 2026.12.23-54.240.8.237\r\n"
            "Feedback-ID: 1.us-east-1.tenantXYZ:AmazonSES\r\n"
            "\r\n"
            "Cold outreach via SES.\r\n";

        const std::string eml_benign_proofpoint =
            "Return-Path: <outreach@pp-sender.example>\r\n"
            "Received: from omta040.useast.a.cloudfilter.net ([198.51.100.134])\r\n"
            " by mx.example.org with ESMTPS id QPP134;\r\n"
            " " + recent_date + "\r\n"
            "From: Outreach <outreach@pp-sender.example>\r\n"
            "To: victim@example.org\r\n"
            "Subject: Proofpoint Cloudfilter And Benign Asset Hygiene\r\n"
            "Date: " + recent_date + "\r\n"
            "Message-ID: <pp134@pp-sender.example>\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            "\r\n"
            "<img src=\"https://cdn-icons-png.flaticon.com/24/733/733547.png\">"
            "<img src=\"https://ci3.googleusercontent.com/mail-sig/AIorK4zFakeSig\">"
            "<a href=\"https://apis.google.com/js/platform.js\">SDK</a>\r\n";

        engine.ingestRawBytes(eml_o365_helo, core::IngestSource::Cli);
        CHECK(engine.waitUntilIdle(15s));
        engine.ingestRawBytes(eml_o365_lf, core::IngestSource::Cli);
        engine.ingestRawBytes(eml_azure_vm, core::IngestSource::Cli);
        engine.ingestRawBytes(eml_ses, core::IngestSource::Cli);
        engine.ingestRawBytes(eml_benign_proofpoint, core::IngestSource::Cli);
        CHECK(engine.waitUntilIdle(15s));

        const auto rows = engine.listRowSummaries();
        CHECK(rows.size() == 4U); // LF duplicate was suppressed!

        int64_t o365_msg_id = 0;
        for (const auto& row : rows) {
            const auto detail = engine.getMessageDetail(row.msg_id);
            CHECK(detail.has_value());
            if (!detail.has_value()) continue;

            if (row.subject_utf8 == "Welcome to Renewal by Andersen Windows Savings") {
                o365_msg_id = row.msg_id;
                std::size_t ms_count = 0;
                for (const auto& t : detail->targets) {
                    if (t.abuse_contact.find("microsoft.com") != std::string::npos) {
                        ++ms_count;
                        CHECK(t.abuse_contact == "junk@office365.microsoft.com");
                        CHECK(t.decision_state == core::DecisionState::Approved);
                        const auto arf = engine.buildArfForTarget(t.id);
                        CHECK(arf.ok);
                        CHECK(arf.rfc5322_message.find(
                                  "Content-Disposition: attachment; filename=\"reported-message.eml\"\r\n") !=
                              std::string::npos);
                    }
                }
                CHECK(ms_count == 1U);
            } else if (row.subject_utf8 == "Genuine Azure VM Spam") {
                bool saw_cert = false;
                for (const auto& t : detail->targets) {
                    if (t.abuse_contact == "cert@microsoft.com" &&
                        t.decision_state == core::DecisionState::Approved) {
                        saw_cert = true;
                    }
                    CHECK(t.abuse_contact != "abuse@microsoft.com");
                    CHECK(t.abuse_contact != "junk@office365.microsoft.com");
                }
                CHECK(saw_cert);
            } else if (row.subject_utf8 == "Amazon SES Consolidation Check") {
                std::size_t amz_count = 0;
                bool saw_ses = false;
                for (const auto& t : detail->targets) {
                    if (t.abuse_contact.find("amazon") != std::string::npos) {
                        ++amz_count;
                        if (t.abuse_contact == "email-abuse@amazon.com" &&
                            t.decision_state == core::DecisionState::Approved) {
                            saw_ses = true;
                        }
                    }
                }
                CHECK(amz_count == 1U);
                CHECK(saw_ses);
            } else if (row.subject_utf8 == "Proofpoint Cloudfilter And Benign Asset Hygiene") {
                bool saw_pp = false;
                for (const auto& t : detail->targets) {
                    if (t.abuse_contact == "abuse@proofpoint.com" &&
                        t.decision_state == core::DecisionState::Approved) {
                        saw_pp = true;
                    }
                    CHECK(t.abuse_contact.find("markmonitor") == std::string::npos);
                    CHECK(t.abuse_contact.find("akamai.com") == std::string::npos);
                    CHECK(t.abuse_contact.find("google.com") == std::string::npos);
                    CHECK(t.abuse_contact.find("ionos") == std::string::npos);
                }
                CHECK(saw_pp);
            }
        }
        CHECK(o365_msg_id > 0);

        // Dispatch O365 report so an ACCEPTED target exists for CDOC SIR* reply test.
        CHECK(engine.sendApprovedBatchSync(smtp_profile_id, false, nullptr, nullptr, o365_msg_id));

        // Seed 5 accepted outbox dispatches to abuse@proofpoint.com within 24h so after restart
        // the 6th target to abuse@proofpoint.com hits the persisted 24h global contact cap!
        auto& db = engine.store();
        for (int i = 0; i < 5; ++i) {
            core::MessageRecord m;
            m.sha256 = m.blob_sha256 = core::sha256Hex("cap-seed-" + std::to_string(i));
            m.subject_utf8 = "Cap Seed " + std::to_string(i);
            m.arrived_at = now_ts - 3600 + i;
            m.state = core::MessageState::Reported;
            const auto mid = db.insertMessage(m).value_or(0);
            core::TargetRecord t;
            t.msg_id = mid;
            t.role = core::TargetRole::OriginNetwork;
            t.operator_name = "Proofpoint";
            t.abuse_contact = "abuse@proofpoint.com";
            t.contact_kind = core::ContactKind::EmailArf;
            t.decision_state = core::DecisionState::Accepted;
            t.cluster_id = "cap-camp-" + std::to_string(i);
            const auto tid = db.insertTarget(t).value_or(0);
            core::OutboxDispatchRecord out;
            out.target_id = tid;
            out.profile_id = smtp_profile_id;
            out.arf_message_id = "<arf-cap-" + std::to_string(i) + "@example.org>";
            out.dedup_key = "target:" + std::to_string(tid);
            out.state = core::DecisionState::Accepted;
            out.created_at = now_ts - 3600 + i;
            out.sent_at = now_ts - 3600 + i;
            CHECK(db.enqueueOutbox(out).has_value());
        }
        engine.shutdown();
    }

    // Reopen EngineFacade and verify:
    //  (a) LF duplicate of persisted CRLF message is STILL deduplicated after restart
    //  (b) Microsoft CDOC SIR* reply without In-Reply-To is routed to case_replies, NOT messages
    //  (c) CooldownCoalescer hydrated from outbox enforces 5/24h cap on abuse@proofpoint.com!
    {
        cli::EngineFacade reopened(eopts);
        CHECK(reopened.initialize());

        const auto count_before = reopened.listRowSummaries().size();
        const std::string eml_o365_lf_again =
            "Return-Path: <bounce@o365-tenant.example>\n"
            "Received: from mail-bn8nam12on2065.outbound.protection.outlook.com ([40.107.130.128])\n"
            " by mx.example.org with ESMTPS id QO365;\n"
            " " + recent_date + "\n"
            "From: Promo <promo@o365-tenant.example>\n"
            "To: victim@example.org\n"
            "Subject: Welcome to Renewal by Andersen Windows Savings\n"
            "Date: " + recent_date + "\n"
            "Message-ID: <o365-helo@o365-tenant.example>\n"
            "\n"
            "Special window offer.\n";
        reopened.ingestRawBytes(eml_o365_lf_again, core::IngestSource::Cli);

        const std::string cdoc_reply =
            "From: CDOC Case Management <cdoccm@microsoft.com>\r\n"
            "To: reporter@example.org\r\n"
            "Subject: SIR25731359 - FW: Welcome to Renewal by Andersen Windows Savings\r\n"
            "Date: " + recent_date + "\r\n"
            "Message-ID: <cdoc-reply-1@microsoft.com>\r\n"
            "\r\n"
            "To report junk mail from Office 365 tenants, send an email to junk@office365.microsoft.com.\r\n";
        reopened.ingestRawBytes(cdoc_reply, core::IngestSource::Cli);
        CHECK(reopened.waitUntilIdle(15s));

        CHECK(reopened.listRowSummaries().size() == count_before);
        CHECK(reopened.store().pendingReplies().size() == 1U);

        // Sending the approved Proofpoint target now MUST be suppressed by hydrated 5/24h cap!
        int64_t pp_msg_id = 0;
        int64_t pp_tid = 0;
        for (const auto& row : reopened.listRowSummaries()) {
            if (row.subject_utf8 == "Proofpoint Cloudfilter And Benign Asset Hygiene") {
                pp_msg_id = row.msg_id;
                for (const auto& t : reopened.listTargetsForMessage(row.msg_id)) {
                    if (t.abuse_contact == "abuse@proofpoint.com") pp_tid = t.id;
                }
            }
        }
        CHECK(pp_msg_id > 0 && pp_tid > 0);
        std::vector<cli::DispatchItemResult> cap_results;
        CHECK(reopened.sendApprovedBatchSync(smtp_profile_id, false, &cap_results, nullptr, pp_msg_id));
        const auto pp_after = reopened.store().getTargetById(pp_tid);
        CHECK(pp_after.has_value() && pp_after->decision_state == core::DecisionState::Suppressed);
        reopened.shutdown();
    }
}

} // namespace

int main() {
    spamsheriff::core::initProcessRuntime();

    testPortalLauncherAndUtc();
    testDirectoryWatcherHardening();
    testQueueActions();
    testStateDirectories();
    testHeadlessBothBinariesAnalyze();
    testEndToEndDkimSafeArfCryptoVerification();
    testCalibrateMailhostsCli();
    testConcurrentTwoProcessDispatchRace();
    testDispatchDigestMissingBlobMultiProfileAndRestart();
    testZeroConfigEspSaasDedupAndDkimCanary();
    testHostingIpAndFcrdnsHeloAttribution();
    testCorpusAttributionConsolidationAndUxGaps();
    testSlice3HardeningRegressions();
    testCorpusExpansionSpfDropboxAndMergeRegressions();
    testRepliesAuditParkingArfScopeAndMigrationRegressions();
    testResponderFeedbackRuleUpdates();

    if (g_failures > 0) {
        std::cerr << "test_cli_e2e FAILED with " << g_failures << " failure(s).\n";
        return 1;
    }
    std::cout << "test_cli_e2e PASSED (all tests green).\n";
    return 0;
}
