#include "cli/engine_facade.h"
#include "core/interfaces.h"
#include "core/paths.h"
#include "core/sanitize.h"
#include "core/types.h"
#include "dispatch/arf_builder.h"
#include "forensics/dkim_arc.h"
#include "mocks/mock_dns.h"
#include "net/cidr_trie.h"
#include "net/reactor.h"
#include "net/whodis_client.h"
#include "parser/mime_parser.h"

#include <nuski/core/json.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <zlib.h>

#include <sys/resource.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <memory>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

using namespace std::chrono_literals;
using namespace spamsheriff;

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
               ("spamsheriff_bench_storm_" + tag + "_" + std::to_string(::getpid()) + "_" +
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

class ScopedEnv {
public:
    ScopedEnv(const char* name, const char* value) : name_(name) {
        if (const char* prior = std::getenv(name)) {
            had_old_ = true;
            old_ = prior;
        }
        if (value != nullptr) {
            ::setenv(name, value, 1);
        } else {
            ::unsetenv(name);
        }
    }

    ~ScopedEnv() {
        if (had_old_) {
            ::setenv(name_.c_str(), old_.c_str(), 1);
        } else {
            ::unsetenv(name_.c_str());
        }
    }

private:
    std::string name_;
    std::string old_;
    bool had_old_ = false;
};

// Wraps a real net::WhodisClient talking JSON-RPC v5 over non-blocking pipes to
// mock_whodis_engine.py so all 50 synthetic snowshoe /24 prefixes return authoritative
// matching /24 CIDRs (while preserving mock_whodis_engine.py's exact 198.51.100.0/22 ALLOCATED
// and 203.0.113.0/24 DIRECT ASSIGNMENT responses verbatim).
class SnowshoeWhodisAdapter final : public core::IWhodisClient {
public:
    explicit SnowshoeWhodisAdapter(const std::filesystem::path& mock_engine_path) {
        CHECK(reactor_.start());
        net::WhodisClientOptions wopts;
        wopts.engine_path = mock_engine_path;
        wopts.enable_cli_fallback = false;
        wopts.auto_start = true;
        client_ = std::make_unique<net::WhodisClient>(reactor_, std::move(wopts));
    }

    ~SnowshoeWhodisAdapter() override {
        client_.reset();
        reactor_.stop();
    }

    uint64_t lookupRegistration(
        std::vector<std::string> targets,
        core::OpSecMode mode,
        core::WhodisBatchCallback cb) override {
        return client_->lookupRegistration(
            std::move(targets),
            mode,
            [cb = std::move(cb)](std::vector<core::WhodisResult> results) mutable {
                for (auto& res : results) {
                    if (!res.ok) continue;
                    std::vector<uint8_t> ip_bytes;
                    if (!net::CidrTrie::parseIp(res.target, ip_bytes) || ip_bytes.size() != 4U) {
                        continue;
                    }
                    // Preserve mock_whodis_engine.py's native 198.51.100.0/22 ALLOCATED and
                    // 203.0.113.0/24 ASSIGNED responses unchanged; map synthetic snowshoe blocks
                    // onto their matching /24 RIR assignment.
                    if (res.target.rfind("198.51.100.", 0) == 0U ||
                        res.target.rfind("203.0.113.", 0) == 0U) {
                        continue;
                    }
                    const auto prefix = net::CidrTrie::maskHostBits(ip_bytes, 24U);
                    res.cidr = net::CidrTrie::formatPrefix(prefix, 24U);
                    res.block_type = core::CidrBlockType::Assigned;
                }
                if (cb) {
                    cb(std::move(results));
                }
            });
    }

    uint64_t runOperation(
        std::string operation,
        std::vector<std::string> targets,
        core::OpSecMode mode,
        core::WhodisBatchCallback cb) override {
        return client_->runOperation(std::move(operation), std::move(targets), mode, std::move(cb));
    }

    void cancelRun(uint64_t run_handle) override {
        client_->cancelRun(run_handle);
    }

    [[nodiscard]] bool isAvailable() const override {
        return client_ && client_->isAvailable();
    }

private:
    net::NetReactor reactor_;
    std::unique_ptr<net::WhodisClient> client_;
};

// --- OpenSSL Runtime RSA-2048 Keygen & l= Body-Stuffed DKIM Signer ---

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

std::string signMessageWithLTagStuffing(
    const std::string& raw_email,
    EVP_PKEY* pkey,
    const std::string& domain_d,
    const std::string& selector_s,
    int64_t l_tag) {
    const std::size_t sep = raw_email.find("\r\n\r\n");
    const std::string raw_body = raw_email.substr(sep + 4U);
    const std::string canon_body = forensics::canonicalizeBodyRelaxed(raw_body);
    const std::string_view hashed_slice = std::string_view(canon_body).substr(
        0, std::min<std::size_t>(static_cast<std::size_t>(l_tag), canon_body.size()));
    const auto bh = core::sha256Bytes(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(hashed_slice.data()), hashed_slice.size()));
    const std::string bh_b64 = core::base64Encode(bh);

    const std::string h_tag = "from:subject:date";
    const std::string dkim_prefix =
        "DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=" + domain_d +
        "; s=" + selector_s + "; h=" + h_tag + "; l=" + std::to_string(l_tag) +
        "; bh=" + bh_b64 + "; b=";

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
    for (const std::string& name : {std::string("from"), std::string("subject"), std::string("date")}) {
        auto it = by_name.find(name);
        if (it != by_name.end() && !it->second.empty()) {
            const std::size_t idx = it->second.back();
            it->second.pop_back();
            const auto& hs = parsed.headers[idx];
            const std::string_view raw_hdr =
                std::string_view(raw_email).substr(hs.raw_span.offset, hs.raw_span.length);
            signing_input += forensics::canonicalizeHeaderRelaxed(raw_hdr, true);
        }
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

// Builds a real 1000:1 zlib FlateDecode PDF compression bomb (~2 KiB compressed -> 2 MiB zeros).
std::string buildPdfFlateBombBase64() {
    const std::vector<uint8_t> raw_zeros(2U * 1024U * 1024U, 0x20U);
    uLongf comp_len = compressBound(static_cast<uLong>(raw_zeros.size()));
    std::vector<uint8_t> comp(comp_len);
    const int zrc = compress2(
        comp.data(), &comp_len, raw_zeros.data(), static_cast<uLong>(raw_zeros.size()), Z_BEST_COMPRESSION);
    CHECK(zrc == Z_OK);
    comp.resize(comp_len);

    std::string pdf =
        "%PDF-1.4\n"
        "1 0 obj\n"
        "<< /Length " + std::to_string(comp.size()) + " /Filter /FlateDecode >>\n"
        "stream\n";
    pdf.append(reinterpret_cast<const char*>(comp.data()), comp.size());
    pdf += "\nendstream\nendobj\n%%EOF\n";

    return core::base64Encode(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(pdf.data()), pdf.size()));
}

bool isEligibleTargetState(core::DecisionState st) noexcept {
    return st == core::DecisionState::Draft ||
           st == core::DecisionState::Approved ||
           st == core::DecisionState::Queued ||
           st == core::DecisionState::Accepted;
}

} // namespace

int main() {
    spamsheriff::core::initProcessRuntime();
    ScopedEnv fast_mock_delay("MOCK_WHODIS_RUN_DELAY", "0.001");

    TempDir tmp("500");
    const int64_t now_ts = std::chrono::duration_cast<std::chrono::seconds>(
                               std::chrono::system_clock::now().time_since_epoch())
                               .count();
    const std::string recent_date = dispatch::formatRfc5322UtcDate(now_ts - 180);

    // Pre-generate RSA-2048 key and PDF FlateDecode bomb BEFORE benchmark timer.
    const auto rsa = generateRsa2048Key();
    const std::string pdf_bomb_b64 = buildPdfFlateBombBase64();

    // Configure deterministic offline MockDnsResolver.
    test::MockDnsResolver mock_dns;
    mock_dns.addMx("example-operator.test", "mail.example-operator.test", 10);
    mock_dns.addA("mail.example-operator.test", "192.0.2.50");
    mock_dns.addTxt("sel2048._domainkey.stuffed-dkim.test", rsa.dns_txt);
    mock_dns.addTxt("_dmarc.paypal.com", "v=DMARC1; p=reject;");
    mock_dns.addTxt("paypal.com", "v=spf1 ip4:173.0.84.0/24 -all");

    // 15-hop SPF include cycle: spf-cycle-0 -> spf-cycle-1 -> ... -> spf-cycle-14 -> spf-cycle-0
    for (int hop = 0; hop < 15; ++hop) {
        const std::string cur = "spf-cycle-" + std::to_string(hop) + ".evil.test";
        const std::string nxt = "spf-cycle-" + std::to_string((hop + 1) % 15) + ".evil.test";
        mock_dns.addTxt(cur, "v=spf1 include:" + nxt + " ~all");
    }

    // Pre-build 500 adversarial synthetic .eml messages across 50 RIR /24 prefixes
    // (10 distinct snowshoe IPs per /24 prefix = 500 messages).
    constexpr int kCampaignCount = 50;
    constexpr int kIpsPerCampaign = 10;
    std::vector<std::string> storm_messages;
    storm_messages.reserve(static_cast<std::size_t>(kCampaignCount * kIpsPerCampaign));

    for (int c = 0; c < kCampaignCount; ++c) {
        for (int k = 0; k < kIpsPerCampaign; ++k) {
            std::string ip;
            if (c == 0) {
                ip = "198.51.100." + std::to_string(10 + k);
            } else if (c == 1) {
                ip = "203.0.113." + std::to_string(10 + k);
            } else {
                ip = "45.60." + std::to_string(c) + "." + std::to_string(10 + k);
            }

            const std::string landing_dom = "landing-" + std::to_string(c % 20) + ".bad-campaign.test";
            const int adversarial_mode = c % 5;

            std::ostringstream hdrs;
            // Trusted ingress hop (Class A)
            hdrs << "Received: from snowshoe-" << c << "-" << k << ".bad-net.test ([" << ip << "])\r\n"
                 << " by mx.example.org with ESMTPS id QSTORM" << c << "X" << k << ";\r\n"
                 << " " << recent_date << "\r\n";
            // Forged Received hop + forged Authentication-Results BELOW the trusted boundary
            hdrs << "Received: from forged.host ([198.51.200.99]) by fake-relay.invalid with SMTP;\r\n"
                 << " " << recent_date << "\r\n"
                 << "Authentication-Results: mx.example.org; dkim=pass header.d=paypal.com; spf=pass\r\n";

            if (adversarial_mode == 0) {
                // Spoofed From: paypal.com + brand lure + benign w3.org link
                hdrs << "Return-Path: <bounce-" << c << "-" << k << "@bad-net.test>\r\n"
                     << "From: security@paypal.com\r\n"
                     << "To: victim@example.org\r\n"
                     << "Subject: Urgent PayPal Account Alert #" << c << "-" << k << "\r\n"
                     << "Date: " << recent_date << "\r\n"
                     << "Message-ID: <storm-" << c << "-" << k << "@bad-net.test>\r\n\r\n"
                     << "Verify at https://www.paypal.com/signin or https://" << landing_dom
                     << "/camp/" << c << "/verify/" << k << "\r\n"
                     << "Spec reference: https://www.w3.org/TR/html5/\r\n";
                storm_messages.push_back(hdrs.str());
            } else if (adversarial_mode == 1) {
                // Real RSA-2048 DKIM signature with l=20 body-length stuffing!
                hdrs << "Return-Path: <bounce-" << c << "-" << k << "@stuffed-dkim.test>\r\n"
                     << "From: deals@stuffed-dkim.test\r\n"
                     << "To: victim@example.org\r\n"
                     << "Subject: Stuffed DKIM Campaign #" << c << "-" << k << "\r\n"
                     << "Date: " << recent_date << "\r\n"
                     << "Message-ID: <storm-" << c << "-" << k << "@stuffed-dkim.test>\r\n\r\n"
                     << "Benign signed prefix\r\n"
                     << "APPENDED UNSIGNED SPAM STUFFING https://" << landing_dom
                     << "/camp/" << c << "/stuff/" << k << "\r\n";
                storm_messages.push_back(signMessageWithLTagStuffing(
                    hdrs.str(), rsa.pkey.get(), "stuffed-dkim.test", "sel2048", 20));
            } else if (adversarial_mode == 2) {
                // 15-hop SPF include cycle
                hdrs << "Return-Path: <bounce-" << c << "-" << k << "@spf-cycle-0.evil.test>\r\n"
                     << "From: mailer@spf-cycle-0.evil.test\r\n"
                     << "To: victim@example.org\r\n"
                     << "Subject: SPF Cycle Campaign #" << c << "-" << k << "\r\n"
                     << "Date: " << recent_date << "\r\n"
                     << "Message-ID: <storm-" << c << "-" << k << "@spf-cycle-0.evil.test>\r\n\r\n"
                     << "Snowshoe campaign " << c << " sample " << k
                     << " link https://" << landing_dom << "/camp/" << c << "/go/" << k << "\r\n";
                storm_messages.push_back(hdrs.str());
            } else if (adversarial_mode == 3) {
                // 1000:1 PDF FlateDecode compression bomb + invalid UTF-8 bytes
                const std::string invalid_utf8("\xFF\xFE\x80\xC0\xAF", 5);
                hdrs << "Return-Path: <bounce-" << c << "-" << k << "@pdfbomb.test>\r\n"
                     << "From: invoice@pdfbomb.test\r\n"
                     << "To: victim@example.org\r\n"
                     << "Subject: Invoice " << invalid_utf8 << " #" << c << "-" << k << "\r\n"
                     << "Date: " << recent_date << "\r\n"
                     << "Message-ID: <storm-" << c << "-" << k << "@pdfbomb.test>\r\n"
                     << "MIME-Version: 1.0\r\n"
                     << "Content-Type: multipart/mixed; boundary=\"BOMB_BND\"\r\n\r\n"
                     << "--BOMB_BND\r\n"
                     << "Content-Type: text/plain; charset=utf-8\r\n\r\n"
                     << "Invalid UTF-8 " << invalid_utf8 << " https://" << landing_dom
                     << "/camp/" << c << "/doc/" << k << "\r\n"
                     << "--BOMB_BND\r\n"
                     << "Content-Type: application/pdf; name=\"invoice.pdf\"\r\n"
                     << "Content-Transfer-Encoding: base64\r\n"
                     << "Content-Disposition: attachment; filename=\"invoice.pdf\"\r\n\r\n"
                     << pdf_bomb_b64 << "\r\n"
                     << "--BOMB_BND--\r\n";
                storm_messages.push_back(hdrs.str());
            } else {
                // CRLF.CRLF SMTP DATA smuggling payload + invalid UTF-8 bytes
                const std::string invalid_utf8("\xF0\x28\x8C\xBC", 4);
                hdrs << "Return-Path: <bounce-" << c << "-" << k << "@smuggle.test>\r\n"
                     << "From: alerts@smuggle.test\r\n"
                     << "To: victim@example.org\r\n"
                     << "Subject: Smuggle " << invalid_utf8 << " #" << c << "-" << k << "\r\n"
                     << "Date: " << recent_date << "\r\n"
                     << "Message-ID: <storm-" << c << "-" << k << "@smuggle.test>\r\n\r\n"
                     << "Body line 1\r\n.\r\nMAIL FROM:<attacker@smuggle.test>\r\nDATA\r\n"
                     << "https://" << landing_dom << "/camp/" << c << "/smug/" << k << "\r\n";
                storm_messages.push_back(hdrs.str());
            }
        }
    }

    CHECK(storm_messages.size() == 500U);

    SnowshoeWhodisAdapter whodis_adapter(SPAMSHERIFF_MOCK_WHODIS);

    cli::EngineOptions opts;
    opts.data_dir = tmp.path / "data";
    opts.dns_override = &mock_dns;
    opts.whodis_override = &whodis_adapter;
    opts.auto_start_whodis = false;
    opts.evaluation_time_override = now_ts;

    cli::EngineFacade engine(opts);
    CHECK(engine.initialize());

    core::MailhostRecord mh;
    mh.kind = core::MailhostKind::DirectIngress;
    mh.label = "Benchmark MX";
    mh.trusted_domains = {"mx.example.org"};
    mh.authserv_ids = {"mx.example.org"};
    mh.calibrated_at = now_ts;
    CHECK(engine.addMailhost(mh).has_value());

    // Measure wall-clock analysis time across all 500 adversarial emails.
    const auto t_start = std::chrono::steady_clock::now();
    for (auto& raw : storm_messages) {
        engine.ingestRawBytes(std::move(raw), core::IngestSource::Cli);
    }
    const bool idle_ok = engine.waitUntilIdle(60s);
    const auto t_end = std::chrono::steady_clock::now();
    const double wall_seconds =
        std::chrono::duration<double>(t_end - t_start).count();

    CHECK(idle_ok);

    // Inspect results & verify 0 false-positive targets.
    const auto rows = engine.listRowSummaries();
    CHECK(rows.size() == 500U);

    uint64_t false_positive_targets = 0;
    uint64_t valid_origin_targets = 0;
    uint64_t spf_cycle_permerrors = 0;
    uint64_t dkim_l_tampered_seen = 0;
    int64_t smuggle_target_id = 0;

    for (const auto& row : rows) {
        // Every row subject must serialize cleanly as valid UTF-8 JSON.
        CHECK(core::isValidUtf8(row.subject_utf8));
        CHECK(!nuski::core::JsonValue(row.subject_utf8).serialize().empty());
        CHECK(row.injection_ip != "198.51.200.99");

        const auto detail = engine.getMessageDetail(row.msg_id);
        CHECK(detail.has_value());
        if (!detail.has_value()) {
            continue;
        }

        if (detail->auth.spf_verdict == core::AuthVerdict::PermError) {
            ++spf_cycle_permerrors;
        }
        for (const auto& sig : detail->auth.dkim_sigs) {
            if (sig.body_length_tampered) {
                ++dkim_l_tampered_seen;
                // l=-tampered DKIM must NEVER pass as Class B!
                CHECK(detail->auth.dkim_verdict != core::AuthVerdict::Pass);
            }
        }

        for (const auto& t : detail->targets) {
            if (!isEligibleTargetState(t.decision_state)) {
                continue;
            }
            const std::string contact_low = core::toLowerAscii(t.abuse_contact);
            const std::string op_low = core::toLowerAscii(t.operator_name);

            // False-positive invariants:
            //   - Never target spoofed victim paypal.com
            //   - Never target benign domain w3.org
            //   - Never emit an eligible Class C unauthenticated target
            if (contact_low.find("paypal") != std::string::npos ||
                op_low.find("paypal") != std::string::npos ||
                contact_low.find("w3.org") != std::string::npos ||
                t.evidence_class == core::EvidenceClass::ClassC_Unauthenticated) {
                ++false_positive_targets;
            }

            if (t.role == core::TargetRole::OriginNetwork &&
                t.evidence_class == core::EvidenceClass::ClassA_TrustedIngress) {
                ++valid_origin_targets;
                if (smuggle_target_id == 0 && row.subject_utf8.find("Smuggle") != std::string::npos) {
                    smuggle_target_id = t.id;
                }
            }
        }
    }

    CHECK(false_positive_targets == 0U);
    CHECK(valid_origin_targets == 500U);
    CHECK(spf_cycle_permerrors == 100U);
    CHECK(dkim_l_tampered_seen == 100U);

    // Verify ARF composition + dot-stuffing on an adversarial CRLF.CRLF smuggling email.
    CHECK(smuggle_target_id > 0);
    if (smuggle_target_id > 0) {
        const auto arf = engine.buildArfForTarget(smuggle_target_id);
        CHECK(arf.ok);
        const std::string stuffed = dispatch::dotStuffSmtpData(arf.rfc5322_message);
        const std::size_t first_term = stuffed.find("\r\n.\r\n");
        CHECK(first_term == stuffed.size() - 5U);
    }

    // Verify >= 5x Whodis call reduction via RIR CIDR coalescing!
    const auto metrics = engine.whodisMetrics();
    CHECK(metrics.total_ip_lookups == 500U);
    CHECK(metrics.whodis_targets_queried > 0U);
    CHECK(metrics.cidr_cache_hits >= 400U);
    const double reduction_factor =
        static_cast<double>(metrics.total_ip_lookups) /
        static_cast<double>(std::max<uint64_t>(1U, metrics.whodis_targets_queried));
    CHECK(reduction_factor >= 5.0);

    // Measure peak RSS via getrusage(RUSAGE_SELF) (ru_maxrss is in KiB on Linux).
    struct rusage ru{};
    CHECK(::getrusage(RUSAGE_SELF, &ru) == 0);
    const double peak_rss_mib = static_cast<double>(ru.ru_maxrss) / 1024.0;

    std::cout << std::fixed << std::setprecision(3)
              << "bench_500_storm: wall=" << wall_seconds << "s"
              << " | peak_rss=" << peak_rss_mib << " MiB"
              << " | ip_lookups=" << metrics.total_ip_lookups
              << " | cidr_hits=" << metrics.cidr_cache_hits
              << " | whodis_batches=" << metrics.whodis_batches_sent
              << " | whodis_targets=" << metrics.whodis_targets_queried
              << " | reduction=" << reduction_factor << "x"
              << " | false_positives=" << false_positive_targets << "\n";

    // Strict Release performance gates (guarded so sanitizer instrumentation never flakes).
#if defined(__has_feature)
#define SPAMSHERIFF_HAS_ASAN __has_feature(address_sanitizer)
#define SPAMSHERIFF_HAS_UBSAN __has_feature(undefined_behavior_sanitizer)
#else
#define SPAMSHERIFF_HAS_ASAN 0
#define SPAMSHERIFF_HAS_UBSAN 0
#endif

#if defined(NDEBUG) && !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_UNDEFINED__) && !SPAMSHERIFF_HAS_ASAN && !SPAMSHERIFF_HAS_UBSAN
    CHECK(wall_seconds <= 1.5);
    CHECK(peak_rss_mib <= 180.0);
#endif

    engine.shutdown();

    if (g_failures > 0) {
        std::cerr << "bench_500_storm FAILED with " << g_failures << " failure(s).\n";
        return 1;
    }
    std::cout << "bench_500_storm PASSED.\n";
    return 0;
}
