#include "test_platform.h"
#include "core/psl.h"
#include "core/sanitize.h"
#include "core/types.h"
#include "forensics/dkim_arc.h"
#include "forensics/received_chain.h"
#include "forensics/spf_dmarc.h"
#include "forensics/target_policy.h"
#include "mocks/mock_dns.h"
#include "parser/mime_parser.h"

#include <nuski/core/json.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <random>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace {

int g_failures = 0;
int g_cases_passed = 0;

void checkImpl(bool cond, const char* expr, int line) {
    if (!cond) {
        std::cerr << "[FAIL] line " << line << ": " << expr << "\n";
        ++g_failures;
    }
}

#define CHECK(expr) checkImpl(static_cast<bool>(expr), #expr, __LINE__)

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept {
        if (p != nullptr) {
            EVP_PKEY_free(p);
        }
    }
};
using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;

struct EvpPkeyCtxDeleter {
    void operator()(EVP_PKEY_CTX* c) const noexcept {
        if (c != nullptr) {
            EVP_PKEY_CTX_free(c);
        }
    }
};
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;

struct EvpMdCtxDeleter {
    void operator()(EVP_MD_CTX* c) const noexcept {
        if (c != nullptr) {
            EVP_MD_CTX_free(c);
        }
    }
};
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;

std::filesystem::path corpusPath(std::string_view name) {
    using spamsheriff::test::stringToUtf8Path;
    return stringToUtf8Path(SPAMSHERIFF_TEST_FIXTURES_DIR) / "corpus" / stringToUtf8Path(name);
}

std::string readWholeFile(const std::filesystem::path& p) {
    std::ifstream ifs(p, std::ios::binary);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return oss.str();
}

bool containsStr(const std::vector<std::string>& vec, std::string_view target) {
    return std::find(vec.begin(), vec.end(), target) != vec.end();
}

// --- Real Runtime OpenSSL 4.1.1 EVP Keygen & DKIM/ARC Signing Helpers ---
struct GeneratedKey {
    EvpPkeyPtr pkey;
    std::string dns_txt_value; // "v=DKIM1; k=...; p=..."
    std::string algorithm;     // "rsa-sha256" or "ed25519-sha256"
};

GeneratedKey generateRsaKey(int bits, const std::string& extra_tags = {}) {
    GeneratedKey gk;
    gk.algorithm = "rsa-sha256";
    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
    CHECK(ctx != nullptr);
    CHECK(EVP_PKEY_keygen_init(ctx.get()) == 1);
    CHECK(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), bits) == 1);
    EVP_PKEY* raw_key = nullptr;
    CHECK(EVP_PKEY_keygen(ctx.get(), &raw_key) == 1);
    gk.pkey.reset(raw_key);

    const int der_len = i2d_PUBKEY(gk.pkey.get(), nullptr);
    CHECK(der_len > 0);
    std::vector<uint8_t> der(static_cast<std::size_t>(der_len));
    unsigned char* out_ptr = der.data();
    CHECK(i2d_PUBKEY(gk.pkey.get(), &out_ptr) == der_len);

    gk.dns_txt_value = "v=DKIM1; k=rsa; " + extra_tags + "p=" + spamsheriff::core::base64Encode(der);
    return gk;
}

GeneratedKey generateEd25519Key(const std::string& extra_tags = {}) {
    GeneratedKey gk;
    gk.algorithm = "ed25519-sha256";
    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
    CHECK(ctx != nullptr);
    CHECK(EVP_PKEY_keygen_init(ctx.get()) == 1);
    EVP_PKEY* raw_key = nullptr;
    CHECK(EVP_PKEY_keygen(ctx.get(), &raw_key) == 1);
    gk.pkey.reset(raw_key);

    std::size_t raw_len = 32U;
    std::vector<uint8_t> pub(32U);
    CHECK(EVP_PKEY_get_raw_public_key(gk.pkey.get(), pub.data(), &raw_len) == 1);
    CHECK(raw_len == 32U);

    gk.dns_txt_value = "v=DKIM1; k=ed25519; " + extra_tags + "p=" + spamsheriff::core::base64Encode(pub);
    return gk;
}

// Builds a syntactically valid RSA SPKI DER public key of `modulus_bytes * 8` bits instantly
// (no slow or provider-restricted primegen) so <1024-bit and >4096-bit rejection are deterministic.
std::string buildSyntheticRsaSpkiDnsTxt(std::size_t modulus_bytes) {
    auto derLen = [](std::size_t len) -> std::vector<uint8_t> {
        if (len < 128U) {
            return {static_cast<uint8_t>(len)};
        }
        if (len <= 255U) {
            return {0x81U, static_cast<uint8_t>(len)};
        }
        return {0x82U, static_cast<uint8_t>((len >> 8U) & 0xFFU), static_cast<uint8_t>(len & 0xFFU)};
    };
    auto wrapTlv = [&](uint8_t tag, const std::vector<uint8_t>& body) {
        std::vector<uint8_t> out;
        out.push_back(tag);
        auto l = derLen(body.size());
        out.insert(out.end(), l.begin(), l.end());
        out.insert(out.end(), body.begin(), body.end());
        return out;
    };

    // Positive INTEGER (leading 0x00 + modulus_bytes with MSB=1 and LSB=1)
    std::vector<uint8_t> modulus(modulus_bytes + 1U, 0xA5U);
    modulus[0] = 0x00U;
    modulus[1] = 0x81U;
    modulus.back() = 0x01U;
    const auto mod_tlv = wrapTlv(0x02U, modulus);
    const auto exp_tlv = wrapTlv(0x02U, {0x01U, 0x00U, 0x01U}); // 65537

    std::vector<uint8_t> rsa_pub_seq_body = mod_tlv;
    rsa_pub_seq_body.insert(rsa_pub_seq_body.end(), exp_tlv.begin(), exp_tlv.end());
    const auto rsa_pub_seq = wrapTlv(0x30U, rsa_pub_seq_body);

    std::vector<uint8_t> bit_string_body;
    bit_string_body.push_back(0x00U); // 0 unused bits
    bit_string_body.insert(bit_string_body.end(), rsa_pub_seq.begin(), rsa_pub_seq.end());
    const auto bit_string = wrapTlv(0x03U, bit_string_body);

    // AlgorithmIdentifier: OID 1.2.840.113549.1.1.1 (rsaEncryption) + NULL
    const std::vector<uint8_t> alg_id = {
        0x30U, 0x0DU,
        0x06U, 0x09U, 0x2AU, 0x86U, 0x48U, 0x86U, 0xF7U, 0x0DU, 0x01U, 0x01U, 0x01U,
        0x05U, 0x00U,
    };

    std::vector<uint8_t> spki_body = alg_id;
    spki_body.insert(spki_body.end(), bit_string.begin(), bit_string.end());
    const auto spki = wrapTlv(0x30U, spki_body);
    return "v=DKIM1; k=rsa; p=" + spamsheriff::core::base64Encode(spki);
}

std::string evpSignBase64(
    EVP_PKEY* pkey,
    std::string_view algorithm,
    std::string_view data) {
    EvpMdCtxPtr ctx(EVP_MD_CTX_new());
    CHECK(ctx != nullptr);

    if (algorithm == "ed25519-sha256") {
        const auto h = spamsheriff::core::sha256Bytes(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(data.data()), data.size()));
        CHECK(EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, pkey) == 1);
        std::size_t sig_len = 0;
        CHECK(EVP_DigestSign(ctx.get(), nullptr, &sig_len, h.data(), h.size()) == 1);
        std::vector<uint8_t> sig(sig_len);
        CHECK(EVP_DigestSign(ctx.get(), sig.data(), &sig_len, h.data(), h.size()) == 1);
        sig.resize(sig_len);
        return spamsheriff::core::base64Encode(sig);
    }

    CHECK(EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, pkey) == 1);
    std::size_t sig_len = 0;
    CHECK(EVP_DigestSign(
              ctx.get(),
              nullptr,
              &sig_len,
              reinterpret_cast<const unsigned char*>(data.data()),
              data.size()) == 1);
    std::vector<uint8_t> sig(sig_len);
    CHECK(EVP_DigestSign(
              ctx.get(),
              sig.data(),
              &sig_len,
              reinterpret_cast<const unsigned char*>(data.data()),
              data.size()) == 1);
    sig.resize(sig_len);
    return spamsheriff::core::base64Encode(sig);
}

// Signs an RFC 5322 message by prepending a real DKIM-Signature header using OpenSSL EVP.
std::string signMessageWithDkim(
    const std::string& raw_email,
    const GeneratedKey& key,
    const std::string& domain_d,
    const std::string& selector_s,
    const std::string& canon_c,
    const std::string& h_tag,
    const std::string& extra_sig_tags = {},
    int64_t l_tag = -1) {
    using namespace spamsheriff::forensics;

    // Split headers and body
    const std::size_t sep = raw_email.find("\r\n\r\n");
    CHECK(sep != std::string::npos);
    const std::string raw_body = raw_email.substr(sep + 4U);

    const bool body_relaxed = (canon_c.find("/relaxed") != std::string::npos);
    const bool hdr_relaxed = (canon_c.rfind("relaxed", 0) == 0U);
    const std::string canon_body =
        body_relaxed ? canonicalizeBodyRelaxed(raw_body) : canonicalizeBodySimple(raw_body);

    std::string_view hashed_body(canon_body);
    if (l_tag >= 0 && static_cast<std::size_t>(l_tag) <= canon_body.size()) {
        hashed_body = hashed_body.substr(0, static_cast<std::size_t>(l_tag));
    }
    const auto bh_bytes = spamsheriff::core::sha256Bytes(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(hashed_body.data()), hashed_body.size()));
    const std::string bh_b64 = spamsheriff::core::base64Encode(bh_bytes);

    std::string dkim_prefix =
        "DKIM-Signature: v=1; a=" + key.algorithm + "; c=" + canon_c +
        "; d=" + domain_d + "; s=" + selector_s + "; h=" + h_tag + "; ";
    if (l_tag >= 0) {
        dkim_prefix += "l=" + std::to_string(l_tag) + "; ";
    }
    if (!extra_sig_tags.empty()) {
        dkim_prefix += extra_sig_tags;
        if (dkim_prefix.back() != ' ') {
            dkim_prefix += ' ';
        }
    }
    dkim_prefix += "bh=" + bh_b64 + "; b=";

    // Parse existing headers to select bottom-up per RFC 6376 §5.4.2
    spamsheriff::parser::MimeParser parser;
    spamsheriff::parser::ParseOptions popts;
    popts.extract_urls = false;
    popts.run_esp_saas_rules = false;
    popts.compute_hashes = false;
    const auto parsed = parser.parse(raw_email, popts);

    std::unordered_map<std::string, std::vector<std::size_t>> by_name;
    for (std::size_t i = 0; i < parsed.headers.size(); ++i) {
        by_name[parsed.headers[i].name_lower].push_back(i);
    }

    std::string signing_input;
    std::size_t pos = 0;
    while (pos <= h_tag.size()) {
        const std::size_t col = h_tag.find(':', pos);
        const std::string name = spamsheriff::core::toLowerAscii(
            col == std::string::npos ? h_tag.substr(pos) : h_tag.substr(pos, col - pos));
        auto it = by_name.find(name);
        if (it != by_name.end() && !it->second.empty()) {
            const std::size_t idx = it->second.back();
            it->second.pop_back();
            const auto& hs = parsed.headers[idx];
            const std::string_view raw_hdr =
                std::string_view(raw_email).substr(hs.raw_span.offset, hs.raw_span.length);
            signing_input += hdr_relaxed
                ? canonicalizeHeaderRelaxed(raw_hdr, true)
                : canonicalizeHeaderSimple(raw_hdr, true);
        }
        if (col == std::string::npos) {
            break;
        }
        pos = col + 1U;
    }

    signing_input += hdr_relaxed
        ? canonicalizeHeaderRelaxed(dkim_prefix, false)
        : canonicalizeHeaderSimple(dkim_prefix, false);

    const std::string b_b64 = evpSignBase64(key.pkey.get(), key.algorithm, signing_input);
    return dkim_prefix + b_b64 + "\r\n" + raw_email;
}

// Prepends one real RFC 8617 ARC set (AAR + AMS + AS) at instance `inst_i` to `raw_email`.
std::string prependArcSet(
    const std::string& raw_email,
    uint32_t inst_i,
    const std::string& cv,
    const std::string& authserv_and_results,
    const GeneratedKey& key,
    const std::string& domain_d,
    const std::string& selector_s,
    const std::string& ams_h_tag = "from:to:subject:date",
    bool inject_forbidden_h_in_as = false) {
    using namespace spamsheriff::forensics;

    const std::size_t sep = raw_email.find("\r\n\r\n");
    CHECK(sep != std::string::npos);
    const std::string raw_body = raw_email.substr(sep + 4U);

    // 1. AAR(i)
    const std::string aar_hdr =
        "ARC-Authentication-Results: i=" + std::to_string(inst_i) + "; " + authserv_and_results;

    // 2. AMS(i) (relaxed/relaxed)
    const std::string canon_body = canonicalizeBodyRelaxed(raw_body);
    const auto bh_bytes = spamsheriff::core::sha256Bytes(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(canon_body.data()), canon_body.size()));
    const std::string bh_b64 = spamsheriff::core::base64Encode(bh_bytes);

    const std::string ams_prefix =
        "ARC-Message-Signature: i=" + std::to_string(inst_i) + "; a=" + key.algorithm +
        "; c=relaxed/relaxed; d=" + domain_d + "; s=" + selector_s +
        "; h=" + ams_h_tag + "; bh=" + bh_b64 + "; b=";

    spamsheriff::parser::MimeParser parser;
    spamsheriff::parser::ParseOptions popts;
    popts.extract_urls = false;
    popts.run_esp_saas_rules = false;
    popts.compute_hashes = false;
    const auto parsed = parser.parse(raw_email, popts);

    std::unordered_map<std::string, std::vector<std::size_t>> by_name;
    for (std::size_t i = 0; i < parsed.headers.size(); ++i) {
        by_name[parsed.headers[i].name_lower].push_back(i);
    }

    std::string ams_input;
    std::size_t pos = 0;
    while (pos <= ams_h_tag.size()) {
        const std::size_t col = ams_h_tag.find(':', pos);
        const std::string name = spamsheriff::core::toLowerAscii(
            col == std::string::npos ? ams_h_tag.substr(pos) : ams_h_tag.substr(pos, col - pos));
        auto it = by_name.find(name);
        if (it != by_name.end() && !it->second.empty()) {
            const std::size_t idx = it->second.back();
            it->second.pop_back();
            const auto& hs = parsed.headers[idx];
            ams_input += canonicalizeHeaderRelaxed(
                std::string_view(raw_email).substr(hs.raw_span.offset, hs.raw_span.length), true);
        }
        if (col == std::string::npos) {
            break;
        }
        pos = col + 1U;
    }
    ams_input += canonicalizeHeaderRelaxed(ams_prefix, false);
    const std::string ams_b64 = evpSignBase64(key.pkey.get(), key.algorithm, ams_input);
    const std::string ams_hdr = ams_prefix + ams_b64;

    // 3. AS(i): signs AAR(1..i), AMS(1..i), AS(1..i-1), AS(i)[b=]
    // Gather existing ARC headers for 1..inst_i-1
    std::unordered_map<uint32_t, std::string> prev_aar;
    std::unordered_map<uint32_t, std::string> prev_ams;
    std::unordered_map<uint32_t, std::string> prev_as;
    for (const auto& hs : parsed.headers) {
        if (hs.name_lower == "arc-authentication-results" ||
            hs.name_lower == "arc-message-signature" ||
            hs.name_lower == "arc-seal") {
            const std::string_view raw_h =
                std::string_view(raw_email).substr(hs.raw_span.offset, hs.raw_span.length);
            const std::size_t ipos = hs.value_utf8.find("i=");
            if (ipos != std::string::npos) {
                const uint32_t k = static_cast<uint32_t>(std::stoul(hs.value_utf8.substr(ipos + 2U)));
                if (hs.name_lower == "arc-authentication-results") prev_aar[k] = std::string(raw_h);
                else if (hs.name_lower == "arc-message-signature") prev_ams[k] = std::string(raw_h);
                else prev_as[k] = std::string(raw_h);
            }
        }
    }

    std::string as_prefix =
        "ARC-Seal: i=" + std::to_string(inst_i) + "; a=" + key.algorithm +
        "; cv=" + cv + "; d=" + domain_d + "; s=" + selector_s + "; ";
    if (inject_forbidden_h_in_as) {
        as_prefix += "h=from:subject; ";
    }
    as_prefix += "b=";

    std::string as_input;
    for (uint32_t j = 1U; j < inst_i; ++j) {
        as_input += canonicalizeHeaderRelaxed(prev_aar[j], true);
        as_input += canonicalizeHeaderRelaxed(prev_ams[j], true);
        as_input += canonicalizeHeaderRelaxed(prev_as[j], true);
    }
    as_input += canonicalizeHeaderRelaxed(aar_hdr, true);
    as_input += canonicalizeHeaderRelaxed(ams_hdr, true);
    as_input += canonicalizeHeaderRelaxed(as_prefix, false);

    const std::string as_b64 = evpSignBase64(key.pkey.get(), key.algorithm, as_input);
    const std::string as_hdr = as_prefix + as_b64;

    return as_hdr + "\r\n" + ams_hdr + "\r\n" + aar_hdr + "\r\n" + raw_email;
}

spamsheriff::core::ParsedMessage parseEmail(
    std::string_view raw,
    const spamsheriff::core::IPslLookup* psl = nullptr) {
    spamsheriff::parser::MimeParser parser;
    spamsheriff::parser::ParseOptions opts;
    opts.psl = psl;
    return parser.parse(raw, opts);
}

spamsheriff::core::MailhostRecord makeDirectIngress(
    const std::string& label,
    std::vector<std::string> domains,
    std::vector<std::string> cidrs = {},
    std::vector<std::string> authserv_ids = {}) {
    spamsheriff::core::MailhostRecord mh;
    mh.id = 1;
    mh.kind = spamsheriff::core::MailhostKind::DirectIngress;
    mh.label = label;
    mh.trusted_domains = std::move(domains);
    mh.trusted_cidrs = std::move(cidrs);
    mh.authserv_ids = std::move(authserv_ids);
    mh.calibrated_at = 1797600000;
    return mh;
}

spamsheriff::core::MailhostRecord makeTrustedForwarder(
    const std::string& label,
    std::vector<std::string> domains,
    std::vector<std::string> cidrs = {}) {
    spamsheriff::core::MailhostRecord mh;
    mh.id = 2;
    mh.kind = spamsheriff::core::MailhostKind::TrustedForwarder;
    mh.label = label;
    mh.trusted_domains = std::move(domains);
    mh.trusted_cidrs = std::move(cidrs);
    mh.calibrated_at = 1797600000;
    return mh;
}

// ============================================================================
// SECTION 1: Received Trust-Boundary Walker & Auto-Calibration (Cases 1 - 13)
// ============================================================================
void testReceivedChainAndCalibration(const spamsheriff::core::PslLookup& psl) {
    using namespace spamsheriff::forensics;
    using namespace spamsheriff::core;

    // Case 1: Postfix dialect
    {
        const auto hop = parseReceivedHeader(
            "from mail.spammer.xyz (r1.spammer.xyz [198.51.100.11]) "
            "by mx1.mycorp.example (Postfix) with ESMTPS id 4ABC9912 "
            "for <u@mycorp.example>; Fri, 18 Dec 2026 18:00:00 +0000", 0);
        CHECK(hop.from_ip == "198.51.100.11");
        CHECK(hop.helo == "mail.spammer.xyz");
        CHECK(hop.rdns == "r1.spammer.xyz");
        CHECK(hop.by_host == "mx1.mycorp.example");
        CHECK(hop.queue_id == "4ABC9912");
        CHECK(hop.timestamp_utc > 0);
        ++g_cases_passed;
    }

    // Case 2: Exim dialect
    {
        const auto hop = parseReceivedHeader(
            "from [203.0.113.22]:51234 (helo=bot.evil.tld) "
            "by mx.exim.example with esmtps (TLS1.3) id 1rAbCd-000999-XY; "
            "Fri, 18 Dec 2026 18:01:00 +0000", 0);
        CHECK(hop.from_ip == "203.0.113.22");
        CHECK(hop.helo == "bot.evil.tld");
        CHECK(hop.by_host == "mx.exim.example");
        CHECK(hop.queue_id == "1rAbCd-000999-XY");
        ++g_cases_passed;
    }

    // Case 3: Sendmail dialect
    {
        const auto hop = parseReceivedHeader(
            "from host.bad.tld (ptr.bad.tld [198.51.100.33]) "
            "by mx.sendmail.example (8.15.2/8.15.2) with ESMTP id 6BI100a1002345; "
            "Fri, 18 Dec 2026 18:02:00 +0000", 0);
        CHECK(hop.from_ip == "198.51.100.33");
        CHECK(hop.rdns == "ptr.bad.tld");
        CHECK(hop.by_host == "mx.sendmail.example");
        CHECK(hop.queue_id == "6BI100a1002345");
        ++g_cases_passed;
    }

    // Case 4: Exchange / M365 dialect
    {
        const auto hop = parseReceivedHeader(
            "from NAM12-BN8-obe.outbound.protection.outlook.com (104.47.55.170) "
            "by SN6PR01MB1234.prod.exchangelabs.com (2603:10b6:805:12::15) "
            "with Microsoft SMTP Server (version=TLS1_2) id 15.20.8123.14 via Frontend Transport; "
            "Fri, 18 Dec 2026 18:03:00 +0000", 0);
        CHECK(hop.from_ip == "104.47.55.170");
        CHECK(hop.by_host == "sn6pr01mb1234.prod.exchangelabs.com");
        CHECK(hop.queue_id == "15.20.8123.14");
        ++g_cases_passed;
    }

    // Case 5: Gmail dialect fixture with 'by <ipv6>' without 'from' + forged lower hops + scoped AR
    {
        const std::string raw = readWholeFile(corpusPath("gmail_spoofed_from_valid_rp.eml"));
        const auto msg = parseEmail(raw, &psl);
        const std::vector<MailhostRecord> mhs = {
            makeDirectIngress("Gmail", {"google.com"}, {"2002:a05::/32"}, {"mx.google.com"}),
        };
        const auto chain = walkReceivedChain(msg, mhs);
        CHECK(chain.has_trusted_boundary);
        CHECK(chain.injection_hop_index == 1);
        CHECK(chain.injection_ip == "198.51.100.42");
        CHECK(chain.hops.size() == 3U);
        CHECK(chain.hops[0].trust_class == TrustClass::TrustedIngress);
        CHECK(chain.hops[0].from_ip.empty());
        CHECK(chain.hops[1].trust_class == TrustClass::InjectionBoundary);
        CHECK(chain.hops[2].trust_class == TrustClass::UntrustedBelowBoundary);
        // Only mx.google.com AR accepted; forged.mx.google.com below boundary rejected!
        CHECK(chain.trusted_auth_results.size() == 1U);
        CHECK(chain.trusted_auth_results[0].authserv_id == "mx.google.com");
        ++g_cases_passed;
    }

    // Case 6: AWS SES dialect
    {
        const auto hop = parseReceivedHeader(
            "from a8-22.smtp-out.amazonses.com (a8-22.smtp-out.amazonses.com [54.240.8.22]) "
            "by mx1.mycorp.example with ESMTPS id SES9988; Fri, 18 Dec 2026 18:04:00 +0000", 0);
        CHECK(hop.from_ip == "54.240.8.22");
        CHECK(hop.rdns == "a8-22.smtp-out.amazonses.com");
        CHECK(hop.queue_id == "SES9988");
        ++g_cases_passed;
    }

    // Case 7: IPv6 literals ([IPv6:...], bare IPv6)
    {
        const auto hop1 = parseReceivedHeader(
            "from mail6.evil.tld (mail6.evil.tld [IPv6:2001:db8:abcd::42]) "
            "by mx1.mycorp.example with ESMTPS id V6ID1; Fri, 18 Dec 2026 18:05:00 +0000", 0);
        CHECK(hop1.from_ip == "2001:db8:abcd::42");
        const auto hop2 = parseReceivedHeader(
            "from mail6.evil.tld (2606:2800:220:1::1) "
            "by mx1.mycorp.example with ESMTPS id V6ID2; Fri, 18 Dec 2026 18:05:00 +0000", 0);
        CHECK(hop2.from_ip == "2606:2800:220:1::1");
        ++g_cases_passed;
    }

    // Case 8: Internal 10/8 AV scanner relay inside trusted boundary
    {
        const std::string raw = readWholeFile(corpusPath("postfix_internal_av_relay.eml"));
        const auto msg = parseEmail(raw, &psl);
        const std::vector<MailhostRecord> mhs = {
            makeDirectIngress("MyCorp", {"mycorp.example"}, {}, {"mx1.mycorp.example"}),
        };
        const auto chain = walkReceivedChain(msg, mhs);
        CHECK(chain.has_trusted_boundary);
        CHECK(chain.injection_hop_index == 1);
        CHECK(chain.injection_ip == "185.220.101.77");
        CHECK(chain.hops[0].trust_class == TrustClass::TrustedIngress);
        CHECK(chain.hops[1].trust_class == TrustClass::InjectionBoundary);
        CHECK(chain.hops[2].trust_class == TrustClass::UntrustedBelowBoundary);
        ++g_cases_passed;
    }

    // Case 9: RFC 8601 Authentication-Results spoofed authserv-id & below-boundary injection rejected
    {
        const std::string raw =
            "Received: from attacker.xyz ([198.51.100.77]) by mx1.mycorp.example with ESMTP id Q1; Fri, 18 Dec 2026 18:00:00 +0000\r\n"
            "Authentication-Results: mx1.mycorp.example; spf=fail smtp.mailfrom=paypal.com\r\n"
            "Received: from forged.victim.org ([203.0.113.10]) by attacker.xyz with SMTP id F1; Fri, 18 Dec 2026 17:59:00 +0000\r\n"
            "Authentication-Results: mx1.mycorp.example; spf=pass smtp.mailfrom=paypal.com\r\n"
            "Authentication-Results: evil-spoof.xyz; dmarc=pass header.from=paypal.com\r\n"
            "From: a@paypal.com\r\nSubject: test\r\n\r\nhi\r\n";
        const auto msg = parseEmail(raw, &psl);
        const auto chain = walkReceivedChain(msg, {makeDirectIngress("Corp", {"mycorp.example"}, {}, {"mx1.mycorp.example"})});
        CHECK(chain.trusted_auth_results.size() == 1U);
        CHECK(chain.trusted_auth_results[0].methods.size() == 1U);
        CHECK(chain.trusted_auth_results[0].methods[0].verdict == AuthVerdict::Fail);
        ++g_cases_passed;
    }

    // Case 10: Clock skew detection (>15 min backward jump flagged; <=15 min clean)
    {
        const std::string skewed =
            "Received: from av.internal ([10.0.0.5]) by mx1.mycorp.example with ESMTP id C1; Fri, 18 Dec 2026 18:00:00 +0000\r\n"
            "Received: from evil.xyz ([198.51.100.88]) by av.internal with ESMTP id C2; Fri, 18 Dec 2026 18:25:00 +0000\r\n"
            "From: a@evil.xyz\r\nSubject: skew\r\n\r\nbody\r\n";
        const auto chain_skew = walkReceivedChain(
            parseEmail(skewed, &psl),
            {makeDirectIngress("Corp", {"mycorp.example"})});
        CHECK(chain_skew.has_clock_skew);
        CHECK(containsStr(chain_skew.anomalies, "CLOCK_SKEW_BACKWARD"));

        const std::string ok_skew =
            "Received: from av.internal ([10.0.0.5]) by mx1.mycorp.example with ESMTP id C1; Fri, 18 Dec 2026 18:00:00 +0000\r\n"
            "Received: from evil.xyz ([198.51.100.88]) by av.internal with ESMTP id C2; Fri, 18 Dec 2026 18:05:00 +0000\r\n"
            "From: a@evil.xyz\r\nSubject: ok\r\n\r\nbody\r\n";
        const auto chain_ok = walkReceivedChain(
            parseEmail(ok_skew, &psl),
            {makeDirectIngress("Corp", {"mycorp.example"})});
        CHECK(!chain_ok.has_clock_skew);
        ++g_cases_passed;
    }

    // Case 11: Non-ARC forwarder markers (SRS0=, SRS1=, X-Forwarded-To, Resent-From, List-Id)
    {
        const std::string raw = readWholeFile(corpusPath("non_arc_srs_forwarder.eml"));
        const auto chain = walkReceivedChain(
            parseEmail(raw, &psl),
            {makeDirectIngress("Corp", {"mycorp.example"})});
        CHECK(chain.forwarder_detected);
        CHECK(containsStr(chain.anomalies, "FORWARDER_DETECTED_HOLD"));
        CHECK(containsStr(chain.forwarder_markers, "x-forwarded-to"));
        CHECK(containsStr(chain.forwarder_markers, "srs0"));

        const std::string list_raw =
            "Received: from lists.org ([198.51.100.50]) by mx1.mycorp.example with ESMTP id L1; Fri, 18 Dec 2026 18:00:00 +0000\r\n"
            "List-Id: <announce.lists.org>\r\nResent-From: mod@lists.org\r\nReturn-Path: <SRS1=x=y@lists.org>\r\n"
            "From: a@evil.xyz\r\nSubject: list\r\n\r\nhi\r\n";
        const auto chain_list = walkReceivedChain(
            parseEmail(list_raw, &psl),
            {makeDirectIngress("Corp", {"mycorp.example"})});
        CHECK(chain_list.forwarder_detected);
        CHECK(containsStr(chain_list.forwarder_markers, "list-id"));
        CHECK(containsStr(chain_list.forwarder_markers, "resent-from"));
        CHECK(containsStr(chain_list.forwarder_markers, "srs1"));

        // Self-originated bulk spam List-ID matching From: domain MUST NOT trigger forwarder hold,
        // while third-party List-Id (even if Return-Path matches the list domain) STILL triggers hold!
        const std::string self_list_raw =
            "Received: from mails.spammer.example ([198.51.100.61]) by mx1.mycorp.example with ESMTPS id SL1; Fri, 18 Dec 2026 18:00:00 +0000\r\n"
            "List-ID: <campaign-15.list-15.mails.spammer.example>\r\n"
            "Return-Path: <bounce@mails.spammer.example>\r\n"
            "From: support@mails.spammer.example\r\n"
            "Subject: Bulk promo\r\n\r\nhi\r\n";
        const auto self_msg_psl = parseEmail(self_list_raw, &psl);
        const auto self_msg_nopsl = parseEmail(self_list_raw, nullptr);
        CHECK(!self_msg_psl.has_forwarder_markers);
        CHECK(!self_msg_nopsl.has_forwarder_markers);
        const auto self_chain = walkReceivedChain(
            self_msg_psl, {makeDirectIngress("Corp", {"mycorp.example"})});
        CHECK(!self_chain.forwarder_detected);
        CHECK(!containsStr(self_chain.anomalies, "FORWARDER_DETECTED_HOLD"));
        CHECK(!containsStr(self_chain.forwarder_markers, "list-id"));
        const auto self_inferred = inferInboundBoundaryWhenUncalibrated(self_msg_psl);
        CHECK(!self_inferred.forwarder_detected);
        CHECK(!containsStr(self_inferred.anomalies, "FORWARDER_DETECTED_HOLD"));

        const std::string third_party_list_raw =
            "Received: from lists.org ([198.51.100.52]) by mx1.mycorp.example with ESMTPS id TL1; Fri, 18 Dec 2026 18:00:00 +0000\r\n"
            "List-Id: \"Announcements\" <announce.lists.org>\r\n"
            "Return-Path: <announce-bounces@lists.org>\r\n"
            "From: sender@evil.example\r\n"
            "Subject: Third-party list\r\n\r\nhi\r\n";
        const auto tp_msg_psl = parseEmail(third_party_list_raw, &psl);
        const auto tp_msg_nopsl = parseEmail(third_party_list_raw, nullptr);
        CHECK(tp_msg_psl.has_forwarder_markers);
        CHECK(tp_msg_nopsl.has_forwarder_markers);
        const auto tp_chain = walkReceivedChain(
            tp_msg_psl, {makeDirectIngress("Corp", {"mycorp.example"})});
        CHECK(tp_chain.forwarder_detected);
        CHECK(containsStr(tp_chain.forwarder_markers, "list-id"));
        CHECK(containsStr(tp_chain.anomalies, "FORWARDER_DETECTED_HOLD"));
        const auto tp_inferred = inferInboundBoundaryWhenUncalibrated(tp_msg_psl);
        CHECK(tp_inferred.forwarder_detected);
        CHECK(containsStr(tp_inferred.forwarder_markers, "list-id"));
        CHECK(containsStr(tp_inferred.anomalies, "FORWARDER_DETECTED_HOLD"));

        // Multi-label ccTLD and unlisted/private public suffix third-party List-Id MUST fail closed
        // both with and without PSL (never falsely align across distinct registrable domains!)
        const std::string cctld_list_raw =
            "Received: from lists.co.uk ([198.51.100.53]) by mx1.mycorp.example with ESMTPS id TL2; Fri, 18 Dec 2026 18:00:00 +0000\r\n"
            "List-Id: <announce.lists.co.uk>\r\n"
            "From: sender@evil.co.uk\r\n"
            "Subject: ccTLD list\r\n\r\nhi\r\n";
        CHECK(parseEmail(cctld_list_raw, &psl).has_forwarder_markers);
        CHECK(parseEmail(cctld_list_raw, nullptr).has_forwarder_markers);
        const auto cctld_chain = walkReceivedChain(
            parseEmail(cctld_list_raw, nullptr), {makeDirectIngress("Corp", {"mycorp.example"})});
        CHECK(cctld_chain.forwarder_detected);
        CHECK(containsStr(cctld_chain.forwarder_markers, "list-id"));

        const std::string asn_au_list_raw =
            "Received: from listop.asn.au ([198.51.100.54]) by mx1.mycorp.example with ESMTPS id TL3; Fri, 18 Dec 2026 18:00:00 +0000\r\n"
            "List-Id: <announce.listop.asn.au>\r\n"
            "From: sender@spammer.asn.au\r\n"
            "Subject: asn.au list\r\n\r\nhi\r\n";
        const auto asn_au_psl = parseEmail(asn_au_list_raw, &psl);
        const auto asn_au_nopsl = parseEmail(asn_au_list_raw, nullptr);
        CHECK(asn_au_psl.has_forwarder_markers);
        CHECK(asn_au_nopsl.has_forwarder_markers);
        const auto asn_au_chain_psl = walkReceivedChain(
            asn_au_psl, {makeDirectIngress("Corp", {"mycorp.example"})});
        CHECK(asn_au_chain_psl.forwarder_detected);
        CHECK(containsStr(asn_au_chain_psl.forwarder_markers, "list-id"));
        CHECK(containsStr(asn_au_chain_psl.anomalies, "FORWARDER_DETECTED_HOLD"));
        const auto asn_au_chain_nopsl = walkReceivedChain(
            asn_au_nopsl, {makeDirectIngress("Corp", {"mycorp.example"})});
        CHECK(asn_au_chain_nopsl.forwarder_detected);
        CHECK(containsStr(asn_au_chain_nopsl.forwarder_markers, "list-id"));
        CHECK(containsStr(asn_au_chain_nopsl.anomalies, "FORWARDER_DETECTED_HOLD"));
        const auto asn_au_inferred = inferInboundBoundaryWhenUncalibrated(asn_au_nopsl);
        CHECK(asn_au_inferred.forwarder_detected);
        CHECK(containsStr(asn_au_inferred.forwarder_markers, "list-id"));
        CHECK(containsStr(asn_au_inferred.anomalies, "FORWARDER_DETECTED_HOLD"));

        const std::string github_io_list_raw =
            "Received: from foo.github.io ([198.51.100.55]) by mx1.mycorp.example with ESMTPS id TL4; Fri, 18 Dec 2026 18:00:00 +0000\r\n"
            "List-Id: <list.foo.github.io>\r\n"
            "From: sender@bar.github.io\r\n"
            "Subject: github.io list\r\n\r\nhi\r\n";
        const auto gh_psl = parseEmail(github_io_list_raw, &psl);
        const auto gh_nopsl = parseEmail(github_io_list_raw, nullptr);
        CHECK(gh_psl.has_forwarder_markers);
        CHECK(gh_nopsl.has_forwarder_markers);
        const auto gh_chain_psl = walkReceivedChain(
            gh_psl, {makeDirectIngress("Corp", {"mycorp.example"})});
        CHECK(gh_chain_psl.forwarder_detected);
        CHECK(containsStr(gh_chain_psl.forwarder_markers, "list-id"));
        CHECK(containsStr(gh_chain_psl.anomalies, "FORWARDER_DETECTED_HOLD"));
        const auto gh_chain_nopsl = walkReceivedChain(
            gh_nopsl, {makeDirectIngress("Corp", {"mycorp.example"})});
        CHECK(gh_chain_nopsl.forwarder_detected);
        CHECK(containsStr(gh_chain_nopsl.forwarder_markers, "list-id"));
        CHECK(containsStr(gh_chain_nopsl.anomalies, "FORWARDER_DETECTED_HOLD"));
        const auto gh_inferred = inferInboundBoundaryWhenUncalibrated(gh_nopsl);
        CHECK(gh_inferred.forwarder_detected);
        CHECK(containsStr(gh_inferred.forwarder_markers, "list-id"));
        CHECK(containsStr(gh_inferred.anomalies, "FORWARDER_DETECTED_HOLD"));
        ++g_cases_passed;
    }

    // Case 12: calibrateMailhostsFromSamples (>= 5 good emails, >= 95% consensus)
    {
        std::vector<ParsedMessage> four_samples;
        for (int i = 0; i < 4; ++i) {
            four_samples.push_back(parseEmail(
                "Received: from peer.net ([198.51.100.1]) by mx1.fastcorp.org with ESMTP id Q1; Fri, 18 Dec 2026 18:00:00 +0000\r\n"
                "Authentication-Results: mx1.fastcorp.org; spf=pass\r\nFrom: a@peer.net\r\nSubject: ok\r\n\r\nhi\r\n",
                &psl));
        }
        const auto too_few = calibrateMailhostsFromSamples(four_samples, &psl, 1797600000);
        CHECK(!too_few.ok);

        // 20 samples: 19 match fastcorp.org (95%), 1 outlier -> PASS!
        std::vector<ParsedMessage> twenty_samples;
        for (int i = 0; i < 19; ++i) {
            twenty_samples.push_back(parseEmail(
                "Received: from peer" + std::to_string(i) + ".net ([198.51.100." + std::to_string(i + 1) +
                "]) by mx" + std::to_string((i % 2) + 1) + ".fastcorp.org with ESMTP id Q" + std::to_string(i) +
                "; Fri, 18 Dec 2026 18:00:00 +0000\r\nAuthentication-Results: mx.fastcorp.org; spf=pass\r\n"
                "From: a@peer.net\r\nSubject: ok\r\n\r\nhi\r\n",
                &psl));
        }
        twenty_samples.push_back(parseEmail(
            "Received: from peer.net ([198.51.100.99]) by other.unrelated.net with ESMTP id QX; Fri, 18 Dec 2026 18:00:00 +0000\r\n"
            "From: a@peer.net\r\nSubject: outlier\r\n\r\nhi\r\n",
            &psl));
        const auto cal_ok = calibrateMailhostsFromSamples(twenty_samples, &psl, 1797600000);
        CHECK(cal_ok.ok);
        CHECK(cal_ok.mailhost.kind == MailhostKind::DirectIngress);
        CHECK(containsStr(cal_ok.mailhost.trusted_domains, "fastcorp.org"));
        CHECK(containsStr(cal_ok.mailhost.authserv_ids, "mx.fastcorp.org"));

        // 10 samples: 9 match (90% < 95%) -> FAIL!
        std::vector<ParsedMessage> low_consensus(twenty_samples.begin(), twenty_samples.begin() + 9);
        low_consensus.push_back(twenty_samples.back());
        const auto cal_fail = calibrateMailhostsFromSamples(low_consensus, &psl, 1797600000);
        CHECK(!cal_fail.ok);
        ++g_cases_passed;
    }

    // Case 13: Property Test — injecting random forged Received & fake AR below trusted ingress
    // NEVER alters Injection IP, Arrival-Date, or leaks forged hops as trusted!
    {
        std::mt19937 rng(20261218U);
        const std::vector<MailhostRecord> mhs = {
            makeDirectIngress("Corp", {"mycorp.example"}, {}, {"mx1.mycorp.example"}),
        };
        const std::string trusted_top =
            "Received: from av.internal ([10.10.0.2]) by mx1.mycorp.example with ESMTP id TOP1; Fri, 18 Dec 2026 18:10:05 +0000\r\n"
            "Authentication-Results: mx1.mycorp.example; spf=pass smtp.mailfrom=evil.xyz\r\n"
            "Received: from real-injector.evil.xyz ([198.51.100.201]) by av.internal with ESMTPS id INJ1; Fri, 18 Dec 2026 18:10:00 +0000\r\n";

        const auto baseline = walkReceivedChain(
            parseEmail(trusted_top + "From: a@evil.xyz\r\nSubject: prop\r\n\r\nbody\r\n", &psl), mhs);
        CHECK(baseline.has_trusted_boundary);
        CHECK(baseline.injection_ip == "198.51.100.201");

        for (int trial = 0; trial < 50; ++trial) {
            std::string forged_block;
            const int n_forged = static_cast<int>((rng() % 15U) + 1U);
            for (int f = 0; f < n_forged; ++f) {
                const uint32_t oct = (rng() % 200U) + 10U;
                forged_block += "Received: from victim" + std::to_string(f) + ".innocent.org ([203.0.113." +
                                std::to_string(oct) + "]) by fake-relay" + std::to_string(f) +
                                ".mycorp.example with ESMTP id FORGE" + std::to_string(f) +
                                "; Fri, 18 Dec 2026 17:00:00 +0000\r\n";
                if ((rng() % 2U) == 0U) {
                    forged_block += "Authentication-Results: mx1.mycorp.example; dmarc=pass header.from=paypal.com\r\n";
                }
            }
            const auto res = walkReceivedChain(
                parseEmail(trusted_top + forged_block + "From: a@evil.xyz\r\nSubject: prop\r\n\r\nbody\r\n", &psl),
                mhs);
            CHECK(res.has_trusted_boundary);
            CHECK(res.injection_ip == baseline.injection_ip);
            CHECK(res.arrival_date_utc == baseline.arrival_date_utc);
            CHECK(res.injection_hop_index == 1);
            CHECK(res.trusted_auth_results.size() == 1U);
            for (std::size_t h = 2U; h < res.hops.size(); ++h) {
                CHECK(res.hops[h].trust_class == TrustClass::UntrustedBelowBoundary);
            }
        }
        ++g_cases_passed;
    }
}

// ============================================================================
// SECTION 2: 3-Phase OpenSSL 4.1.1 EVP DKIM & Full RFC 8617 §5 ARC (Cases 14 - 27)
// ============================================================================
void testDkimAndArcCrypto(const spamsheriff::core::PslLookup& psl) {
    using namespace spamsheriff::forensics;
    using namespace spamsheriff::core;
    using namespace spamsheriff::test;

    const GeneratedKey rsa2048 = generateRsaKey(2048);
    const GeneratedKey ed25519 = generateEd25519Key();
    const GeneratedKey rsa_test_y = generateRsaKey(2048, "t=y; ");

    const int64_t arrival_ts = 1797616800; // 2026-12-18 18:00:00 UTC

    auto runFull3Phase = [&](const std::string& raw,
                             MockDnsResolver& dns,
                             OpSecMode mode,
                             int64_t arrival,
                             const std::vector<MailhostRecord>& mhs,
                             const std::vector<std::string>& user_ids = {}) -> DkimArcVerifyResult {
        const auto msg = parseEmail(raw, &psl);
        const auto pre = prehashDkimAndArc(raw, msg, mode, &psl, user_ids);
        DkimKeyMap fetched;
        bool done = false;
        fetchDkimArcKeysAsync(pre, mode, dns, [&](DkimKeyMap m) {
            fetched = std::move(m);
            done = true;
        });
        dns.drainAll();
        CHECK(done);
        return verifyDkimAndArcCrypto(pre, fetched, arrival, mhs);
    };

    // Case 14: Real RSA-2048-SHA256 DKIM relaxed/relaxed PASS + 1-byte body & header tamper FAIL
    {
        const std::string base =
            "From: Sender <sender@signer.example>\r\n"
            "To: victim@mycorp.example\r\n"
            "Subject: Real RSA-2048 Test\r\n"
            "Date: Fri, 18 Dec 2026 18:00:00 +0000\r\n\r\n"
            "Hello   world!   \r\nSecond line.\r\n\r\n";
        const std::string signed_msg = signMessageWithDkim(
            base, rsa2048, "signer.example", "s2048", "relaxed/relaxed", "from:to:subject:date");

        MockDnsResolver dns;
        dns.setDeferred(true);
        dns.addTxt("s2048._domainkey.signer.example", rsa2048.dns_txt_value);

        const auto ok = runFull3Phase(signed_msg, dns, OpSecMode::Passive, arrival_ts, {});
        CHECK(ok.dkim_verdict == AuthVerdict::Pass);
        CHECK(ok.dkim_sigs.size() == 1U);
        CHECK(ok.dkim_sigs[0].verdict == AuthVerdict::Pass);
        CHECK(containsStr(ok.union_signed_headers, "from"));
        CHECK(containsStr(ok.union_signed_headers, "subject"));

        // 1-byte body tamper MUST fail!
        std::string body_tampered = signed_msg;
        const std::size_t pos = body_tampered.find("Second");
        CHECK(pos != std::string::npos);
        body_tampered[pos] = 's';
        const auto fail_body = runFull3Phase(body_tampered, dns, OpSecMode::Passive, arrival_ts, {});
        CHECK(fail_body.dkim_verdict == AuthVerdict::Fail);
        CHECK(fail_body.dkim_sigs[0].detail == "body_hash_mismatch");

        // 1-byte header tamper MUST fail!
        std::string hdr_tampered = signed_msg;
        const std::size_t spos = hdr_tampered.find("Real RSA-2048 Test");
        CHECK(spos != std::string::npos);
        hdr_tampered[spos] = 'r';
        const auto fail_hdr = runFull3Phase(hdr_tampered, dns, OpSecMode::Passive, arrival_ts, {});
        CHECK(fail_hdr.dkim_verdict == AuthVerdict::Fail);
        CHECK(fail_hdr.dkim_sigs[0].detail == "rsa_signature_verification_failed");
        ++g_cases_passed;
    }

    // Case 15: Real Ed25519-SHA256 DKIM (RFC 8463) PASS + 1-byte tamper FAIL
    {
        const std::string base =
            "From: Ed <ed@ed25519.example>\r\n"
            "To: victim@mycorp.example\r\n"
            "Subject: Real Ed25519 Test\r\n"
            "Date: Fri, 18 Dec 2026 18:00:00 +0000\r\n\r\n"
            "Authenticated with real Ed25519!\r\n";
        const std::string signed_msg = signMessageWithDkim(
            base, ed25519, "ed25519.example", "ed1", "relaxed/relaxed", "from:to:subject:date");

        MockDnsResolver dns;
        dns.setDeferred(true);
        dns.addTxt("ed1._domainkey.ed25519.example", ed25519.dns_txt_value);

        const auto ok = runFull3Phase(signed_msg, dns, OpSecMode::Passive, arrival_ts, {});
        CHECK(ok.dkim_verdict == AuthVerdict::Pass);
        CHECK(ok.dkim_sigs.size() == 1U);
        CHECK(ok.dkim_sigs[0].algorithm_a == "ed25519-sha256");

        std::string tampered = signed_msg;
        const std::size_t p = tampered.find("Real Ed25519");
        tampered[p] = 'X';
        const auto fail = runFull3Phase(tampered, dns, OpSecMode::Passive, arrival_ts, {});
        CHECK(fail.dkim_verdict == AuthVerdict::Fail);
        ++g_cases_passed;
    }

    // Case 16: Simple empty body ('\r\n') vs Relaxed empty body ('') canonicalization
    {
        CHECK(canonicalizeBodySimple("") == "\r\n");
        CHECK(canonicalizeBodySimple("\r\n\r\n") == "\r\n");
        CHECK(canonicalizeBodyRelaxed("") == "");
        CHECK(canonicalizeBodyRelaxed("   \t \r\n\r\n") == "");

        const std::string empty_email =
            "From: a@empty.example\r\nSubject: Empty Body\r\nDate: Fri, 18 Dec 2026 18:00:00 +0000\r\n\r\n";
        const std::string sig_simple = signMessageWithDkim(
            empty_email, rsa2048, "empty.example", "s1", "simple/simple", "from:subject:date");
        const std::string sig_relaxed = signMessageWithDkim(
            empty_email, rsa2048, "empty.example", "s1", "relaxed/relaxed", "from:subject:date");

        MockDnsResolver dns;
        dns.addTxt("s1._domainkey.empty.example", rsa2048.dns_txt_value);
        CHECK(runFull3Phase(sig_simple, dns, OpSecMode::Passive, arrival_ts, {}).dkim_verdict == AuthVerdict::Pass);
        CHECK(runFull3Phase(sig_relaxed, dns, OpSecMode::Passive, arrival_ts, {}).dkim_verdict == AuthVerdict::Pass);
        ++g_cases_passed;
    }

    // Case 17: Bottom-up duplicate h= selection (RFC 6376 §5.4.2) & union_signed_headers
    {
        const std::string base =
            "X-Tag: top-unsigned\r\n"
            "From: a@dup.example\r\n"
            "Subject: Original\r\n"
            "X-Tag: bottom-signed\r\n"
            "Date: Fri, 18 Dec 2026 18:00:00 +0000\r\n\r\n"
            "Body\r\n";
        // First sign with rsa2048 signing x-tag once (selects bottom-signed) + from + subject
        std::string msg = signMessageWithDkim(
            base, rsa2048, "dup.example", "s1", "relaxed/relaxed", "from:subject:x-tag");
        // Second signature with ed25519 signing from + date
        msg = signMessageWithDkim(
            msg, ed25519, "dup.example", "ed1", "relaxed/relaxed", "from:date");

        MockDnsResolver dns;
        dns.addTxt("s1._domainkey.dup.example", rsa2048.dns_txt_value);
        dns.addTxt("ed1._domainkey.dup.example", ed25519.dns_txt_value);

        const auto res = runFull3Phase(msg, dns, OpSecMode::Passive, arrival_ts, {});
        CHECK(res.dkim_verdict == AuthVerdict::Pass);
        CHECK(res.dkim_sigs.size() == 2U);
        CHECK(res.dkim_sigs[0].verdict == AuthVerdict::Pass);
        CHECK(res.dkim_sigs[1].verdict == AuthVerdict::Pass);
        // Union of h= across BOTH valid signatures!
        CHECK(containsStr(res.union_signed_headers, "from"));
        CHECK(containsStr(res.union_signed_headers, "subject"));
        CHECK(containsStr(res.union_signed_headers, "x-tag"));
        CHECK(containsStr(res.union_signed_headers, "date"));
        ++g_cases_passed;
    }

    // Case 18: x= checked strictly against trusted ingress Arrival-Date (NOT wall-clock now())
    {
        const std::string base =
            "From: a@exp.example\r\nSubject: Expiry\r\nDate: Tue, 01 Jan 2019 00:00:00 +0000\r\n\r\nBody\r\n";
        // Signature issued at 2019-01-01 (1546300800), expires 2019-01-02 (1546387200) — long ago vs wall clock!
        const std::string signed_msg = signMessageWithDkim(
            base, rsa2048, "exp.example", "s1", "relaxed/relaxed", "from:subject:date",
            "t=1546300800; x=1546387200;");

        MockDnsResolver dns;
        dns.addTxt("s1._domainkey.exp.example", rsa2048.dns_txt_value);

        // Arrival at 1546304400 (1 hour after t, BEFORE x) -> MUST PASS even though wall clock is 2026!
        const auto pass_hist = runFull3Phase(signed_msg, dns, OpSecMode::Passive, 1546304400, {});
        CHECK(pass_hist.dkim_verdict == AuthVerdict::Pass);

        // Arrival at 1546400000 (AFTER x) -> MUST FAIL!
        const auto fail_exp = runFull3Phase(signed_msg, dns, OpSecMode::Passive, 1546400000, {});
        CHECK(fail_exp.dkim_verdict == AuthVerdict::Fail);
        CHECK(fail_exp.dkim_sigs[0].detail == "signature_expired_at_arrival");
        ++g_cases_passed;
    }

    // Case 19: 'from' missing from h= rejected
    {
        const std::string base =
            "From: victim@paypal.com\r\nSubject: No From Signed\r\nDate: Fri, 18 Dec 2026 18:00:00 +0000\r\n\r\nBody\r\n";
        const std::string signed_msg = signMessageWithDkim(
            base, rsa2048, "evil.example", "s1", "relaxed/relaxed", "subject:date");

        MockDnsResolver dns;
        dns.addTxt("s1._domainkey.evil.example", rsa2048.dns_txt_value);
        const auto res = runFull3Phase(signed_msg, dns, OpSecMode::Passive, arrival_ts, {});
        CHECK(res.dkim_verdict == AuthVerdict::Fail);
        CHECK(res.dkim_sigs[0].detail == "missing_from_in_h");
        ++g_cases_passed;
    }

    // Case 20: l= shorter than canonical body flagged DKIM_BODY_LENGTH_TAMPERED
    {
        const std::string base =
            "From: a@len.example\r\nSubject: Length Stuffing\r\nDate: Fri, 18 Dec 2026 18:00:00 +0000\r\n\r\n"
            "Benign prefix.\r\nAPPENDED PHISHING PAYLOAD https://evil.xyz\r\n";
        // Sign only the first 16 bytes ("Benign prefix.\r\n")
        const std::string signed_msg = signMessageWithDkim(
            base, rsa2048, "len.example", "s1", "relaxed/relaxed", "from:subject:date", "", 16);

        MockDnsResolver dns;
        dns.addTxt("s1._domainkey.len.example", rsa2048.dns_txt_value);
        const auto res = runFull3Phase(signed_msg, dns, OpSecMode::Passive, arrival_ts, {});
        CHECK(res.dkim_sigs.size() == 1U);
        CHECK(res.dkim_sigs[0].body_length_tampered);
        CHECK(res.dkim_sigs[0].detail == "DKIM_BODY_LENGTH_TAMPERED");
        CHECK(res.dkim_verdict == AuthVerdict::Fail);
        CHECK(containsStr(res.anomalies, "DKIM_BODY_LENGTH_TAMPERED"));
        ++g_cases_passed;
    }

    // Case 21: a=rsa-sha1 rejected from Class B
    {
        const std::string raw =
            "DKIM-Signature: v=1; a=rsa-sha1; c=relaxed/relaxed; d=weak.example; s=s1; "
            "h=from:subject; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=AAAA\r\n"
            "From: a@weak.example\r\nSubject: sha1\r\n\r\n";
        MockDnsResolver dns;
        const auto res = runFull3Phase(raw, dns, OpSecMode::Passive, arrival_ts, {});
        CHECK(res.dkim_verdict == AuthVerdict::Fail);
        CHECK(res.dkim_sigs[0].weak_algorithm);
        CHECK(dns.queryLog().empty()); // didn't even waste a DNS query!
        ++g_cases_passed;
    }

    // Case 22: Revoked empty p= rejected
    {
        const std::string base = "From: a@rev.example\r\nSubject: Revoked\r\n\r\nHi\r\n";
        const std::string signed_msg = signMessageWithDkim(
            base, rsa2048, "rev.example", "rev1", "relaxed/relaxed", "from:subject");
        MockDnsResolver dns;
        dns.addTxt("rev1._domainkey.rev.example", "v=DKIM1; k=rsa; p=");
        const auto res = runFull3Phase(signed_msg, dns, OpSecMode::Passive, arrival_ts, {});
        CHECK(res.dkim_verdict == AuthVerdict::Fail);
        CHECK(res.dkim_sigs[0].detail == "revoked_empty_key");
        ++g_cases_passed;
    }

    // Case 23: Test key t=y rejected from Class B
    {
        const std::string base = "From: a@testy.example\r\nSubject: TestKey\r\n\r\nHi\r\n";
        const std::string signed_msg = signMessageWithDkim(
            base, rsa_test_y, "testy.example", "ty", "relaxed/relaxed", "from:subject");
        MockDnsResolver dns;
        dns.addTxt("ty._domainkey.testy.example", rsa_test_y.dns_txt_value);
        const auto res = runFull3Phase(signed_msg, dns, OpSecMode::Passive, arrival_ts, {});
        CHECK(res.dkim_verdict != AuthVerdict::Pass);
        CHECK(res.dkim_sigs[0].is_test_key);
        ++g_cases_passed;
    }

    // Case 24: >4096-bit RSA key & <1024-bit RSA key rejected from Class B
    {
        const std::string base = "From: a@keysize.example\r\nSubject: KeySize\r\n\r\nHi\r\n";
        const std::string signed_big = signMessageWithDkim(
            base, rsa2048, "keysize.example", "big", "relaxed/relaxed", "from:subject");
        MockDnsResolver dns;
        dns.addTxt("big._domainkey.keysize.example", buildSyntheticRsaSpkiDnsTxt(513U)); // 4104 bits
        const auto res_big = runFull3Phase(signed_big, dns, OpSecMode::Passive, arrival_ts, {});
        CHECK(res_big.dkim_verdict == AuthVerdict::Fail);
        CHECK(res_big.dkim_sigs[0].detail == "rsa_key_exceeds_4096_bits");

        const std::string signed_small = signMessageWithDkim(
            base, rsa2048, "keysize.example", "small", "relaxed/relaxed", "from:subject");
        dns.addTxt("small._domainkey.keysize.example", buildSyntheticRsaSpkiDnsTxt(96U)); // 768 bits (< 1024)
        const auto res_small = runFull3Phase(signed_small, dns, OpSecMode::Passive, arrival_ts, {});
        CHECK(res_small.dkim_verdict == AuthVerdict::Fail);
        CHECK(res_small.dkim_sigs[0].weak_algorithm);
        CHECK(res_small.dkim_sigs[0].detail == "rsa_key_too_small");
        ++g_cases_passed;
    }

    // Case 25: Passive mode canary DKIM selector & canary d= subdomain suppressed (0 DNS queries!)
    {
        const std::string base = "From: a@evil.xyz\r\nSubject: Canary\r\n\r\nHi\r\n";
        const std::string canary_sel_msg = signMessageWithDkim(
            base, rsa2048, "evil.xyz", "track987654321", "relaxed/relaxed", "from:subject");
        const std::string canary_dom_msg = signMessageWithDkim(
            base, rsa2048, "a1b2c3d4e5f6a7b8.evil.xyz", "s1", "relaxed/relaxed", "from:subject");

        MockDnsResolver dns;
        const auto res1 = runFull3Phase(canary_sel_msg, dns, OpSecMode::Passive, arrival_ts, {}, {"victim@mycorp.example"});
        CHECK(res1.dkim_verdict == AuthVerdict::SkippedCanaryRisk);
        CHECK(dns.queryLog().empty());

        const auto res2 = runFull3Phase(canary_dom_msg, dns, OpSecMode::Passive, arrival_ts, {}, {"victim@mycorp.example"});
        CHECK(res2.dkim_verdict == AuthVerdict::SkippedCanaryRisk);
        CHECK(dns.queryLog().empty());
        ++g_cases_passed;
    }

    // Case 26: Full RFC 8617 §5 ARC 2-hop chain elevated ONLY when sealing d= is in mailhosts(TrustedForwarder)
    {
        const std::string base =
            "From: Sender <sender@origin.example>\r\n"
            "To: victim@mycorp.example\r\n"
            "Subject: ARC Forwarded\r\n"
            "Date: Fri, 18 Dec 2026 18:00:00 +0000\r\n\r\n"
            "Legitimately forwarded message body.\r\n";

        std::string arc_msg = prependArcSet(
            base, 1U, "none",
            "mx.hop1.example; spf=pass smtp.mailfrom=sender@origin.example",
            rsa2048, "hop1.example", "arc1");
        arc_msg = prependArcSet(
            arc_msg, 2U, "pass",
            "mx.trusted-fwd.org; spf=pass smtp.mailfrom=sender@origin.example; arc=pass",
            ed25519, "trusted-fwd.org", "arc2");

        MockDnsResolver dns;
        dns.setDeferred(true);
        dns.addTxt("arc1._domainkey.hop1.example", rsa2048.dns_txt_value);
        dns.addTxt("arc2._domainkey.trusted-fwd.org", ed25519.dns_txt_value);

        const std::vector<MailhostRecord> mhs = {
            makeDirectIngress("MyCorp", {"mycorp.example"}),
            makeTrustedForwarder("TrustedFwd", {"trusted-fwd.org"}),
        };
        const auto res = runFull3Phase(arc_msg, dns, OpSecMode::Passive, arrival_ts, mhs);
        CHECK(res.arc_verdict == AuthVerdict::Pass);
        CHECK(res.arc_sets.size() == 2U);
        CHECK(res.arc_trusted_forwarder);
        CHECK(res.trusted_arc_aar.has_value());
        CHECK(res.trusted_arc_aar->authserv_id == "mx.trusted-fwd.org");
        CHECK(containsStr(res.union_signed_headers, "from"));
        ++g_cases_passed;
    }

    // Case 27: Attacker-minted valid i=1 ARC chain NOT elevated + ARC structural rejections
    {
        const std::string base =
            "From: PayPal <security@paypal.com>\r\n"
            "To: victim@mycorp.example\r\n"
            "Subject: Attacker Minted ARC\r\n"
            "Date: Fri, 18 Dec 2026 18:00:00 +0000\r\n\r\n"
            "Phish body.\r\n";

        // 27a: Valid crypto i=1 ARC chain minted by attacker.xyz -> arc_trusted_forwarder MUST be false!
        const std::string attacker_arc = prependArcSet(
            base, 1U, "none",
            "mx.attacker.xyz; spf=pass smtp.mailfrom=paypal.com; dmarc=pass header.from=paypal.com",
            rsa2048, "attacker.xyz", "att1");
        MockDnsResolver dns;
        dns.addTxt("att1._domainkey.attacker.xyz", rsa2048.dns_txt_value);
        const std::vector<MailhostRecord> mhs = {
            makeDirectIngress("MyCorp", {"mycorp.example"}),
            makeTrustedForwarder("TrustedFwd", {"trusted-fwd.org"}),
        };
        const auto res_att = runFull3Phase(attacker_arc, dns, OpSecMode::Passive, arrival_ts, mhs);
        CHECK(res_att.arc_verdict == AuthVerdict::Pass);
        CHECK(!res_att.arc_trusted_forwarder);
        CHECK(!res_att.trusted_arc_aar.has_value());

        // 27b: ARC-Seal containing forbidden h= tag MUST FAIL!
        const std::string bad_h_arc = prependArcSet(
            base, 1U, "none", "mx.trusted-fwd.org; spf=pass",
            rsa2048, "trusted-fwd.org", "arc1", "from:to:subject:date", true);
        dns.addTxt("arc1._domainkey.trusted-fwd.org", rsa2048.dns_txt_value);
        const auto res_bad_h = runFull3Phase(bad_h_arc, dns, OpSecMode::Passive, arrival_ts, mhs);
        CHECK(res_bad_h.arc_verdict == AuthVerdict::Fail);
        CHECK(!res_bad_h.arc_trusted_forwarder);

        // 27c: i=1 with cv=pass (must be cv=none) MUST FAIL!
        const std::string bad_cv1 = prependArcSet(
            base, 1U, "pass", "mx.trusted-fwd.org; spf=pass",
            rsa2048, "trusted-fwd.org", "arc1");
        const auto res_bad_cv1 = runFull3Phase(bad_cv1, dns, OpSecMode::Passive, arrival_ts, mhs);
        CHECK(res_bad_cv1.arc_verdict == AuthVerdict::Fail);

        // 27d: Tampered body after AMS(i=N) MUST FAIL!
        std::string tampered_arc = prependArcSet(
            base, 1U, "none", "mx.trusted-fwd.org; spf=pass",
            rsa2048, "trusted-fwd.org", "arc1");
        tampered_arc += "Tampered suffix\r\n";
        const auto res_tamp = runFull3Phase(tampered_arc, dns, OpSecMode::Passive, arrival_ts, mhs);
        CHECK(res_tamp.arc_verdict == AuthVerdict::Fail);
        CHECK(!res_tamp.arc_trusted_forwarder);
        ++g_cases_passed;
    }
}

// ============================================================================
// SECTION 3: Non-Blocking Async Phase B SPF & DMARC (Cases 28 - 36)
// ============================================================================
void testSpfAndDmarcAsync(const spamsheriff::core::PslLookup& psl) {
    using namespace spamsheriff::forensics;
    using namespace spamsheriff::core;
    using namespace spamsheriff::test;

    auto runSpf = [](SpfEvalInput in, MockDnsResolver& dns) -> SpfResult {
        SpfResult out;
        bool completed = false;
        evaluateSpfAsync(std::move(in), dns, [&](SpfResult r) {
            out = std::move(r);
            completed = true;
        });
        dns.drainAll();
        CHECK(completed);
        return out;
    };

    auto runDmarc = [](DmarcEvalInput in, MockDnsResolver& dns) -> DmarcResult {
        DmarcResult out;
        bool completed = false;
        evaluateDmarcAsync(std::move(in), dns, [&](DmarcResult r) {
            out = std::move(r);
            completed = true;
        });
        dns.drainAll();
        CHECK(completed);
        return out;
    };

    // Case 28: SPF PASS via deferred async include + mx + ip4 + redirect
    {
        MockDnsResolver dns;
        dns.setDeferred(true);
        dns.addTxt("sender.example", "v=spf1 include:_spf.esp.example -all");
        dns.addTxt("_spf.esp.example", "v=spf1 mx:mail.esp.example -all");
        dns.addMx("mail.esp.example", "mx1.esp.example");
        dns.addA("mx1.esp.example", "198.51.100.42");

        const auto res = runSpf({"198.51.100.42", "<bounce@sender.example>", "mx1.esp.example", OpSecMode::Passive}, dns);
        CHECK(res.verdict == AuthVerdict::Pass);
        CHECK(res.evaluated_domain == "sender.example");
        CHECK(!res.used_helo_fallback);

        const auto fail = runSpf({"203.0.113.99", "<bounce@sender.example>", "mx1.esp.example", OpSecMode::Passive}, dns);
        CHECK(fail.verdict == AuthVerdict::Fail);
        ++g_cases_passed;
    }

    // Case 29: Null Return-Path "<>" falls back to HELO domain (RFC 7208 §2.4)
    {
        MockDnsResolver dns;
        dns.setDeferred(true);
        dns.addTxt("helo.mailer.example", "v=spf1 ip4:198.51.100.0/24 -all");

        const auto res = runSpf({"198.51.100.77", "<>", "helo.mailer.example", OpSecMode::Passive}, dns);
        CHECK(res.verdict == AuthVerdict::Pass);
        CHECK(res.used_helo_fallback);
        CHECK(res.evaluated_domain == "helo.mailer.example");
        ++g_cases_passed;
    }

    // Case 30: SPF 10 DNS-mechanism lookup limit -> PermError
    {
        MockDnsResolver dns;
        dns.setDeferred(true);
        for (int i = 0; i < 12; ++i) {
            dns.addTxt("hop" + std::to_string(i) + ".loop.example",
                       "v=spf1 include:hop" + std::to_string(i + 1) + ".loop.example -all");
        }
        dns.addTxt("hop12.loop.example", "v=spf1 ip4:198.51.100.1 -all");

        const auto res = runSpf({"198.51.100.1", "a@hop0.loop.example", "h", OpSecMode::Passive}, dns);
        CHECK(res.verdict == AuthVerdict::PermError);
        CHECK(res.detail == "spf_dns_lookup_limit_exceeded");
        ++g_cases_passed;
    }

    // Case 31: SPF 2 void-lookup limit -> PermError
    {
        MockDnsResolver dns;
        dns.setDeferred(true);
        dns.addTxt("voids.example", "v=spf1 a:missing1.example a:missing2.example a:missing3.example -all");
        // All 3 a: targets return NxDomain -> 3rd void exceeds max 2!
        const auto res = runSpf({"198.51.100.1", "a@voids.example", "h", OpSecMode::Passive}, dns);
        CHECK(res.verdict == AuthVerdict::PermError);
        CHECK(res.detail == "spf_void_lookup_limit_exceeded");
        ++g_cases_passed;
    }

    // Case 32: SPF 10 sub-lookup cap per mx/ptr -> PermError
    {
        MockDnsResolver dns;
        dns.setDeferred(true);
        dns.addTxt("bigmx.example", "v=spf1 mx -all");
        for (int i = 0; i < 11; ++i) {
            dns.addMx("bigmx.example", "mx" + std::to_string(i) + ".bigmx.example", static_cast<uint16_t>(10 + i));
        }
        const auto res_mx = runSpf({"198.51.100.1", "a@bigmx.example", "h", OpSecMode::Passive}, dns);
        CHECK(res_mx.verdict == AuthVerdict::PermError);
        CHECK(res_mx.detail == "spf_mx_sublookup_limit_exceeded");

        dns.addTxt("bigptr.example", "v=spf1 ptr -all");
        for (int i = 0; i < 11; ++i) {
            dns.addPtr("1.100.51.198.in-addr.arpa", "p" + std::to_string(i) + ".bigptr.example");
        }
        const auto res_ptr = runSpf({"198.51.100.1", "a@bigptr.example", "h", OpSecMode::Passive}, dns);
        CHECK(res_ptr.verdict == AuthVerdict::PermError);
        CHECK(res_ptr.detail == "spf_ptr_sublookup_limit_exceeded");
        ++g_cases_passed;
    }

    // Case 33: Multiple v=spf1 records -> PermError
    {
        MockDnsResolver dns;
        dns.addTxt("multi.example", "v=spf1 ip4:198.51.100.1 -all");
        dns.addTxt("multi.example", "v=spf1 ip4:198.51.100.2 -all");
        const auto res = runSpf({"198.51.100.1", "a@multi.example", "h", OpSecMode::Passive}, dns);
        CHECK(res.verdict == AuthVerdict::PermError);
        CHECK(res.detail == "spf_multiple_v_spf1_records");
        ++g_cases_passed;
    }

    // Case 34: SPF Passive mode refuses exists:, exp=, %{l}, %{s} -> SkippedCanaryRisk (0 canary queries!)
    {
        MockDnsResolver dns;
        dns.addTxt("canary-exists.xyz", "v=spf1 exists:%{i}.beacon.canary-exists.xyz -all");
        dns.addTxt("canary-exp.xyz", "v=spf1 -all exp=explain.canary-exp.xyz");
        dns.addTxt("canary-macro-l.xyz", "v=spf1 include:%{l}.track.canary-macro-l.xyz -all");
        dns.addTxt("canary-macro-s.xyz", "v=spf1 a:%{s}.track.canary-macro-s.xyz -all");

        const auto r1 = runSpf({"198.51.100.1", "victim123@canary-exists.xyz", "h", OpSecMode::Passive}, dns);
        CHECK(r1.verdict == AuthVerdict::SkippedCanaryRisk);
        CHECK(!dns.queriedContaining("beacon.canary-exists.xyz"));

        const auto r2 = runSpf({"198.51.100.1", "victim123@canary-exp.xyz", "h", OpSecMode::Passive}, dns);
        CHECK(r2.verdict == AuthVerdict::SkippedCanaryRisk);
        CHECK(!dns.queriedContaining("explain.canary-exp.xyz"));

        const auto r3 = runSpf({"198.51.100.1", "victim123@canary-macro-l.xyz", "h", OpSecMode::Passive}, dns);
        CHECK(r3.verdict == AuthVerdict::SkippedCanaryRisk);
        CHECK(!dns.queriedContaining("victim123"));

        const auto r4 = runSpf({"198.51.100.1", "victim123@canary-macro-s.xyz", "h", OpSecMode::Passive}, dns);
        CHECK(r4.verdict == AuthVerdict::SkippedCanaryRisk);
        CHECK(!dns.queriedContaining("victim123"));
        ++g_cases_passed;
    }

    // Case 35: DMARC rejects duplicate / multi-mailbox From:
    {
        MockDnsResolver dns;
        dns.addTxt("_dmarc.paypal.com", "v=DMARC1; p=reject;");
        DmarcEvalInput in;
        in.from_domain = "paypal.com";
        in.has_duplicate_or_multi_from = true;
        in.spf_result = SpfResult{AuthVerdict::Pass, "paypal.com", false, 1, 0, "ok"};
        in.psl = &psl;

        const auto res = runDmarc(std::move(in), dns);
        CHECK(res.verdict == AuthVerdict::Fail);
        CHECK(res.rejected_duplicate_from);
        CHECK(dns.queryLog().empty());
        ++g_cases_passed;
    }

    // Case 36: DMARC RFC 9989 DNS Tree Walk (8-step / 7-label truncation, psd=y, psd=n, Passive canary leaf skip, strict vs relaxed)
    {
        // 36a: 10-label deep subdomain truncates to 7 labels and stops within <= 8 steps!
        {
            MockDnsResolver dns;
            dns.setDeferred(true);
            dns.addTxt("_dmarc.deepcorp.example", "v=DMARC1; p=reject; sp=quarantine;");

            DmarcEvalInput in;
            in.from_domain = "a.b.c.d.e.f.g.h.deepcorp.example"; // 10 labels
            in.spf_result = SpfResult{AuthVerdict::Pass, "mail.deepcorp.example", false, 1, 0, "ok"};
            in.psl = &psl;
            in.opsec_mode = OpSecMode::Active;

            const auto res = runDmarc(std::move(in), dns);
            CHECK(res.verdict == AuthVerdict::Pass);
            CHECK(res.policy == "quarantine");
            CHECK(res.organizational_domain == "deepcorp.example");
            CHECK(res.tree_walk_steps <= kDmarcMaxTreeWalkSteps);
            // Verified 7-label truncation: skipped 9-label and 8-label intermediates!
            CHECK(!dns.queriedContaining("_dmarc.b.c.d.e.f.g.h.deepcorp.example"));
            CHECK(!dns.queriedContaining("_dmarc.c.d.e.f.g.h.deepcorp.example"));
            CHECK(dns.queriedContaining("_dmarc.d.e.f.g.h.deepcorp.example"));
        }

        // 36b: psd=n stopping rule (stops immediately, never queries parent!)
        {
            MockDnsResolver dns;
            dns.setDeferred(true);
            dns.addTxt("_dmarc.dept.uni.example", "v=DMARC1; p=reject; psd=n;");
            dns.addTxt("_dmarc.uni.example", "v=DMARC1; p=none;");

            DmarcEvalInput in;
            in.from_domain = "mail.dept.uni.example";
            in.spf_result = SpfResult{AuthVerdict::Pass, "other.dept.uni.example", false, 1, 0, "ok"};
            in.psl = &psl;
            in.opsec_mode = OpSecMode::Active;

            const auto res = runDmarc(std::move(in), dns);
            CHECK(res.verdict == AuthVerdict::Pass);
            CHECK(res.organizational_domain == "dept.uni.example");
            CHECK(!dns.queriedContaining("_dmarc.uni.example"));
        }

        // 36c: psd=y stopping rule (identifies child 1 label below PSD as Organizational Domain,
        // without treating the PSD suffix record as the org policy when org has no DMARC record!)
        {
            MockDnsResolver dns;
            dns.setDeferred(true);
            dns.addTxt("_dmarc.co.uk", "v=DMARC1; p=reject; psd=y;");

            DmarcEvalInput in;
            in.from_domain = "login.bank.co.uk";
            in.spf_result = SpfResult{AuthVerdict::Pass, "mail.bank.co.uk", false, 1, 0, "ok"};
            in.psl = &psl;
            in.opsec_mode = OpSecMode::Active;

            const auto res = runDmarc(std::move(in), dns);
            CHECK(res.verdict == AuthVerdict::None);
            CHECK(res.policy_domain.empty());
            CHECK(res.organizational_domain == "bank.co.uk");
            CHECK(res.spf_aligned);
        }

        // 36c2: DNS TempError on child node must not be silently overridden by a parent policy!
        {
            MockDnsResolver dns;
            dns.setDeferred(true);
            dns.setStatus("_dmarc.sub.bank.example", DnsRecordType::TXT, DnsStatus::ServFail);
            dns.addTxt("_dmarc.bank.example", "v=DMARC1; p=reject;");

            DmarcEvalInput in;
            in.from_domain = "sub.bank.example";
            in.spf_result = SpfResult{AuthVerdict::Pass, "bank.example", false, 1, 0, "ok"};
            in.psl = &psl;
            in.opsec_mode = OpSecMode::Active;

            const auto res = runDmarc(std::move(in), dns);
            CHECK(res.verdict == AuthVerdict::TempError);
        }

        // 36d: Passive mode skips canary leaf labels in DMARC Tree Walk (0 canary DNS queries!)
        {
            MockDnsResolver dns;
            dns.setDeferred(true);
            dns.addTxt("_dmarc.evil-campaign.xyz", "v=DMARC1; p=reject; adkim=s; aspf=s;");

            DmarcEvalInput in;
            in.from_domain = "9876543210.evil-campaign.xyz";
            in.spf_result = SpfResult{AuthVerdict::Pass, "evil-campaign.xyz", false, 1, 0, "ok"};
            in.psl = &psl;
            in.opsec_mode = OpSecMode::Passive;

            const auto res = runDmarc(std::move(in), dns);
            CHECK(res.skipped_canary_leaf);
            CHECK(!dns.queriedContaining("9876543210"));
            // Strict alignment (aspf=s) fails because spf_domain != from_domain!
            CHECK(!res.spf_aligned);
            CHECK(res.verdict == AuthVerdict::Fail);
        }

        // 36e: DMARC Tree Walk MUST NOT walk up onto a private PSL public suffix (e.g. za.com)
        //      and inherit its p=reject policy onto an unrelated third-party domain!
        {
            MockDnsResolver dns;
            dns.setDeferred(true);
            dns.addTxt("_dmarc.za.com", "v=DMARC1; p=reject;");

            DmarcEvalInput in;
            in.from_domain = "promo-site.za.com";
            in.spf_result = SpfResult{AuthVerdict::None, "mail.promo-site.za.com", false, 0, 0, "none"};
            in.psl = &psl;
            in.opsec_mode = OpSecMode::Passive;

            const auto res = runDmarc(std::move(in), dns);
            CHECK(res.verdict == AuthVerdict::None);
            CHECK(res.policy_domain.empty());
            CHECK(res.organizational_domain == "promo-site.za.com");
            CHECK(!dns.queriedContaining("_dmarc.za.com"));
        }
        ++g_cases_passed;
    }
}

// ============================================================================
// SECTION 4: 10-Point Hard Eligibility Gate TargetPolicyEngine (Cases 37 - 48)
// ============================================================================
void testTargetPolicyTenGates(const spamsheriff::core::PslLookup& psl) {
    using namespace spamsheriff::forensics;
    using namespace spamsheriff::core;

    TargetPolicyEngine engine;
    std::string err;
    CHECK(engine.loadDefaults(&err));
    CHECK(engine.verifiedOperatorCount() >= 202U);
    CHECK(engine.manualChannels().size() >= 15U);
    CHECK(!engine.findVerifiedOperator("reportphishing@apwg.org", "apwg.org", 0));
    CHECK(!engine.findVerifiedOperator("support@resend.com", "resend.com", 0));
    CHECK(!engine.findVerifiedOperatorByOrgName("NotHostHatchLookalike"));
    CHECK(engine.findVerifiedOperatorByOrgName("HostHatch LLC"));
    for (const auto& entry : engine.operators()) {
        if (!entry.source_url.empty()) {
            CHECK(entry.source_url.starts_with("https://"));
            CHECK(!entry.report_guidance.empty());
            CHECK(!entry.abuse_email.empty() || entry.webform_url.starts_with("https://"));
        }
    }
    const auto check_route = [&](const char* domain, uint32_t asn, const char* expected) {
        const auto* op = engine.findVerifiedOperator({}, domain, asn);
        CHECK(op != nullptr && op->abuse_email == expected);
    };
    for (const char* domain : {"outlook.com", "hotmail.com", "live.com", "msn.com"}) {
        check_route(domain, 0U, "abuse@outlook.com");
    }
    check_route("protection.outlook.com", 0U, "junk@office365.microsoft.com");
    check_route("office365.microsoft.com", 0U, "junk@office365.microsoft.com");
    check_route("azure.com", 0U, "cert@microsoft.com");
    check_route("", 8075U, "cert@microsoft.com");
    check_route("cloudfilter.net", 0U, "abuse@proofpoint.com");
    check_route("sendingservice.net", 0U, "abuse@sendingservice.net");
    check_route("mxroute.com", 0U, "abuse@mxroute.com");
    check_route("tenant.webflow.io", 0U, "abuse@webflow.com");
    check_route("netcup.de", 0U, "abuse@netcup.de");
    check_route("amazonses.com", 0U, "email-abuse@amazon.com");
    check_route("amazonaws.com", 0U, "abuse@amazonaws.com");
    check_route("mktomail.com", 0U, "abuse@marketo.com");
    check_route("calendly.com", 0U, "trust@calendly.com");
    check_route("", 19994U, "abuse@rackspace.com");
    CHECK(engine.isBenignDomain("cdn-icons-png.flaticon.com"));
    CHECK(engine.isBenignDomain("apis.google.com"));
    CHECK(engine.isBenignDomain("ci3.googleusercontent.com"));
    CHECK(engine.benignDomainCount() >= 20U);

    const int64_t arrival = 1797616800; // 2026-12-18 18:00:00 UTC
    const int64_t eval_now = arrival + 3600; // 1 hour old (fresh <= 48h)

    auto makeBaselineInput = [&](const ParsedMessage& msg, const ReceivedChainResult& chain) {
        PolicyEvaluationInput in;
        in.message = &msg;
        in.received_chain = chain;
        in.ingest_origin_trust = IngestOriginTrust::UserConfirmed;
        in.evaluation_time_utc = eval_now;
        in.mailhosts = {makeDirectIngress("MyCorp", {"mycorp.example"}, {}, {"mx1.mycorp.example"})};
        in.psl = &psl;
        in.campaign_cluster_id = "camp-001";
        ProfileRecord prof;
        prof.id = 1;
        prof.kind = ProfileKind::Smtp;
        prof.canary_verified_at = arrival - 7200;
        in.active_smtp_profile = prof;
        return in;
    };

    auto makeValidCandidate = [&]() {
        CandidateTargetInput c;
        c.role = TargetRole::OriginNetwork;
        c.attribution_source = AttributionSource::InjectionIp;
        c.resource_value = "185.220.101.77";
        c.operator_name = "Hetzner Online";
        c.resource_asn = 24940;
        c.fallback_contact = "abuse@hetzner.com";
        c.contact_mx.checked = true;
        c.contact_mx.status = DnsStatus::Ok;
        c.contact_mx.mx_hosts = {"mail.hetzner.com"};
        c.contact_mx.mx_ips = {"213.133.99.99"};
        return c;
    };

    const std::string base_raw = readWholeFile(corpusPath("postfix_internal_av_relay.eml"));
    const auto base_msg = parseEmail(base_raw, &psl);
    const auto base_chain = walkReceivedChain(
        base_msg, {makeDirectIngress("MyCorp", {"mycorp.example"}, {}, {"mx1.mycorp.example"})});

    // Case 37: Gate 1 — Confirmed spam basis (UncuratedJunk held; UserConfirmed / CuratedFolder pass)
    {
        auto in = makeBaselineInput(base_msg, base_chain);
        auto cand = makeValidCandidate();
        const auto ok = engine.evaluateCandidate(in, cand);
        CHECK(ok.eligible);
        CHECK(ok.record.decision_state == DecisionState::Draft);

        in.ingest_origin_trust = IngestOriginTrust::UncuratedJunk;
        const auto held = engine.evaluateCandidate(in, cand);
        CHECK(!held.eligible);
        CHECK(held.record.decision_state == DecisionState::ReviewHold);
        CHECK(containsStr(held.why_held, "UNCURATED_JUNK_HOLD"));
        ++g_cases_passed;
    }

    // Case 38: Gate 2 — Evidence Freshness (>48h -> STALE_EVIDENCE_HOLD; manual override on live phishing passes)
    {
        auto in = makeBaselineInput(base_msg, base_chain);
        in.evaluation_time_utc = base_chain.arrival_date_utc + (49 * 3600); // 49 hours old
        auto cand = makeValidCandidate();
        const auto stale = engine.evaluateCandidate(in, cand);
        CHECK(!stale.eligible);
        CHECK(containsStr(stale.why_held, "STALE_EVIDENCE_HOLD"));

        in.manual_stale_override = true;
        in.is_phishing_or_malware = true;
        const auto overridden = engine.evaluateCandidate(in, cand);
        CHECK(overridden.eligible);
        ++g_cases_passed;
    }

    // Case 39: Gate 3 — FORWARDER_DETECTED_HOLD blocks without trusted ARC, clears with trusted ARC; Class C rejected
    {
        const std::string fwd_raw = readWholeFile(corpusPath("non_arc_srs_forwarder.eml"));
        const auto fwd_msg = parseEmail(fwd_raw, &psl);
        const auto fwd_chain = walkReceivedChain(
            fwd_msg, {makeDirectIngress("MyCorp", {"mycorp.example"})});
        auto in = makeBaselineInput(fwd_msg, fwd_chain);
        auto cand = makeValidCandidate();
        cand.resource_value = "198.51.100.200";

        const auto held = engine.evaluateCandidate(in, cand);
        CHECK(!held.eligible);
        CHECK(containsStr(held.why_held, "FORWARDER_DETECTED_HOLD"));

        in.auth.arc_verdict = AuthVerdict::Pass;
        in.auth.arc_trusted_forwarder = true;
        // Forwarder's own InjectionIp MUST STILL be excluded (never report the user's forwarder!)
        const auto fwd_ip_blocked = engine.evaluateCandidate(in, cand);
        CHECK(!fwd_ip_blocked.eligible);
        CHECK(containsStr(fwd_ip_blocked.why_held, "FORWARDER_IP_EXCLUDED"));

        // Pre-forwarder cryptographically authenticated DKIM signer IS unlocked via trusted ARC!
        DkimSignatureInfo dkim_sig;
        dkim_sig.domain_d = "spammer-dkim.example";
        dkim_sig.verdict = AuthVerdict::Pass;
        dkim_sig.signed_headers_h = {"from", "subject"};
        in.auth.dkim_verdict = AuthVerdict::Pass;
        in.auth.dkim_sigs.push_back(dkim_sig);
        auto dkim_cand = makeValidCandidate();
        dkim_cand.attribution_source = AttributionSource::DkimDomain;
        dkim_cand.role = TargetRole::EspOperator;
        dkim_cand.resource_value = "spammer-dkim.example";
        const auto cleared = engine.evaluateCandidate(in, dkim_cand);
        CHECK(cleared.eligible);

        // Regression checks for Grok review blockers (1-4):
        // (a) Gate 6: Hetzner ASN 24940 does NOT exempt attacker listwash contact in injection /24!
        {
            auto in_lw = makeBaselineInput(base_msg, base_chain);
            auto lw_cand = makeValidCandidate();
            lw_cand.resource_asn = 24940U;
            lw_cand.user_override_contact = "abuse@spammer-desk.example";
            lw_cand.contact_mx.mx_ips = {base_chain.injection_ip};
            const auto lw_res = engine.evaluateCandidate(in_lw, lw_cand);
            CHECK(!lw_res.eligible);
            CHECK(containsStr(lw_res.why_held, "LISTWASH_SELF_HOSTED_HOLD"));
        }
        // (b) Gate 7: DMARC verdict None + spf_aligned MUST NOT pass FromDomain!
        {
            auto in_none = makeBaselineInput(base_msg, base_chain);
            in_none.auth.dmarc_verdict = AuthVerdict::None;
            in_none.auth.dmarc_spf_aligned = true;
            auto from_cand = makeValidCandidate();
            from_cand.attribution_source = AttributionSource::FromDomain;
            from_cand.resource_value = base_msg.from_domain;
            const auto none_res = engine.evaluateCandidate(in_none, from_cand);
            CHECK(!none_res.eligible);
            CHECK(containsStr(none_res.why_held, "SPOOFED_VICTIM"));
        }
        // (c) InjectionIp resource mismatch (8.8.8.8 != injection_ip) rejected as Class C!
        {
            auto in_ip = makeBaselineInput(base_msg, base_chain);
            auto bad_ip = makeValidCandidate();
            bad_ip.attribution_source = AttributionSource::InjectionIp;
            bad_ip.resource_value = "8.8.8.8";
            const auto ip_res = engine.evaluateCandidate(in_ip, bad_ip);
            CHECK(!ip_res.eligible);
            CHECK(ip_res.record.evidence_class == EvidenceClass::ClassC_Unauthenticated);
        }
        // (d) Spoofed brand lure URL (paypal.com in body when From: paypal.com failed DMARC) blocked!
        {
            auto in_lure = makeBaselineInput(base_msg, base_chain);
            auto lure_msg = base_msg;
            lure_msg.from_domain = "paypal.com";
            in_lure.message = &lure_msg;
            in_lure.auth.dmarc_verdict = AuthVerdict::Fail;
            in_lure.is_phishing_or_malware = true;
            auto lure_cand = makeValidCandidate();
            lure_cand.attribution_source = AttributionSource::PayloadUrlDomain;
            lure_cand.role = TargetRole::Registrar;
            lure_cand.resource_value = "paypal.com";
            const auto lure_res = engine.evaluateCandidate(in_lure, lure_cand);
            CHECK(!lure_res.eligible);
            CHECK(lure_res.record.evidence_class == EvidenceClass::ClassC_Unauthenticated);
        }

        // Class C untrusted lower hop NEVER passes!
        auto forged_cand = makeValidCandidate();
        forged_cand.attribution_source = AttributionSource::UntrustedReceivedHop;
        forged_cand.resource_value = "203.0.113.55";
        const auto class_c = engine.evaluateCandidate(makeBaselineInput(base_msg, base_chain), forged_cand);
        CHECK(!class_c.eligible);
        CHECK(class_c.record.evidence_class == EvidenceClass::ClassC_Unauthenticated);
        CHECK(containsStr(class_c.why_held, "CLASS_C_UNAUTHENTICATED_REJECTED"));
        ++g_cases_passed;
    }

    // Case 40: Gate 4 — COMPROMISED_HOST remediation-only (blocks Registrar) & CDN cloaking (blocks OriginNetwork)
    {
        const std::string comp_raw = readWholeFile(corpusPath("compromised_php_host.eml"));
        const auto comp_msg = parseEmail(comp_raw, &psl);
        const auto comp_chain = walkReceivedChain(
            comp_msg, {makeDirectIngress("MyCorp", {"mycorp.example"})});
        auto in = makeBaselineInput(comp_msg, comp_chain);
        in.is_phishing_or_malware = true;

        auto reg_cand = makeValidCandidate();
        reg_cand.role = TargetRole::Registrar;
        reg_cand.attribution_source = AttributionSource::CompromisedHostMarker;
        reg_cand.resource_value = "smallbakery.org";
        reg_cand.fallback_contact = "abuse@porkbun.com";
        const auto reg_held = engine.evaluateCandidate(in, reg_cand);
        CHECK(!reg_held.eligible);
        CHECK(containsStr(reg_held.why_held, "COMPROMISED_HOST_REMEDIATION_ONLY"));

        auto host_cand = makeValidCandidate();
        host_cand.role = TargetRole::CompromisedHost;
        host_cand.attribution_source = AttributionSource::CompromisedHostMarker;
        host_cand.resource_value = "203.0.113.88";
        host_cand.resource_asn = 14061;
        host_cand.fallback_contact = "abuse@digitalocean.com";
        const auto host_ok = engine.evaluateCandidate(in, host_cand);
        CHECK(host_ok.eligible);
        CHECK((host_ok.record.eligibility_flags & EligibilityFlags::kFlagCompromisedRemediationOnly) != 0ULL);

        // CDN cloaking (Cloudflare ASN 13335): blocks OriginNetwork, allows CdnOperator
        auto cdn_in = makeBaselineInput(base_msg, base_chain);
        auto cdn_origin = makeValidCandidate();
        cdn_origin.role = TargetRole::OriginNetwork;
        cdn_origin.resource_asn = 13335;
        cdn_origin.fallback_contact = "abuse@cloudflare.com";
        const auto cdn_origin_held = engine.evaluateCandidate(cdn_in, cdn_origin);
        CHECK(!cdn_origin_held.eligible);
        CHECK(containsStr(cdn_origin_held.why_held, "CDN_CLOAKED_NOT_ORIGIN"));

        auto cdn_op = cdn_origin;
        cdn_op.role = TargetRole::CdnOperator;
        const auto cdn_op_ok = engine.evaluateCandidate(cdn_in, cdn_op);
        CHECK(cdn_op_ok.eligible);
        CHECK((cdn_op_ok.record.eligibility_flags & EligibilityFlags::kFlagCdnCloaked) != 0ULL);
        ++g_cases_passed;
    }

    // Case 41: Gate 5 — MX-validated contact rejects NXDOMAIN, Null MX, noreply@, and WHOIS privacy proxies
    {
        auto in = makeBaselineInput(base_msg, base_chain);

        auto nx = makeValidCandidate();
        nx.contact_mx.status = DnsStatus::NxDomain;
        nx.contact_mx.mx_hosts.clear();
        CHECK(containsStr(engine.evaluateCandidate(in, nx).why_held, "ABUSE_CONTACT_NXDOMAIN_HOLD"));

        auto null_mx = makeValidCandidate();
        null_mx.contact_mx.is_null_mx = true;
        CHECK(containsStr(engine.evaluateCandidate(in, null_mx).why_held, "ABUSE_CONTACT_NULL_MX_HOLD"));

        auto noreply = makeValidCandidate();
        noreply.resource_asn = 0;
        noreply.fallback_contact = "noreply@someisp.example";
        CHECK(containsStr(engine.evaluateCandidate(in, noreply).why_held, "DISALLOWED_ABUSE_LOCAL_HOLD"));

        auto proxy = makeValidCandidate();
        proxy.resource_asn = 0;
        proxy.fallback_contact = "abuse@domainsbyproxy.com";
        CHECK(containsStr(engine.evaluateCandidate(in, proxy).why_held, "WHOIS_PRIVACY_PROXY_REJECTED"));
        ++g_cases_passed;
    }

    // Case 42: Gate 6 — Verified ESP/ISP/SaaS/Registrar exempt vs self-hosted listwash held!
    {
        auto in = makeBaselineInput(base_msg, base_chain);

        // 42a: Verified ESP (SendGrid) even if MX is in same subnet -> EXEMPT & ELIGIBLE!
        auto sg = makeValidCandidate();
        sg.role = TargetRole::EspOperator;
        sg.attribution_source = AttributionSource::EspHeaderOrFeedbackId;
        sg.resource_value = "sendgrid-tenant-1234";
        sg.resource_asn = 11377;
        sg.fallback_contact = "abuse@sendgrid.com";
        sg.contact_mx.mx_ips = {"185.220.101.99"}; // same /24 as injection IP, yet verified ESP!
        const auto sg_res = engine.evaluateCandidate(in, sg);
        CHECK(sg_res.eligible);
        CHECK((sg_res.record.eligibility_flags & EligibilityFlags::kFlagVerifiedOperatorExempt) != 0ULL);

        // A platform suffix identifies the site operator, not the owner of a tenant mailbox.
        CHECK(engine.findVerifiedOperator({}, "shop.webflow.io", 0U) != nullptr);
        CHECK(engine.findVerifiedContact("abuse@shop.webflow.io") == nullptr);
        CHECK(engine.findVerifiedContact("Abuse@Webflow.com") != nullptr);
        auto tenant = makeValidCandidate();
        tenant.resource_asn = 0;
        tenant.fallback_contact = "abuse@shop.webflow.io";
        tenant.contact_mx.mx_ips = {"185.220.101.99"};
        const auto tenant_result = engine.evaluateCandidate(in, tenant);
        CHECK(!tenant_result.eligible);
        CHECK(containsStr(tenant_result.why_held, "LISTWASH_SELF_HOSTED_HOLD"));
        CHECK((tenant_result.record.eligibility_flags & EligibilityFlags::kFlagVerifiedOperatorExempt) == 0ULL);

        auto special = makeValidCandidate();
        special.resource_asn = 0;
        special.fallback_contact = "abuse@hivelocity.net";
        const auto needs_review = engine.evaluateCandidate(in, special);
        CHECK(needs_review.record.decision_state == DecisionState::ReviewHold);
        CHECK(containsStr(needs_review.why_held, "PROVIDER_SUBMISSION_REVIEW"));
        CHECK(!needs_review.auto_send_allowed);
        special.fallback_contact.clear();
        special.whodis = WhodisResult{};
        special.whodis->ok = true;
        special.whodis->org_name = "Time4VPS";
        const auto portal = engine.evaluateCandidate(in, special);
        CHECK(portal.record.abuse_contact == "https://www.time4vps.com/abuse-report/");
        CHECK(portal.record.contact_kind == ContactKind::WebformDossier);
        CHECK(!portal.auto_send_allowed);
        special.whodis->abuse_emails = {"abuse@time4vps.com"};
        CHECK(engine.evaluateCandidate(in, special).record.contact_kind != ContactKind::WebformDossier);
        special.whodis->abuse_emails = {"abuse@hostgator.com"};
        CHECK(engine.evaluateCandidate(in, special).record.abuse_contact == "https://newfold.com/abuse");

        // 42b: Unverified self-hosted desk on spammer domain ("snowshoe.xyz") -> LISTWASH_SELF_HOSTED_HOLD!
        auto lw_dom = makeValidCandidate();
        lw_dom.resource_asn = 64512;
        lw_dom.fallback_contact = "abuse@snowshoe.xyz";
        lw_dom.contact_mx.mx_ips = {"198.51.100.250"};
        const auto lw_dom_res = engine.evaluateCandidate(in, lw_dom);
        CHECK(!lw_dom_res.eligible);
        CHECK(containsStr(lw_dom_res.why_held, "LISTWASH_SELF_HOSTED_HOLD"));

        // 42c: Unverified desk on different domain whose MX IP sits in Injection IP /24 -> LISTWASH_SELF_HOSTED_HOLD!
        auto lw_ip = makeValidCandidate();
        lw_ip.resource_asn = 64512;
        lw_ip.fallback_contact = "abuse@bulletproof-shell.xyz";
        lw_ip.contact_mx.mx_ips = {"185.220.101.12"}; // same /24 as 185.220.101.77!
        const auto lw_ip_res = engine.evaluateCandidate(in, lw_ip);
        CHECK(!lw_ip_res.eligible);
        CHECK(containsStr(lw_ip_res.why_held, "LISTWASH_SELF_HOSTED_HOLD"));

        // 42d: Verified RDAP Registrar role -> EXEMPT!
        auto rdap_reg = makeValidCandidate();
        rdap_reg.role = TargetRole::Registrar;
        rdap_reg.attribution_source = AttributionSource::PayloadUrlDomain;
        rdap_reg.resource_value = "phish-evil.xyz";
        rdap_reg.resource_asn = 0;
        rdap_reg.fallback_contact.clear();
        WhodisResult wr;
        wr.ok = true;
        wr.registrar_name = "Independent Registrar LLC";
        WhodisEntity reg_ent;
        reg_ent.roles = {"registrar", "abuse"};
        reg_ent.emails = {"abuse@indie-registrar.example"};
        wr.entities.push_back(reg_ent);
        rdap_reg.whodis = wr;
        auto in_phish = in;
        in_phish.is_phishing_or_malware = true;
        const auto rdap_res = engine.evaluateCandidate(in_phish, rdap_reg);
        CHECK(rdap_res.eligible);
        CHECK((rdap_res.record.eligibility_flags & EligibilityFlags::kFlagVerifiedOperatorExempt) != 0ULL);
        ++g_cases_passed;
    }

    // Case 43: Gate 7 — Split Anti-Joe-Job rules!
    // Spoofed From: paypal.com BLOCKED (SPOOFED_VICTIM), freemail From: gmail.com BLOCKED,
    // while SPF-verified Return-Path: bounce@evil-mailer.xyz PASSES and valid non-weak DKIM d= PASSES!
    {
        const std::string raw = readWholeFile(corpusPath("gmail_spoofed_from_valid_rp.eml"));
        const auto msg = parseEmail(raw, &psl);
        const std::vector<MailhostRecord> mhs = {
            makeDirectIngress("Gmail", {"google.com"}, {"2002:a05::/32"}, {"mx.google.com"}),
        };
        const auto chain = walkReceivedChain(msg, mhs);
        auto in = makeBaselineInput(msg, chain);
        in.mailhosts = mhs;
        in.is_phishing_or_malware = true;
        in.auth.spf_verdict = AuthVerdict::Pass;
        in.auth.spf_domain = "evil-mailer.xyz";
        in.auth.dmarc_verdict = AuthVerdict::Fail;
        in.auth.dmarc_spf_aligned = false;
        in.auth.dmarc_dkim_aligned = false;

        // 43a: Spoofed From: paypal.com -> BLOCKED as SPOOFED_VICTIM!
        auto from_victim = makeValidCandidate();
        from_victim.role = TargetRole::Registrar;
        from_victim.attribution_source = AttributionSource::FromDomain;
        from_victim.resource_value = "paypal.com";
        from_victim.resource_asn = 0;
        from_victim.fallback_contact = "abuse@markmonitor.example";
        const auto from_res = engine.evaluateCandidate(in, from_victim);
        CHECK(!from_res.eligible);
        CHECK(containsStr(from_res.why_held, "SPOOFED_VICTIM"));

        // 43b: Return-Path: evil-mailer.xyz with direct Injection-IP SPF PASS -> PASSES!
        auto rp_target = makeValidCandidate();
        rp_target.role = TargetRole::Registrar;
        rp_target.attribution_source = AttributionSource::ReturnPathDomain;
        rp_target.resource_value = "evil-mailer.xyz";
        rp_target.resource_asn = 0;
        rp_target.fallback_contact = "abuse@porkbun.com";
        const auto rp_res = engine.evaluateCandidate(in, rp_target);
        CHECK(rp_res.eligible);

        // 43c: Freemail From: gmail.com -> EXCLUDED even if DMARC passed!
        auto in_free = in;
        in_free.auth.dmarc_verdict = AuthVerdict::Pass;
        in_free.auth.dmarc_dkim_aligned = true;
        auto free_cand = makeValidCandidate();
        free_cand.role = TargetRole::HostingProvider;
        free_cand.attribution_source = AttributionSource::FromDomain;
        free_cand.resource_value = "gmail.com";
        free_cand.resource_asn = 0;
        free_cand.fallback_contact = "abuse@google.com";
        const auto free_res = engine.evaluateCandidate(in_free, free_cand);
        CHECK(!free_res.eligible);
        CHECK(containsStr(free_res.why_held, "FREEMAIL_FROM_EXCLUDED"));

        // 43d: DKIM d= requires valid non-weak DKIM PASS
        DkimSignatureInfo valid_sig;
        valid_sig.domain_d = "dkim-spammer.xyz";
        valid_sig.verdict = AuthVerdict::Pass;
        valid_sig.signed_headers_h = {"from", "subject"};
        in.auth.dkim_verdict = AuthVerdict::Pass;
        in.auth.dkim_sigs = {valid_sig};

        auto dkim_ok = makeValidCandidate();
        dkim_ok.role = TargetRole::HostingProvider;
        dkim_ok.attribution_source = AttributionSource::DkimDomain;
        dkim_ok.resource_value = "dkim-spammer.xyz";
        dkim_ok.resource_asn = 0;
        dkim_ok.fallback_contact = "abuse@hetzner.com";
        CHECK(engine.evaluateCandidate(in, dkim_ok).eligible);

        // Tampered / weak DKIM fails Gate 7!
        in.auth.dkim_sigs[0].body_length_tampered = true;
        const auto dkim_bad = engine.evaluateCandidate(in, dkim_ok);
        CHECK(!dkim_bad.eligible);
        CHECK(containsStr(dkim_bad.why_held, "DKIM_NOT_VALID_NON_WEAK_PASS"));
        ++g_cases_passed;
    }

    // Case 44: Gate 8 — Anti-self-report (mailhosts, non-global-unicast IPs, benign_domains.txt)
    {
        auto in = makeBaselineInput(base_msg, base_chain);

        // Self mailhost domain
        auto self_mh = makeValidCandidate();
        self_mh.role = TargetRole::HostingProvider;
        self_mh.attribution_source = AttributionSource::PayloadUrlDomain;
        self_mh.resource_value = "mx1.mycorp.example";
        self_mh.resource_asn = 0;
        CHECK(containsStr(engine.evaluateCandidate(in, self_mh).why_held, "SELF_MAILHOST_GUARD_BLOCKED"));

        // Non-global-unicast IPs (IPv4 & IPv6)
        for (const char* bad_ip : {
                 "10.0.0.1", "127.0.0.1", "192.168.1.5", "172.16.0.1",
                 "100.64.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1",
                 "::1", "::", "fe80::1", "fc00::1", "64:ff9b::7f00:1",
                 "2002:7f00:1::", "::ffff:127.0.0.1", "ff02::1"}) {
            CHECK(!isGlobalUnicastIp(bad_ip));
            auto c = makeValidCandidate();
            c.resource_value = bad_ip;
            CHECK(containsStr(engine.evaluateCandidate(in, c).why_held, "NON_GLOBAL_UNICAST_IP_BLOCKED"));
        }

        // Benign XML/CSS/font domains from data/benign_domains.txt
        for (const char* benign : {"w3.org", "www.w3.org", "schemas.microsoft.com", "fonts.googleapis.com"}) {
            auto c = makeValidCandidate();
            c.role = TargetRole::HostingProvider;
            c.attribution_source = AttributionSource::PayloadUrlDomain;
            c.resource_value = benign;
            c.resource_asn = 0;
            CHECK(containsStr(engine.evaluateCandidate(in, c).why_held, "BENIGN_DOMAIN_GUARD_BLOCKED"));
        }
        ++g_cases_passed;
    }

    // Case 45: Gate 9 — ICANN DNS-Abuse (phishing vs plain bulk spam) & Privacy Policy
    {
        auto in = makeBaselineInput(base_msg, base_chain);
        in.is_phishing_or_malware = false; // plain bulk spam

        auto reg = makeValidCandidate();
        reg.role = TargetRole::Registrar;
        reg.attribution_source = AttributionSource::PayloadUrlDomain;
        reg.resource_value = "shop.snowshoe.xyz";
        reg.resource_asn = 0;
        reg.fallback_contact = "abuse@namecheap.com";
        const auto bulk_reg = engine.evaluateCandidate(in, reg);
        CHECK(!bulk_reg.eligible);
        CHECK(containsStr(bulk_reg.why_held, "ICANN_DNS_ABUSE_PHISHING_ONLY_HOLD"));

        auto unrelated = base_msg;
        unrelated.parser_warnings.push_back("html_smuggling_max_bytes_exceeded");
        ExtractedUrl lookalike;
        lookalike.host_ascii = "elsewhere.example";
        lookalike.is_homoglyph = true;
        unrelated.urls.push_back(lookalike);
        in.message = &unrelated;
        CHECK(!engine.evaluateCandidate(in, reg).eligible);
        in.message = &base_msg;

        // Explicit phishing assessment, independent of parser warnings.
        in.is_phishing_or_malware = true;
        const auto phish_reg = engine.evaluateCandidate(in, reg);
        CHECK(phish_reg.eligible);
        // No valid DKIM -> forces StrictPrivacy munge!
        CHECK(phish_reg.effective_munge_mode == MungeMode::StrictPrivacy);

        // PII in DKIM-signed headers with require_dkim_preservation -> held!
        DkimSignatureInfo ok_sig;
        ok_sig.domain_d = "snowshoe.xyz";
        ok_sig.verdict = AuthVerdict::Pass;
        ok_sig.signed_headers_h = {"from", "to", "subject"};
        in.auth.dkim_verdict = AuthVerdict::Pass;
        in.auth.dkim_sigs = {ok_sig};
        in.auth.union_signed_headers = {"from", "to", "subject"};
        UserIdentityRecord uid;
        uid.email_lower = "user@mycorp.example"; // present in To: header!
        in.user_identities = {uid};
        in.requested_munge_mode = MungeMode::DkimSafe;
        in.require_dkim_preservation = true;
        const auto pii_held = engine.evaluateCandidate(in, reg);
        CHECK(!pii_held.eligible);
        CHECK(containsStr(pii_held.why_held, "PRIVACY_PII_IN_DKIM_SIGNED_REGION_HOLD"));

        // Allowing StrictPrivacy fallback clears Gate 9 and forces StrictPrivacy!
        in.require_dkim_preservation = false;
        const auto pii_fallback = engine.evaluateCandidate(in, reg);
        CHECK(pii_fallback.eligible);
        CHECK(pii_fallback.effective_munge_mode == MungeMode::StrictPrivacy);
        ++g_cases_passed;
    }

    // Case 46: Gate 10 — Suppressions, 3-Tier Cooldowns & frozen_evidence_sha256 integrity
    {
        auto in = makeBaselineInput(base_msg, base_chain);

        // Suppressed contact -> DecisionState::Suppressed
        auto sup = makeValidCandidate();
        sup.cooldown.suppressed_contacts_or_domains.insert("abuse@hetzner.com");
        const auto sup_res = engine.evaluateCandidate(in, sup);
        CHECK(!sup_res.eligible);
        CHECK(sup_res.record.decision_state == DecisionState::Suppressed);

        // 72h unchanged resource dedup
        auto cd72 = makeValidCandidate();
        cd72.cooldown.unchanged_contact_resource_sent_72h = true;
        CHECK(containsStr(engine.evaluateCandidate(in, cd72).why_held, "COOLDOWN_72H_UNCHANGED_RESOURCE_HOLD"));

        // Campaign K=3 individual -> 4th becomes 1 Digest (eligible + kFlagDigestMode), 5th held!
        auto dig = makeValidCandidate();
        dig.cooldown.sent_for_contact_campaign_24h = 3U;
        dig.cooldown.digest_already_sent_for_contact_campaign_24h = false;
        const auto dig_res = engine.evaluateCandidate(in, dig);
        CHECK(dig_res.eligible);
        CHECK((dig_res.record.eligibility_flags & EligibilityFlags::kFlagDigestMode) != 0ULL);

        dig.cooldown.digest_already_sent_for_contact_campaign_24h = true;
        CHECK(containsStr(engine.evaluateCandidate(in, dig).why_held, "COOLDOWN_CAMPAIGN_DIGEST_ALREADY_SENT_HOLD"));

        // Global <= 5/24h per contact cap
        auto glob = makeValidCandidate();
        glob.cooldown.sent_global_for_contact_24h = 5U;
        CHECK(containsStr(engine.evaluateCandidate(in, glob).why_held, "COOLDOWN_GLOBAL_CONTACT_CAP_5_PER_24H_HOLD"));

        // frozen_evidence_sha256 tamper mismatch
        auto hash_bad = makeValidCandidate();
        hash_bad.expected_frozen_evidence_sha256 = "0000000000000000000000000000000000000000000000000000000000000000";
        CHECK(containsStr(engine.evaluateCandidate(in, hash_bad).why_held, "EVIDENCE_SNAPSHOT_MISMATCH_HOLD"));
        ++g_cases_passed;
    }

    // Case 47: Transparent reasons_json provenance parses cleanly via Nuski JsonValue
    {
        auto in = makeBaselineInput(base_msg, base_chain);
        const auto res = engine.evaluateCandidate(in, makeValidCandidate());
        CHECK(res.eligible);
        const auto parsed = nuski::core::JsonValue::parse(res.record.reasons_json);
        CHECK(parsed.has_value());
        if (parsed.has_value()) {
            const auto* obj = parsed->getIf<nuski::core::JsonValue::Object>();
            CHECK(obj != nullptr);
            if (obj != nullptr) {
                CHECK(obj->find("why_eligible") != obj->end());
                CHECK(obj->find("why_held") != obj->end());
                CHECK(obj->find("what_disclosed") != obj->end());
                CHECK(obj->find("evidence_class") != obj->end());
            }
        }
        ++g_cases_passed;
    }

    // Case 48: Fail-Closed Auto-Send Lock (OFF unless >=1 DirectIngress mailhost AND canary_verified_at > 0)
    {
        // Empty mailhosts -> locked OFF!
        ProfileRecord verified_prof;
        verified_prof.kind = ProfileKind::Smtp;
        verified_prof.canary_verified_at = arrival;
        const auto no_mh = TargetPolicyEngine::evaluateAutoSendLock({}, verified_prof);
        CHECK(!no_mh.allowed);
        CHECK(containsStr(no_mh.lock_reasons, "AUTO_SEND_LOCKED_NO_DIRECT_INGRESS_MAILHOST"));

        // TrustedForwarder only (no DirectIngress) -> locked OFF!
        const auto only_fwd = TargetPolicyEngine::evaluateAutoSendLock(
            {makeTrustedForwarder("Fwd", {"fwd.org"})}, verified_prof);
        CHECK(!only_fwd.allowed);

        // DirectIngress present, canary_verified_at == 0 -> locked OFF!
        ProfileRecord unverified_prof = verified_prof;
        unverified_prof.canary_verified_at = 0;
        const auto no_canary = TargetPolicyEngine::evaluateAutoSendLock(
            {makeDirectIngress("Corp", {"mycorp.example"})}, unverified_prof);
        CHECK(!no_canary.allowed);
        CHECK(containsStr(no_canary.lock_reasons, "AUTO_SEND_LOCKED_CANARY_UNVERIFIED"));

        // Verify evaluateAll keeps DecisionState::Draft (NOT Approved) when user requests Auto-Send while locked!
        auto in_locked = makeBaselineInput(base_msg, base_chain);
        in_locked.user_requested_auto_send = true;
        in_locked.active_smtp_profile->canary_verified_at = 0;
        const auto out_locked = engine.evaluateAll(in_locked, {makeValidCandidate()});
        CHECK(!out_locked.auto_send_lock.allowed);
        CHECK(out_locked.targets.size() == 1U);
        CHECK(out_locked.targets[0].eligible);
        CHECK(!out_locked.targets[0].auto_send_allowed);
        CHECK(out_locked.targets[0].record.decision_state == DecisionState::Draft);

        // Both DirectIngress AND canary_verified_at > 0 -> unlocks Auto-Send -> DecisionState::Approved!
        auto in_unlocked = makeBaselineInput(base_msg, base_chain);
        in_unlocked.user_requested_auto_send = true;
        const auto out_unlocked = engine.evaluateAll(in_unlocked, {makeValidCandidate()});
        CHECK(out_unlocked.auto_send_lock.allowed);
        CHECK(out_unlocked.targets[0].eligible);
        CHECK(out_unlocked.targets[0].auto_send_allowed);
        CHECK(out_unlocked.targets[0].record.decision_state == DecisionState::Approved);
        ++g_cases_passed;
    }

    // Case 49: Self-originated List-ID passes Gate 3, third-party List-Id still held as FORWARDER_DETECTED_HOLD
    {
        const std::string self_list_eml =
            "Received: from mails.spammer.example ([198.51.100.61]) by mx1.mycorp.example with ESMTPS id SL49; Fri, 18 Dec 2026 18:00:00 +0000\r\n"
            "List-ID: <campaign-15.list-15.mails.spammer.example>\r\n"
            "Return-Path: <bounce@mails.spammer.example>\r\n"
            "From: support@mails.spammer.example\r\n"
            "Subject: Self list spam\r\n\r\nbody\r\n";
        const auto self_msg = parseEmail(self_list_eml, &psl);
        const auto self_chain = walkReceivedChain(
            self_msg, {makeDirectIngress("MyCorp", {"mycorp.example"}, {}, {"mx1.mycorp.example"})});
        auto self_in = makeBaselineInput(self_msg, self_chain);
        auto self_cand = makeValidCandidate();
        self_cand.resource_value = "198.51.100.61";
        self_cand.operator_name = "OVH Hosting";
        self_cand.resource_asn = 16276;
        self_cand.fallback_contact = "abuse@ovh.ca";
        const auto self_res = engine.evaluateCandidate(self_in, self_cand);
        CHECK(self_res.eligible);
        CHECK(!containsStr(self_res.why_held, "FORWARDER_DETECTED_HOLD"));

        const std::string tp_list_eml =
            "Received: from lists.org ([198.51.100.62]) by mx1.mycorp.example with ESMTPS id TL49; Fri, 18 Dec 2026 18:00:00 +0000\r\n"
            "List-Id: <announce.lists.org>\r\n"
            "Return-Path: <announce-bounces@lists.org>\r\n"
            "From: sender@evil.example\r\n"
            "Subject: Third-party list spam\r\n\r\nbody\r\n";
        const auto tp_msg = parseEmail(tp_list_eml, &psl);
        const auto tp_chain = walkReceivedChain(
            tp_msg, {makeDirectIngress("MyCorp", {"mycorp.example"}, {}, {"mx1.mycorp.example"})});
        auto tp_in = makeBaselineInput(tp_msg, tp_chain);
        auto tp_cand = makeValidCandidate();
        tp_cand.resource_value = "198.51.100.62";
        const auto tp_res = engine.evaluateCandidate(tp_in, tp_cand);
        CHECK(!tp_res.eligible);
        CHECK(containsStr(tp_res.why_held, "FORWARDER_DETECTED_HOLD"));

        // Unlisted / private public suffix third-party List-Id (asn.au and github.io) strictly held
        for (const std::string& suffix_eml : {
                 std::string(
                     "Received: from listop.asn.au ([198.51.100.63]) by mx1.mycorp.example with ESMTPS id TL49A; Fri, 18 Dec 2026 18:00:00 +0000\r\n"
                     "List-Id: <announce.listop.asn.au>\r\n"
                     "From: sender@spammer.asn.au\r\n"
                     "Subject: asn.au list\r\n\r\nbody\r\n"),
                 std::string(
                     "Received: from foo.github.io ([198.51.100.63]) by mx1.mycorp.example with ESMTPS id TL49B; Fri, 18 Dec 2026 18:00:00 +0000\r\n"
                     "List-Id: <list.foo.github.io>\r\n"
                     "From: sender@bar.github.io\r\n"
                     "Subject: github.io list\r\n\r\nbody\r\n"),
             }) {
            const auto suf_msg = parseEmail(suffix_eml, nullptr);
            const auto suf_chain = walkReceivedChain(
                suf_msg, {makeDirectIngress("MyCorp", {"mycorp.example"}, {}, {"mx1.mycorp.example"})});
            auto suf_in = makeBaselineInput(suf_msg, suf_chain);
            auto suf_cand = makeValidCandidate();
            suf_cand.resource_value = "198.51.100.63";
            const auto suf_res = engine.evaluateCandidate(suf_in, suf_cand);
            CHECK(!suf_res.eligible);
            CHECK(containsStr(suf_res.why_held, "FORWARDER_DETECTED_HOLD"));
        }
        ++g_cases_passed;
    }

    // Case 50: Every curated SaaS/shortener pattern in data/saas_patterns.json (including abuse@tinyurl.com)
    // and authoritative RDAP IP/registrar abuse entities pass Gate 6 without LISTWASH_SELF_HOSTED_HOLD,
    // while genuine self-hosted spammer desks on spammer domain or injection /24 remain strictly held.
    {
        auto in = makeBaselineInput(base_msg, base_chain);

        const auto saas_path = spamsheriff::core::resolveAssetPath("saas_patterns.json");
        CHECK(saas_path.has_value());
        std::size_t checked_patterns = 0;
        bool checked_tinyurl = false;
        if (saas_path.has_value()) {
            const auto parsed = nuski::core::JsonValue::parse(readWholeFile(*saas_path));
            CHECK(parsed.has_value());
            const auto* root = parsed.has_value() ? parsed->getIf<nuski::core::JsonValue::Object>() : nullptr;
            const auto* patterns = (root != nullptr && root->count("patterns") > 0U)
                ? root->at("patterns").getIf<nuski::core::JsonValue::Array>()
                : nullptr;
            CHECK(patterns != nullptr && !patterns->empty());
            if (patterns != nullptr) {
                for (const auto& entry : *patterns) {
                    const auto* obj = entry.getIf<nuski::core::JsonValue::Object>();
                    if (obj == nullptr) {
                        continue;
                    }
                    const auto getStr = [&](const std::string& k) -> std::string {
                        const auto it = obj->find(k);
                        if (it != obj->end()) {
                            if (const auto* s = it->second.getIf<std::string>()) {
                                return *s;
                            }
                        }
                        return {};
                    };
                    const auto getFirstHost = [&](const std::string& k) -> std::string {
                        const auto it = obj->find(k);
                        if (it != obj->end()) {
                            if (const auto* arr = it->second.getIf<nuski::core::JsonValue::Array>()) {
                                for (const auto& el : *arr) {
                                    if (const auto* s = el.getIf<std::string>(); s != nullptr && !s->empty()) {
                                        return *s;
                                    }
                                }
                            }
                        }
                        return {};
                    };

                    const std::string id = getStr("id");
                    const std::string op = getStr("operator");
                    const std::string kind = getStr("kind");
                    const std::string abuse_email = getStr("abuse_email");
                    std::string host = getFirstHost("host_exact");
                    if (host.empty()) {
                        host = getFirstHost("host_suffixes");
                    }
                    if (host.empty() || abuse_email.empty()) {
                        continue;
                    }

                    CandidateTargetInput c;
                    c.role = (kind == "shortener") ? TargetRole::UrlShortener : TargetRole::SaasBackend;
                    c.attribution_source = AttributionSource::SaasResource;
                    c.resource_value = "https://" + host + "/campaign-lure";
                    c.operator_name = op;
                    c.fallback_contact = abuse_email;
                    c.contact_mx.checked = true;
                    c.contact_mx.status = DnsStatus::Ok;
                    c.contact_mx.mx_hosts = {"mx." + host};
                    c.contact_mx.mx_ips = {"198.51.100.90"};

                    const auto res = engine.evaluateCandidate(in, c);
                    CHECK(res.eligible);
                    CHECK(!containsStr(res.why_held, "LISTWASH_SELF_HOSTED_HOLD"));
                    CHECK((res.record.eligibility_flags & EligibilityFlags::kFlagVerifiedOperatorExempt) != 0ULL);
                    if (id == "tinyurl") {
                        CHECK(res.record.abuse_contact == "abuse@tinyurl.com");
                        checked_tinyurl = true;
                    }
                    ++checked_patterns;
                }
            }
        }
        CHECK(checked_patterns >= 30U);
        CHECK(checked_tinyurl);

        // Curated hosting/registrar operators added to abuse_routing.json resolve cleanly by org name and exact contact
        CHECK(engine.findVerifiedOperatorByOrgName("OVH Hosting, Inc.") != nullptr);
        CHECK(engine.findVerifiedOperatorByOrgName("InMotion Hosting, Inc.") != nullptr);
        CHECK(engine.findVerifiedOperator("abuse@spaceship.com", "spaceship.com", 0U) != nullptr);
        CHECK(engine.findVerifiedOperator("abuse@inmotionhosting.com", "inmotionhosting.com", 0U) != nullptr);
        const auto* ovh_ca_op = engine.findVerifiedOperator("abuse@ovh.ca", "ovh.ca", 16276U);
        CHECK(ovh_ca_op != nullptr);
        if (ovh_ca_op != nullptr) {
            CHECK(ovh_ca_op->name == "OVH Hosting");
            CHECK(ovh_ca_op->abuse_email == "abuse@ovh.ca");
        }
        const auto* ovh_net_op = engine.findVerifiedOperator("abuse@ovh.net", "ovh.net", 16276U);
        CHECK(ovh_net_op != nullptr);
        if (ovh_net_op != nullptr) {
            CHECK(ovh_net_op->name == "OVHcloud");
            CHECK(ovh_net_op->abuse_email == "abuse@ovh.net");
        }

        // Unlisted regional ISP RDAP abuse entity on a distinct domain with MX OUTSIDE the injection /24
        // passes Gate 6 cleanly without LISTWASH_SELF_HOSTED_HOLD.
        {
            auto ip_cand = makeValidCandidate();
            ip_cand.resource_asn = 64599;
            ip_cand.operator_name = "Regional ISP Telecom";
            ip_cand.fallback_contact.clear();
            WhodisResult wr;
            wr.ok = true;
            wr.rir = "arin";
            wr.cidr = "185.220.101.0/24";
            wr.org_name = "Regional ISP Telecom";
            WhodisEntity org_ent;
            org_ent.handle = "REGISP-1";
            org_ent.name = "Regional ISP Telecom";
            org_ent.roles = {"registrant"};
            WhodisEntity abuse_ent;
            abuse_ent.handle = "ABUSE-REGISP";
            abuse_ent.name = "Regional ISP Abuse Desk";
            abuse_ent.roles = {"abuse"};
            abuse_ent.emails = {"abuse@regional-isp.example"};
            wr.entities = {org_ent, abuse_ent};
            wr.abuse_emails = {"abuse@regional-isp.example"};
            ip_cand.whodis = wr;
            ip_cand.contact_mx.mx_ips = {"198.51.100.250"};
            const auto res = engine.evaluateCandidate(in, ip_cand);
            CHECK(res.eligible);
            CHECK(res.record.abuse_contact == "abuse@regional-isp.example");
            CHECK(!containsStr(res.why_held, "LISTWASH_SELF_HOSTED_HOLD"));
            CHECK((res.record.eligibility_flags & EligibilityFlags::kGate6_AntiListwash) != 0ULL);
        }

        // Bulletproof spammer RDAP abuse/network/noc/sponsor entity on a distinct domain whose MX sits
        // IN the injection /24 MUST be strictly held as LISTWASH_SELF_HOSTED_HOLD!
        for (const char* bp_role : {"abuse", "network", "noc", "sponsor"}) {
            auto bp_cand = makeValidCandidate();
            bp_cand.resource_asn = 64597;
            bp_cand.operator_name = "Bulletproof Net";
            bp_cand.fallback_contact.clear();
            WhodisResult wr;
            wr.ok = true;
            wr.rir = "ripe";
            wr.cidr = "185.220.101.0/24";
            wr.org_name = "Bulletproof Net";
            WhodisEntity abuse_ent;
            abuse_ent.handle = "BP-DESK";
            abuse_ent.name = "Bulletproof Abuse Desk";
            abuse_ent.roles = {bp_role};
            abuse_ent.emails = {"abuse@bulletproof-desk.example"};
            wr.entities = {abuse_ent};
            wr.abuse_emails = {"abuse@bulletproof-desk.example"};
            bp_cand.whodis = wr;
            bp_cand.contact_mx.mx_ips = {"185.220.101.2"};
            const auto res = engine.evaluateCandidate(in, bp_cand);
            CHECK(!res.eligible);
            CHECK(res.record.abuse_contact == "abuse@bulletproof-desk.example");
            CHECK(containsStr(res.why_held, "LISTWASH_SELF_HOSTED_HOLD"));
            CHECK((res.record.eligibility_flags & EligibilityFlags::kFlagVerifiedOperatorExempt) == 0ULL);
        }

        // Verified operators (e.g. OVH Hosting) remain exempted via verified_op != nullptr
        {
            auto ovh_cand = makeValidCandidate();
            ovh_cand.resource_asn = 16276;
            ovh_cand.operator_name = "OVH Hosting";
            ovh_cand.fallback_contact.clear();
            WhodisResult wr;
            wr.ok = true;
            wr.rir = "arin";
            wr.asn = 16276;
            wr.org_name = "OVH Hosting, Inc.";
            WhodisEntity abuse_ent;
            abuse_ent.handle = "ABUSE-OVH";
            abuse_ent.name = "OVH Abuse";
            abuse_ent.roles = {"abuse"};
            abuse_ent.emails = {"abuse@ovh.ca"};
            wr.entities = {abuse_ent};
            wr.abuse_emails = {"abuse@ovh.ca"};
            ovh_cand.whodis = wr;
            ovh_cand.contact_mx.mx_ips = {"185.220.101.2"};
            const auto res = engine.evaluateCandidate(in, ovh_cand);
            CHECK(res.eligible);
            CHECK(res.record.abuse_contact == "abuse@ovh.ca");
            CHECK(!containsStr(res.why_held, "LISTWASH_SELF_HOSTED_HOLD"));
            CHECK((res.record.eligibility_flags & EligibilityFlags::kFlagVerifiedOperatorExempt) != 0ULL);
        }

        // Self-hosted spammer abuse desk on the spammer's own unverified domain ("snowshoe.xyz")
        // MUST STILL be held as LISTWASH_SELF_HOSTED_HOLD even if RDAP echoes it!
        {
            auto spam_rdap = makeValidCandidate();
            spam_rdap.resource_asn = 64598;
            spam_rdap.fallback_contact.clear();
            WhodisResult wr;
            wr.ok = true;
            wr.rir = "arin";
            WhodisEntity abuse_ent;
            abuse_ent.roles = {"abuse"};
            abuse_ent.emails = {"abuse@snowshoe.xyz"};
            wr.entities = {abuse_ent};
            wr.abuse_emails = {"abuse@snowshoe.xyz"};
            spam_rdap.whodis = wr;
            spam_rdap.contact_mx.mx_ips = {"198.51.100.250"};
            const auto res = engine.evaluateCandidate(in, spam_rdap);
            CHECK(!res.eligible);
            CHECK(containsStr(res.why_held, "LISTWASH_SELF_HOSTED_HOLD"));
        }
        ++g_cases_passed;
    }

    // Case 51: Gate 8 user_identities self-domain guard, Gate 3 corroborated vs spoofed M365 ESP
    //          under SPF PermError, and Gate 2 strict <= 48h freshness invariant.
    {
        // 51a: Synthetic recipient UserIdentityRecord blocks reporting the recipient's own domain
        //      even when no MailhostRecord matches it, while freemail identities do NOT block Google.
        auto in_self = makeBaselineInput(base_msg, base_chain);
        in_self.is_phishing_or_malware = true;
        UserIdentityRecord synth_recipient;
        synth_recipient.email_lower = "@recipient-own.example";
        in_self.user_identities = {synth_recipient};

        auto self_reg = makeValidCandidate();
        self_reg.role = TargetRole::Registrar;
        self_reg.attribution_source = AttributionSource::PayloadUrlDomain;
        self_reg.resource_value = "portal.recipient-own.example";
        self_reg.resource_asn = 0;
        self_reg.fallback_contact = "abuse@indie-reg.example";
        const auto self_reg_res = engine.evaluateCandidate(in_self, self_reg);
        CHECK(!self_reg_res.eligible);
        CHECK(containsStr(self_reg_res.why_held, "SELF_IDENTITY_DOMAIN_GUARD_BLOCKED"));

        // Freemail user identity (gmail.com) must NOT block reporting Google abuse desk
        auto in_gmail = makeBaselineInput(base_msg, base_chain);
        UserIdentityRecord gmail_uid;
        gmail_uid.email_lower = "user@gmail.com";
        in_gmail.user_identities = {gmail_uid};
        auto google_saas = makeValidCandidate();
        google_saas.role = TargetRole::SaasBackend;
        google_saas.attribution_source = AttributionSource::SaasResource;
        google_saas.resource_value = "https://forms.gle/synthetic-lure";
        google_saas.resource_asn = 0;
        google_saas.fallback_contact = "abuse@google.com";
        const auto google_res = engine.evaluateCandidate(in_gmail, google_saas);
        CHECK(google_res.eligible);
        CHECK(!containsStr(google_res.why_held, "SELF_IDENTITY_DOMAIN_GUARD_BLOCKED"));

        // 51b: Corroborated M365 EspOperator (resource_asn = 8075) promoted to Class B even with
        //      SPF PermError & DKIM Fail; uncorroborated spoofed X-header stays Class C & held!
        auto in_esp = makeBaselineInput(base_msg, base_chain);
        in_esp.auth.spf_verdict = AuthVerdict::PermError;
        in_esp.auth.dkim_verdict = AuthVerdict::Fail;

        auto m365_corroborated = makeValidCandidate();
        m365_corroborated.role = TargetRole::EspOperator;
        m365_corroborated.attribution_source = AttributionSource::EspHeaderOrFeedbackId;
        m365_corroborated.resource_value = "m365";
        m365_corroborated.operator_name = "Microsoft 365 / Exchange Online (Acct tenant-1)";
        m365_corroborated.resource_asn = 8075U;
        m365_corroborated.fallback_contact = "junk@office365.microsoft.com";
        const auto m365_ok = engine.evaluateCandidate(in_esp, m365_corroborated);
        CHECK(m365_ok.eligible);
        CHECK(m365_ok.record.evidence_class == EvidenceClass::ClassB_CryptoOrAuthoritative);
        CHECK(m365_ok.record.abuse_contact == "junk@office365.microsoft.com");

        // Amazon SES EspOperator corroborated by parent AWS AS16509 keeps email-abuse@amazon.com
        auto ses_corroborated = makeValidCandidate();
        ses_corroborated.role = TargetRole::EspOperator;
        ses_corroborated.attribution_source = AttributionSource::EspHeaderOrFeedbackId;
        ses_corroborated.resource_value = "aws_ses";
        ses_corroborated.operator_name = "Amazon SES";
        ses_corroborated.resource_asn = 16509U;
        ses_corroborated.fallback_contact = "email-abuse@amazon.com";
        const auto ses_ok = engine.evaluateCandidate(in_esp, ses_corroborated);
        CHECK(ses_ok.eligible);
        CHECK(ses_ok.record.evidence_class == EvidenceClass::ClassB_CryptoOrAuthoritative);
        CHECK(ses_ok.record.abuse_contact == "email-abuse@amazon.com");

        // Genuine Azure OriginNetwork on AS8075 routes to cert@microsoft.com
        auto azure_origin = makeValidCandidate();
        azure_origin.role = TargetRole::OriginNetwork;
        azure_origin.attribution_source = AttributionSource::InjectionIp;
        azure_origin.resource_asn = 8075U;
        azure_origin.fallback_contact.clear();
        WhodisResult az_wr;
        az_wr.ok = true;
        az_wr.asn = 8075U;
        az_wr.org_name = "Microsoft Corporation";
        az_wr.abuse_emails = {"abuse@microsoft.com"};
        azure_origin.whodis = az_wr;
        const auto az_ok = engine.evaluateCandidate(in_esp, azure_origin);
        CHECK(az_ok.eligible);
        CHECK(az_ok.record.abuse_contact == "cert@microsoft.com");

        auto m365_spoofed = m365_corroborated;
        m365_spoofed.resource_asn = 0U; // No matching Class A IP operator!
        const auto m365_bad = engine.evaluateCandidate(in_esp, m365_spoofed);
        CHECK(!m365_bad.eligible);
        CHECK(m365_bad.record.evidence_class == EvidenceClass::ClassC_Unauthenticated);
        CHECK(containsStr(m365_bad.why_held, "CLASS_C_UNAUTHENTICATED_REJECTED"));

        in_esp.auth.spf_verdict = AuthVerdict::Pass;
        in_esp.auth.spf_domain = "sender-unrelated.example";
        DkimSignatureInfo unrelated_sig;
        unrelated_sig.verdict = AuthVerdict::Pass;
        unrelated_sig.domain_d = "sender-unrelated.example";
        in_esp.auth.dkim_verdict = AuthVerdict::Pass;
        in_esp.auth.dkim_sigs = {unrelated_sig};
        CHECK(!engine.evaluateCandidate(in_esp, m365_spoofed).eligible);
        in_esp.auth.dkim_sigs.front().domain_d = "tenant.onmicrosoft.com";
        CHECK(engine.evaluateCandidate(in_esp, m365_spoofed).eligible);

        // 51c: Gate 2 stays strictly <= 48h (5-day-old spam is STILL held & auto_send_allowed == false!)
        auto in_5d = makeBaselineInput(base_msg, base_chain);
        in_5d.evaluation_time_utc = base_chain.arrival_date_utc + (5LL * 86400LL);
        in_5d.user_requested_auto_send = true;
        const auto res_5d = engine.evaluateCandidate(in_5d, makeValidCandidate());
        CHECK(!res_5d.eligible);
        CHECK(!res_5d.auto_send_allowed);
        CHECK(res_5d.record.decision_state == DecisionState::ReviewHold);
        CHECK(containsStr(res_5d.why_held, "STALE_EVIDENCE_HOLD"));
        CHECK((res_5d.record.eligibility_flags & EligibilityFlags::kFlagAutoSendAllowed) == 0ULL);
        ++g_cases_passed;
    }

    // Case 52: Generic non-abuse registry contact upgrades to curated abuse@ desk (or webform
    //          for webform-only operators), and dedicated same-domain DKIM+SPF cPanel/Exim
    //          server does not falsely hold Registrar.
    {
        // 52a: Stale registry contact info@dynadot.com routes to curated webform portal (webform_only)
        auto in_reg = makeBaselineInput(base_msg, base_chain);
        in_reg.is_phishing_or_malware = true;
        auto dyn_cand = makeValidCandidate();
        dyn_cand.role = TargetRole::Registrar;
        dyn_cand.attribution_source = AttributionSource::PayloadUrlDomain;
        dyn_cand.resource_value = "burner-sender.example";
        dyn_cand.resource_asn = 0;
        dyn_cand.fallback_contact.clear();
        WhodisResult dyn_wr;
        dyn_wr.ok = true;
        dyn_wr.registrar_name = "Dynadot, LLC";
        dyn_wr.abuse_emails = {"info@dynadot.com"};
        dyn_cand.whodis = dyn_wr;
        const auto dyn_res = engine.evaluateCandidate(in_reg, dyn_cand);
        CHECK(dyn_res.eligible);
        CHECK(dyn_res.record.contact_kind == ContactKind::WebformDossier);
        CHECK(dyn_res.record.abuse_contact == "https://www.dynadot.com/report-abuse");

        // 52a2: Email-accepting registrar generic contact upgrades to curated abuse@ email
        auto sp_cand = makeValidCandidate();
        sp_cand.role = TargetRole::Registrar;
        sp_cand.attribution_source = AttributionSource::PayloadUrlDomain;
        sp_cand.resource_value = "burner-spaceship.example";
        sp_cand.resource_asn = 0;
        sp_cand.fallback_contact.clear();
        WhodisResult sp_wr;
        sp_wr.ok = true;
        sp_wr.registrar_name = "Spaceship, Inc.";
        sp_wr.abuse_emails = {"info@spaceship.com"};
        sp_cand.whodis = sp_wr;
        const auto sp_res = engine.evaluateCandidate(in_reg, sp_cand);
        CHECK(sp_res.eligible);
        CHECK(sp_res.record.contact_kind == ContactKind::EmailArf);
        CHECK(sp_res.record.abuse_contact == "abuse@spaceship.com");

        // 52b: Dedicated same-domain DKIM+SPF cPanel/Exim MTA with soft X-AntiAbuse/esmtpsa markers
        //      must NOT trigger COMPROMISED_HOST_REMEDIATION_ONLY on its Registrar; hard PHP marker STILL does!
        ParsedMessage self_mta_msg = base_msg;
        self_mta_msg.from_domain = "selfhost-spam.example";
        EspMatch soft_marker;
        soft_marker.provider_id = "cpanel_antiabuse";
        soft_marker.provider_name = "cPanel AntiAbuse";
        soft_marker.is_compromised_host = true;
        self_mta_msg.esp_matches = {soft_marker};

        ReceivedChainResult self_chain = base_chain;
        self_chain.injection_rdns = "server.selfhost-spam.example";
        self_chain.injection_helo = "server.selfhost-spam.example";

        auto in_self_mta = makeBaselineInput(self_mta_msg, self_chain);
        in_self_mta.is_phishing_or_malware = true;
        in_self_mta.auth.spf_verdict = AuthVerdict::Pass;
        in_self_mta.auth.spf_domain = "selfhost-spam.example";
        DkimSignatureInfo self_dkim;
        self_dkim.domain_d = "selfhost-spam.example";
        self_dkim.verdict = AuthVerdict::Pass;
        in_self_mta.auth.dkim_verdict = AuthVerdict::Pass;
        in_self_mta.auth.dkim_sigs = {self_dkim};

        auto self_reg = makeValidCandidate();
        self_reg.role = TargetRole::Registrar;
        self_reg.attribution_source = AttributionSource::PayloadUrlDomain;
        self_reg.resource_value = "selfhost-spam.example";
        self_reg.resource_asn = 0;
        self_reg.fallback_contact = "abuse@namecheap.com";
        const auto self_reg_ok = engine.evaluateCandidate(in_self_mta, self_reg);
        CHECK(self_reg_ok.eligible);
        CHECK(!containsStr(self_reg_ok.why_held, "COMPROMISED_HOST_REMEDIATION_ONLY"));

        // Adding a hard PHP script injection marker MUST STILL hold Registrar!
        EspMatch hard_marker;
        hard_marker.provider_id = "php_originating_script";
        hard_marker.provider_name = "Compromised PHP Script";
        hard_marker.is_compromised_host = true;
        self_mta_msg.esp_matches.push_back(hard_marker);
        const auto self_reg_held = engine.evaluateCandidate(in_self_mta, self_reg);
        CHECK(!self_reg_held.eligible);
        CHECK(containsStr(self_reg_held.why_held, "COMPROMISED_HOST_REMEDIATION_ONLY"));
        ++g_cases_passed;
    }

    // Case 53: Registrar parking CIDR detection, zero-ASN CDN operator detection, and webform_only routing
    {
        CHECK(engine.isRegistrarParkingIp("15.197.148.33"));
        CHECK(engine.isRegistrarParkingIp("3.33.130.190"));
        CHECK(engine.isRegistrarParkingIp("207.207.210.107"));
        CHECK(!engine.isRegistrarParkingIp("198.51.100.1"));

        CHECK(engine.isCdnOperator("abuse@cloudflare.com", "", 0U, "Cloudflare, Inc."));
        CHECK(engine.isCdnOperator("", "", 0U, "Cloudflare, Inc."));
        CHECK(!engine.isCdnOperator("abuse@he.net", "he.net", 6939U, "Hurricane Electric"));

        // Zero-ASN Cloudflare RDAP MUST still block HostingProvider with CDN_CLOAKED_NOT_ORIGIN
        // and route CdnOperator as WebformDossier https://abuse.cloudflare.com/.
        auto in_cdn = makeBaselineInput(base_msg, base_chain);
        auto cf_host = makeValidCandidate();
        cf_host.role = TargetRole::HostingProvider;
        cf_host.attribution_source = AttributionSource::PayloadUrlDomain;
        cf_host.resource_value = "203.0.113.104";
        cf_host.resource_asn = 0;
        cf_host.fallback_contact.clear();
        WhodisResult cf_wr;
        cf_wr.ok = true;
        cf_wr.asn = 0;
        cf_wr.org_name = "Cloudflare, Inc.";
        cf_wr.abuse_emails = {"abuse@cloudflare.com"};
        cf_host.whodis = cf_wr;
        const auto cf_host_res = engine.evaluateCandidate(in_cdn, cf_host);
        CHECK(!cf_host_res.eligible);
        CHECK(containsStr(cf_host_res.why_held, "CDN_CLOAKED_NOT_ORIGIN"));

        auto cf_cdn = cf_host;
        cf_cdn.role = TargetRole::CdnOperator;
        const auto cf_cdn_res = engine.evaluateCandidate(in_cdn, cf_cdn);
        CHECK(cf_cdn_res.eligible);
        CHECK(cf_cdn_res.record.contact_kind == ContactKind::WebformDossier);
        CHECK(cf_cdn_res.record.abuse_contact == "https://abuse.cloudflare.com/");

        // Porkbun webform_only routes to https://porkbun.com/abuse
        auto in_pb = makeBaselineInput(base_msg, base_chain);
        in_pb.is_phishing_or_malware = true;
        auto pb_reg = makeValidCandidate();
        pb_reg.role = TargetRole::Registrar;
        pb_reg.attribution_source = AttributionSource::PayloadUrlDomain;
        pb_reg.resource_value = "parked-pb.example";
        pb_reg.resource_asn = 0;
        pb_reg.fallback_contact = "abuse@porkbun.com";
        const auto pb_res = engine.evaluateCandidate(in_pb, pb_reg);
        CHECK(pb_res.eligible);
        CHECK(pb_res.record.contact_kind == ContactKind::WebformDossier);
        CHECK(pb_res.record.abuse_contact == "https://porkbun.com/abuse");
        for (const auto& [contact, portal] : std::vector<std::pair<std::string, std::string>>{
                 {"abuse@globaldomaingroup.com", "https://globaldomaingroup.com/report-abuse"},
                 {"ABUSE@KEY-SYSTEMS.NET", "https://abuse.cleandns.space/keysystems"},
                 {"abusecomplaints@markmonitor.com", "https://corp.markmonitor.com/domain/ui/abuse-report"}}) {
            auto reg = pb_reg;
            reg.whodis = WhodisResult{};
            reg.whodis->ok = true;
            reg.whodis->abuse_emails = {contact};
            reg.fallback_contact.clear();
            reg.contact_mx = {};
            const auto evaluated = engine.evaluateCandidate(in_pb, reg);
            CHECK(evaluated.eligible);
            CHECK(!evaluated.auto_send_allowed);
            CHECK(evaluated.record.contact_kind == ContactKind::WebformDossier);
            CHECK(evaluated.record.abuse_contact == portal);
            auto* op = engine.findVerifiedOperator(portal, {}, 0U);
            CHECK(op && op->webform_only && !op->report_guidance.empty());
        }
        CHECK(engine.canonicalAbuseEmail("Abuse@messaging.microsoft.com") == "cert@microsoft.com");
        CHECK(engine.canonicalAbuseEmail("abuse@microsoft.com") == "cert@microsoft.com");
        CHECK(engine.canonicalAbuseEmail("junk@office365.microsoft.com") == "junk@office365.microsoft.com");
        CHECK(engine.canonicalAbuseEmail("abuse@outlook.com") == "abuse@outlook.com");
        CHECK(engine.canonicalAbuseEmail("abuse@messaging.microsoft.com.example") ==
              "abuse@messaging.microsoft.com.example");
        ++g_cases_passed;
    }
}

} // namespace

int main() {
    spamsheriff::core::initProcessRuntime();

    spamsheriff::core::PslLookup psl;
    const auto psl_path = spamsheriff::core::resolveAssetPath("public_suffix_list.dat");
    CHECK(psl_path.has_value());
    if (psl_path.has_value()) {
        std::string err;
        CHECK(psl.loadFromFile(*psl_path, &err));
    }

    testReceivedChainAndCalibration(psl);
    testDkimAndArcCrypto(psl);
    testSpfAndDmarcAsync(psl);
    testTargetPolicyTenGates(psl);

    std::cout << "test_forensics_corpus: cases=" << g_cases_passed
              << " failures=" << g_failures << "\n";
    CHECK(g_cases_passed >= 40);
    return (g_failures == 0) ? 0 : 1;
}
