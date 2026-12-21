#include "forensics/dkim_arc.h"

#include "core/sanitize.h"

#include <openssl/evp.h>
#include <openssl/x509.h>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace spamsheriff::forensics {

namespace {

bool isWsp(char c) noexcept {
    return c == ' ' || c == '\t';
}

bool isFwsChar(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

std::string_view trimFws(std::string_view s) noexcept {
    while (!s.empty() && isFwsChar(s.front())) {
        s.remove_prefix(1);
    }
    while (!s.empty() && isFwsChar(s.back())) {
        s.remove_suffix(1);
    }
    return s;
}

std::string stripAllFws(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (!isFwsChar(c)) {
            out.push_back(c);
        }
    }
    return out;
}

void pushUnique(std::vector<std::string>& vec, std::string value) {
    if (value.empty()) {
        return;
    }
    if (std::find(vec.begin(), vec.end(), value) == vec.end()) {
        vec.push_back(std::move(value));
    }
}

bool domainMatchesSuffix(std::string_view domain_lower, std::string_view suffix_lower) noexcept {
    if (domain_lower.empty() || suffix_lower.empty()) {
        return false;
    }
    if (!domain_lower.empty() && domain_lower.back() == '.') {
        domain_lower.remove_suffix(1);
    }
    if (!suffix_lower.empty() && suffix_lower.back() == '.') {
        suffix_lower.remove_suffix(1);
    }
    if (domain_lower == suffix_lower) {
        return true;
    }
    if (domain_lower.size() > suffix_lower.size()) {
        const std::size_t diff = domain_lower.size() - suffix_lower.size();
        if (domain_lower[diff - 1U] == '.' && domain_lower.substr(diff) == suffix_lower) {
            return true;
        }
    }
    return false;
}

// Locates the raw body substring immediately after the first blank line in raw_bytes.
std::string_view extractRawBody(std::string_view raw_bytes) noexcept {
    std::size_t pos = 0;
    while (pos < raw_bytes.size()) {
        if (raw_bytes[pos] == '\n') {
            return raw_bytes.substr(pos + 1U);
        }
        if (raw_bytes[pos] == '\r' && pos + 1U < raw_bytes.size() && raw_bytes[pos + 1U] == '\n') {
            return raw_bytes.substr(pos + 2U);
        }
        const std::size_t nl = raw_bytes.find('\n', pos);
        if (nl == std::string_view::npos) {
            return {};
        }
        pos = nl + 1U;
    }
    return {};
}

// Parses RFC 6376 §3.2 semicolon-delimited tag=value list. Rejects duplicate tags.
struct ParsedTags {
    bool ok = true;
    std::string error;
    std::unordered_map<std::string, std::string> tags;
};

ParsedTags parseTagList(std::string_view input) {
    ParsedTags out;
    std::size_t pos = 0;
    while (pos < input.size()) {
        const std::size_t semi = input.find(';', pos);
        const std::string_view item = (semi == std::string_view::npos)
            ? input.substr(pos)
            : input.substr(pos, semi - pos);
        const std::string_view trimmed = trimFws(item);
        if (!trimmed.empty()) {
            const std::size_t eq = trimmed.find('=');
            if (eq == std::string_view::npos || eq == 0U) {
                out.ok = false;
                out.error = "malformed_tag_syntax";
                return out;
            }
            const std::string key = std::string(trimFws(trimmed.substr(0, eq)));
            const std::string val = std::string(trimFws(trimmed.substr(eq + 1U)));
            if (key.empty()) {
                out.ok = false;
                out.error = "empty_tag_name";
                return out;
            }
            if (out.tags.find(key) != out.tags.end()) {
                out.ok = false;
                out.error = "duplicate_tag_" + key;
                return out;
            }
            out.tags.emplace(key, val);
        }
        if (semi == std::string_view::npos) {
            break;
        }
        pos = semi + 1U;
    }
    return out;
}

std::optional<int64_t> parseNonNegativeInt64(std::string_view s) noexcept {
    s = trimFws(s);
    if (s.empty()) {
        return std::nullopt;
    }
    int64_t val = 0;
    const auto res = std::from_chars(s.data(), s.data() + s.size(), val);
    if (res.ec != std::errc{} || res.ptr != s.data() + s.size() || val < 0) {
        return std::nullopt;
    }
    return val;
}

// Removes the value of the "b=" tag from a raw DKIM-Signature / ARC-Message-Signature / ARC-Seal
// header while preserving everything else verbatim (RFC 6376 §3.7).
std::string stripBTagValueFromRawHeader(std::string_view raw_header) {
    const std::size_t colon = raw_header.find(':');
    if (colon == std::string_view::npos) {
        return std::string(raw_header);
    }

    std::size_t pos = colon + 1U;
    while (pos < raw_header.size()) {
        const std::size_t semi = raw_header.find(';', pos);
        const std::size_t seg_end = (semi == std::string_view::npos) ? raw_header.size() : semi;
        const std::string_view seg = raw_header.substr(pos, seg_end - pos);

        const std::size_t eq = seg.find('=');
        if (eq != std::string_view::npos) {
            const std::string_view name = trimFws(seg.substr(0, eq));
            if (name == "b") {
                const std::size_t val_start = pos + eq + 1U;
                std::string result;
                result.reserve(raw_header.size());
                result.append(raw_header.data(), val_start);
                if (semi != std::string_view::npos) {
                    result.append(raw_header.data() + semi, raw_header.size() - semi);
                }
                return result;
            }
        }
        if (semi == std::string_view::npos) {
            break;
        }
        pos = semi + 1U;
    }
    return std::string(raw_header);
}

enum class CanonMode {
    Simple,
    Relaxed,
};

bool parseCanonSpec(std::string_view c_val, CanonMode& hdr_mode, CanonMode& body_mode) {
    hdr_mode = CanonMode::Simple;
    body_mode = CanonMode::Simple;
    if (c_val.empty()) {
        return true;
    }
    const std::string low = core::toLowerAscii(stripAllFws(c_val));
    const std::size_t slash = low.find('/');
    const std::string_view h_part = (slash == std::string::npos) ? std::string_view(low) : std::string_view(low).substr(0, slash);
    const std::string_view b_part = (slash == std::string::npos) ? std::string_view("simple") : std::string_view(low).substr(slash + 1U);

    if (h_part == "simple") {
        hdr_mode = CanonMode::Simple;
    } else if (h_part == "relaxed") {
        hdr_mode = CanonMode::Relaxed;
    } else {
        return false;
    }

    if (b_part == "simple") {
        body_mode = CanonMode::Simple;
    } else if (b_part == "relaxed") {
        body_mode = CanonMode::Relaxed;
    } else {
        return false;
    }
    return true;
}

std::vector<std::string> parseSignedHeaderList(std::string_view h_val) {
    std::vector<std::string> out;
    std::size_t pos = 0;
    while (pos <= h_val.size()) {
        const std::size_t colon = h_val.find(':', pos);
        const std::string_view tok = (colon == std::string_view::npos)
            ? h_val.substr(pos)
            : h_val.substr(pos, colon - pos);
        const std::string name = core::toLowerAscii(trimFws(tok));
        if (!name.empty()) {
            out.push_back(name);
        }
        if (colon == std::string_view::npos) {
            break;
        }
        pos = colon + 1U;
    }
    return out;
}

// Selects signed headers bottom-up per RFC 6376 §5.4.2 and builds the canonical header signing input.
std::string buildSignedHeadersInput(
    std::string_view raw_bytes,
    const std::vector<core::HeaderSpan>& headers,
    const std::vector<std::string>& h_list,
    CanonMode hdr_mode,
    std::string_view raw_sig_header_b_stripped) {
    // Track next candidate index (from bottom up) for each lowercase header name
    std::unordered_map<std::string, std::vector<std::size_t>> indices_by_name;
    for (std::size_t i = 0; i < headers.size(); ++i) {
        indices_by_name[headers[i].name_lower].push_back(i);
    }

    std::string out;
    out.reserve(2048U);

    for (const auto& hname : h_list) {
        auto it = indices_by_name.find(hname);
        if (it == indices_by_name.end() || it->second.empty()) {
            continue; // Oversigned header: contributes 0 bytes per RFC 6376 §5.4.2
        }
        // Pop from back -> bottom-up duplicate selection!
        const std::size_t hdr_idx = it->second.back();
        it->second.pop_back();

        const auto& hs = headers[hdr_idx];
        if (hs.raw_span.offset + hs.raw_span.length > raw_bytes.size()) {
            continue;
        }
        const std::string_view raw_hdr = raw_bytes.substr(hs.raw_span.offset, hs.raw_span.length);
        if (hdr_mode == CanonMode::Relaxed) {
            out.append(canonicalizeHeaderRelaxed(raw_hdr, true));
        } else {
            out.append(canonicalizeHeaderSimple(raw_hdr, true));
        }
    }

    // Append signature header itself with b= stripped and NO trailing CRLF
    if (hdr_mode == CanonMode::Relaxed) {
        out.append(canonicalizeHeaderRelaxed(raw_sig_header_b_stripped, false));
    } else {
        out.append(canonicalizeHeaderSimple(raw_sig_header_b_stripped, false));
    }
    return out;
}

bool isCanaryDkimTarget(
    std::string_view selector,
    std::string_view domain,
    const core::IPslLookup* psl,
    const std::vector<std::string>& user_identities) {
    if (core::detectCanarySubdomain(selector, user_identities).is_canary) {
        return true;
    }
    if (psl != nullptr) {
        if (core::detectCanaryDomain(domain, *psl, user_identities).is_canary) {
            return true;
        }
    } else {
        // Without PSL, check subdomain labels above the last 2 labels
        const std::size_t last_dot = domain.rfind('.');
        if (last_dot != std::string_view::npos && last_dot > 0U) {
            const std::size_t prev_dot = domain.rfind('.', last_dot - 1U);
            if (prev_dot != std::string_view::npos && prev_dot > 0U) {
                if (core::detectCanarySubdomain(domain.substr(0, prev_dot), user_identities).is_canary) {
                    return true;
                }
            }
        }
    }
    return false;
}

struct ParsedDkimKeyRecord {
    bool found = false;
    bool syntax_ok = false;
    bool revoked = false;
    bool is_test_key = false;
    std::string key_type = "rsa"; // RFC 6376 default
    std::vector<uint8_t> pubkey_bytes;
    std::string error;
};

ParsedDkimKeyRecord parseDkimTxtResponse(const core::DnsResponse& resp) {
    ParsedDkimKeyRecord out;
    if (resp.status == core::DnsStatus::Timeout || resp.status == core::DnsStatus::ServFail) {
        out.error = "dns_temperror";
        return out;
    }
    if (resp.status != core::DnsStatus::Ok || resp.records.empty()) {
        out.error = "dns_key_not_found";
        return out;
    }

    // Look for TXT records (a DKIM TXT record either starts with v=DKIM1 or contains p=)
    for (const auto& rec : resp.records) {
        if (rec.type != core::DnsRecordType::TXT) {
            continue;
        }
        const auto parsed = parseTagList(rec.value);
        if (!parsed.ok) {
            continue;
        }
        const auto v_it = parsed.tags.find("v");
        if (v_it != parsed.tags.end() && v_it->second != "DKIM1") {
            continue;
        }
        const auto p_it = parsed.tags.find("p");
        if (p_it == parsed.tags.end()) {
            continue;
        }

        out.found = true;
        const std::string p_clean = stripAllFws(p_it->second);
        if (p_clean.empty()) {
            out.revoked = true;
            out.error = "revoked_empty_key";
            return out;
        }

        if (const auto k_it = parsed.tags.find("k"); k_it != parsed.tags.end() && !k_it->second.empty()) {
            out.key_type = core::toLowerAscii(stripAllFws(k_it->second));
        }

        if (const auto t_it = parsed.tags.find("t"); t_it != parsed.tags.end()) {
            const std::string flags = core::toLowerAscii(stripAllFws(t_it->second));
            std::size_t fpos = 0;
            while (fpos <= flags.size()) {
                const std::size_t col = flags.find(':', fpos);
                const std::string_view fl = (col == std::string::npos)
                    ? std::string_view(flags).substr(fpos)
                    : std::string_view(flags).substr(fpos, col - fpos);
                if (fl == "y") {
                    out.is_test_key = true;
                }
                if (col == std::string::npos) {
                    break;
                }
                fpos = col + 1U;
            }
        }

        auto decoded = core::base64Decode(p_clean);
        if (!decoded.has_value() || decoded->empty()) {
            out.error = "invalid_key_base64";
            return out;
        }
        out.pubkey_bytes = std::move(*decoded);
        out.syntax_ok = true;
        return out;
    }

    out.error = "no_dkim_key_record";
    return out;
}

struct EvpVerifyOutcome {
    core::AuthVerdict verdict = core::AuthVerdict::Fail;
    bool weak_algorithm = false;
    std::string detail;
};

struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept {
        if (p != nullptr) {
            EVP_PKEY_free(p);
        }
    }
};
using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;

struct EvpMdCtxDeleter {
    void operator()(EVP_MD_CTX* c) const noexcept {
        if (c != nullptr) {
            EVP_MD_CTX_free(c);
        }
    }
};
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;

// Verifies RSA-SHA256 (1024..4096 bits) or Ed25519-SHA256 (RFC 8463) using OpenSSL EVP APIs.
EvpVerifyOutcome verifySignatureEvp(
    std::string_view algorithm_lower,
    const ParsedDkimKeyRecord& key_rec,
    std::string_view sig_b64,
    std::string_view canonical_input) {
    EvpVerifyOutcome out;

    if (algorithm_lower == "rsa-sha1") {
        out.verdict = core::AuthVerdict::Fail;
        out.weak_algorithm = true;
        out.detail = "weak_algorithm_rsa_sha1";
        return out;
    }

    if (algorithm_lower != "rsa-sha256" && algorithm_lower != "ed25519-sha256") {
        out.verdict = core::AuthVerdict::Fail;
        out.detail = "unsupported_algorithm";
        return out;
    }

    auto sig_bytes = core::base64Decode(stripAllFws(sig_b64));
    if (!sig_bytes.has_value() || sig_bytes->empty()) {
        out.verdict = core::AuthVerdict::Fail;
        out.detail = "invalid_signature_base64";
        return out;
    }

    if (algorithm_lower == "rsa-sha256") {
        if (key_rec.key_type != "rsa") {
            out.verdict = core::AuthVerdict::Fail;
            out.detail = "key_type_mismatch";
            return out;
        }
        const unsigned char* ptr = key_rec.pubkey_bytes.data();
        EvpPkeyPtr pkey(d2i_PUBKEY(nullptr, &ptr, static_cast<long>(key_rec.pubkey_bytes.size())));
        if (!pkey) {
            out.verdict = core::AuthVerdict::Fail;
            out.detail = "invalid_rsa_spki_key";
            return out;
        }
        if (EVP_PKEY_get_base_id(pkey.get()) != EVP_PKEY_RSA) {
            out.verdict = core::AuthVerdict::Fail;
            out.detail = "non_rsa_public_key";
            return out;
        }
        const int bits = EVP_PKEY_get_bits(pkey.get());
        if (bits < kMinRsaKeyBits) {
            out.verdict = core::AuthVerdict::Fail;
            out.weak_algorithm = true;
            out.detail = "rsa_key_too_small";
            return out;
        }
        if (bits > kMaxRsaKeyBits) {
            out.verdict = core::AuthVerdict::Fail;
            out.detail = "rsa_key_exceeds_4096_bits";
            return out;
        }

        EvpMdCtxPtr ctx(EVP_MD_CTX_new());
        if (!ctx) {
            out.verdict = core::AuthVerdict::TempError;
            out.detail = "evp_ctx_alloc_failed";
            return out;
        }
        if (EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr, pkey.get()) != 1) {
            out.verdict = core::AuthVerdict::Fail;
            out.detail = "evp_verify_init_failed";
            return out;
        }
        const int rc = EVP_DigestVerify(
            ctx.get(),
            sig_bytes->data(),
            sig_bytes->size(),
            reinterpret_cast<const unsigned char*>(canonical_input.data()),
            canonical_input.size());
        if (rc == 1) {
            out.verdict = core::AuthVerdict::Pass;
            out.detail = "ok";
        } else {
            out.verdict = core::AuthVerdict::Fail;
            out.detail = "rsa_signature_verification_failed";
        }
        return out;
    }

    // algorithm_lower == "ed25519-sha256" (RFC 8463 §3.3)
    if (key_rec.key_type != "ed25519") {
        out.verdict = core::AuthVerdict::Fail;
        out.detail = "key_type_mismatch";
        return out;
    }

    EvpPkeyPtr pkey;
    if (key_rec.pubkey_bytes.size() == 32U) {
        pkey.reset(EVP_PKEY_new_raw_public_key(
            EVP_PKEY_ED25519,
            nullptr,
            key_rec.pubkey_bytes.data(),
            key_rec.pubkey_bytes.size()));
    } else {
        const unsigned char* ptr = key_rec.pubkey_bytes.data();
        pkey.reset(d2i_PUBKEY(nullptr, &ptr, static_cast<long>(key_rec.pubkey_bytes.size())));
    }
    if (!pkey || EVP_PKEY_get_base_id(pkey.get()) != EVP_PKEY_ED25519) {
        out.verdict = core::AuthVerdict::Fail;
        out.detail = "invalid_ed25519_public_key";
        return out;
    }

    // RFC 8463 §3.3: Ed25519 signs the 32-byte SHA-256 hash of the canonicalized header input.
    const auto header_sha256 = core::sha256Bytes(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(canonical_input.data()), canonical_input.size()));

    EvpMdCtxPtr ctx(EVP_MD_CTX_new());
    if (!ctx) {
        out.verdict = core::AuthVerdict::TempError;
        out.detail = "evp_ctx_alloc_failed";
        return out;
    }
    if (EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
        out.verdict = core::AuthVerdict::Fail;
        out.detail = "evp_ed25519_init_failed";
        return out;
    }
    const int rc = EVP_DigestVerify(
        ctx.get(),
        sig_bytes->data(),
        sig_bytes->size(),
        header_sha256.data(),
        header_sha256.size());
    if (rc == 1) {
        out.verdict = core::AuthVerdict::Pass;
        out.detail = "ok";
    } else {
        out.verdict = core::AuthVerdict::Fail;
        out.detail = "ed25519_signature_verification_failed";
    }
    return out;
}

bool isTrustedForwarderDomain(
    std::string_view seal_domain,
    const std::vector<core::MailhostRecord>& mailhosts) {
    if (seal_domain.empty()) {
        return false;
    }
    const std::string dom_low = core::toLowerAscii(seal_domain);
    for (const auto& mh : mailhosts) {
        if (mh.kind != core::MailhostKind::TrustedForwarder) {
            continue;
        }
        for (const auto& td : mh.trusted_domains) {
            if (domainMatchesSuffix(dom_low, core::toLowerAscii(td))) {
                return true;
            }
        }
    }
    return false;
}

} // namespace

std::string canonicalizeBodySimple(std::string_view raw_body) {
    // Split lines normalizing bare LF to CRLF; strip trailing empty lines.
    // RFC 6376 §3.4.3: an empty body (or only empty lines) canonicalizes to "\r\n".
    std::vector<std::string_view> lines;
    std::size_t pos = 0;
    while (pos < raw_body.size()) {
        const std::size_t nl = raw_body.find('\n', pos);
        if (nl == std::string_view::npos) {
            std::string_view line = raw_body.substr(pos);
            if (!line.empty() && line.back() == '\r') {
                line.remove_suffix(1);
            }
            lines.push_back(line);
            break;
        }
        std::size_t line_end = nl;
        if (line_end > pos && raw_body[line_end - 1U] == '\r') {
            --line_end;
        }
        lines.push_back(raw_body.substr(pos, line_end - pos));
        pos = nl + 1U;
    }

    while (!lines.empty() && lines.back().empty()) {
        lines.pop_back();
    }
    if (lines.empty()) {
        return "\r\n";
    }

    std::string out;
    out.reserve(raw_body.size() + 2U);
    for (const auto& line : lines) {
        out.append(line.data(), line.size());
        out.append("\r\n");
    }
    return out;
}

std::string canonicalizeBodyRelaxed(std::string_view raw_body) {
    // RFC 6376 §3.4.4: reduce internal WSP sequences to single SP, strip trailing WSP per line,
    // ignore trailing empty lines. An empty body (or whitespace/empty lines only) canonicalizes to "".
    std::vector<std::string> lines;
    std::size_t pos = 0;
    while (pos < raw_body.size()) {
        const std::size_t nl = raw_body.find('\n', pos);
        std::string_view raw_line;
        if (nl == std::string_view::npos) {
            raw_line = raw_body.substr(pos);
            if (!raw_line.empty() && raw_line.back() == '\r') {
                raw_line.remove_suffix(1);
            }
            pos = raw_body.size();
        } else {
            std::size_t line_end = nl;
            if (line_end > pos && raw_body[line_end - 1U] == '\r') {
                --line_end;
            }
            raw_line = raw_body.substr(pos, line_end - pos);
            pos = nl + 1U;
        }

        // Trim trailing WSP
        while (!raw_line.empty() && isWsp(raw_line.back())) {
            raw_line.remove_suffix(1);
        }

        std::string canon_line;
        canon_line.reserve(raw_line.size());
        bool prev_wsp = false;
        for (char c : raw_line) {
            if (isWsp(c)) {
                if (!prev_wsp) {
                    canon_line.push_back(' ');
                    prev_wsp = true;
                }
            } else {
                canon_line.push_back(c);
                prev_wsp = false;
            }
        }
        lines.push_back(std::move(canon_line));
    }

    while (!lines.empty() && lines.back().empty()) {
        lines.pop_back();
    }
    if (lines.empty()) {
        return {};
    }

    std::string out;
    out.reserve(raw_body.size() + 2U);
    for (const auto& line : lines) {
        out.append(line);
        out.append("\r\n");
    }
    return out;
}

std::string canonicalizeHeaderSimple(std::string_view raw_header, bool append_crlf) {
    // Strip trailing CRLF or LF so caller controls final terminator cleanly.
    while (!raw_header.empty() && (raw_header.back() == '\n' || raw_header.back() == '\r')) {
        raw_header.remove_suffix(1);
    }
    std::string out(raw_header);
    if (append_crlf) {
        out.append("\r\n");
    }
    return out;
}

std::string canonicalizeHeaderRelaxed(std::string_view raw_header, bool append_crlf) {
    // Strip trailing CRLF or LF
    while (!raw_header.empty() && (raw_header.back() == '\n' || raw_header.back() == '\r')) {
        raw_header.remove_suffix(1);
    }
    const std::size_t colon = raw_header.find(':');
    if (colon == std::string_view::npos) {
        std::string out = core::toLowerAscii(raw_header);
        if (append_crlf) {
            out.append("\r\n");
        }
        return out;
    }

    // Lowercase header name, stripping WSP before ':'
    std::string_view name = raw_header.substr(0, colon);
    while (!name.empty() && isWsp(name.back())) {
        name.remove_suffix(1);
    }
    std::string out = core::toLowerAscii(name);
    out.push_back(':');

    // Unfold CRLF/LF + WSP and collapse all WSP runs to a single SP, trimming leading/trailing WSP
    const std::string_view val = raw_header.substr(colon + 1U);
    std::string collapsed;
    collapsed.reserve(val.size());
    bool in_wsp = false;
    bool seen_non_wsp = false;

    for (std::size_t i = 0; i < val.size(); ++i) {
        const char c = val[i];
        if (c == '\r' || c == '\n') {
            continue; // Unfold CRLF/LF
        }
        if (isWsp(c)) {
            if (seen_non_wsp) {
                in_wsp = true;
            }
        } else {
            if (in_wsp) {
                collapsed.push_back(' ');
                in_wsp = false;
            }
            collapsed.push_back(c);
            seen_non_wsp = true;
        }
    }

    out.append(collapsed);
    if (append_crlf) {
        out.append("\r\n");
    }
    return out;
}

PrehashedAuthData prehashDkimAndArc(
    std::string_view raw_bytes,
    const core::ParsedMessage& msg,
    core::OpSecMode opsec_mode,
    const core::IPslLookup* psl,
    const std::vector<std::string>& user_identities) {
    PrehashedAuthData out;

    const std::string_view raw_body = extractRawBody(raw_bytes);
    // Lazily cache simple & relaxed canonical bodies so multiple DKIM/ARC sigs share work
    std::optional<std::string> cached_simple_body;
    std::optional<std::string> cached_relaxed_body;

    auto getCanonBody = [&](CanonMode mode) -> const std::string& {
        if (mode == CanonMode::Relaxed) {
            if (!cached_relaxed_body.has_value()) {
                cached_relaxed_body = canonicalizeBodyRelaxed(raw_body);
            }
            return *cached_relaxed_body;
        }
        if (!cached_simple_body.has_value()) {
            cached_simple_body = canonicalizeBodySimple(raw_body);
        }
        return *cached_simple_body;
    };

    std::unordered_set<std::string> queued_qnames;
    auto maybeEnqueueKeyQuery = [&](const std::string& selector, const std::string& domain) -> std::string {
        const std::string sel_low = core::toLowerAscii(selector);
        const std::string dom_low = core::toLowerAscii(domain);
        const std::string qname = sel_low + "._domainkey." + dom_low;
        if (queued_qnames.insert(qname).second) {
            out.dns_queries.push_back(DkimKeyQuery{sel_low, dom_low, qname});
        }
        return qname;
    };

    // --- 1. Pre-hash DKIM-Signature headers (capped at kMaxDkimSignaturesPerMessage = 5) ---
    for (const auto& hs : msg.headers) {
        if (hs.name_lower != "dkim-signature") {
            continue;
        }
        if (out.dkim_sigs.size() >= kMaxDkimSignaturesPerMessage) {
            pushUnique(out.warnings, "dkim_signature_cap_exceeded");
            break;
        }
        if (hs.raw_span.offset + hs.raw_span.length > raw_bytes.size() ||
            hs.value_span.offset + hs.value_span.length > raw_bytes.size()) {
            continue;
        }

        const std::string_view raw_hdr = raw_bytes.substr(hs.raw_span.offset, hs.raw_span.length);
        const std::string_view raw_val = raw_bytes.substr(hs.value_span.offset, hs.value_span.length);

        PrehashedDkimSig ps;
        const auto parsed = parseTagList(raw_val);
        if (!parsed.ok) {
            ps.syntax_error = true;
            ps.syntax_error_detail = parsed.error;
            out.dkim_sigs.push_back(std::move(ps));
            continue;
        }

        auto getTag = [&](const std::string& k) -> std::string {
            const auto it = parsed.tags.find(k);
            return (it == parsed.tags.end()) ? std::string{} : it->second;
        };

        const std::string v_tag = stripAllFws(getTag("v"));
        ps.info.algorithm_a = core::toLowerAscii(stripAllFws(getTag("a")));
        ps.info.domain_d = core::toLowerAscii(stripAllFws(getTag("d")));
        ps.info.selector_s = core::toLowerAscii(stripAllFws(getTag("s")));
        ps.info.canonicalization_c = core::toLowerAscii(stripAllFws(getTag("c")));
        if (ps.info.canonicalization_c.empty()) {
            ps.info.canonicalization_c = "simple/simple";
        }
        ps.info.body_hash_b64 = stripAllFws(getTag("bh"));
        ps.info.signature_b64 = stripAllFws(getTag("b"));
        ps.info.signed_headers_h = parseSignedHeaderList(getTag("h"));

        if (v_tag != "1" || ps.info.algorithm_a.empty() || ps.info.domain_d.empty() ||
            ps.info.selector_s.empty() || ps.info.body_hash_b64.empty() ||
            ps.info.signature_b64.empty() || ps.info.signed_headers_h.empty()) {
            ps.syntax_error = true;
            ps.syntax_error_detail = "missing_required_dkim_tags";
            out.dkim_sigs.push_back(std::move(ps));
            continue;
        }

        if (const std::string t_str = getTag("t"); !t_str.empty()) {
            if (auto tv = parseNonNegativeInt64(t_str)) {
                ps.info.timestamp_t = *tv;
            } else {
                ps.syntax_error = true;
                ps.syntax_error_detail = "invalid_t_tag";
                out.dkim_sigs.push_back(std::move(ps));
                continue;
            }
        }
        if (const std::string x_str = getTag("x"); !x_str.empty()) {
            if (auto xv = parseNonNegativeInt64(x_str)) {
                ps.info.expiration_x = *xv;
            } else {
                ps.syntax_error = true;
                ps.syntax_error_detail = "invalid_x_tag";
                out.dkim_sigs.push_back(std::move(ps));
                continue;
            }
        }
        if (const std::string l_str = getTag("l"); !l_str.empty()) {
            if (auto lv = parseNonNegativeInt64(l_str)) {
                ps.info.body_length_l = *lv;
            } else {
                ps.syntax_error = true;
                ps.syntax_error_detail = "invalid_l_tag";
                out.dkim_sigs.push_back(std::move(ps));
                continue;
            }
        }

        // Check "from" in h= (required by RFC 6376 §5.4.1 & DMARC)
        ps.has_from_in_h =
            std::find(ps.info.signed_headers_h.begin(), ps.info.signed_headers_h.end(), "from") !=
            ps.info.signed_headers_h.end();

        CanonMode hdr_mode = CanonMode::Simple;
        CanonMode body_mode = CanonMode::Simple;
        if (!parseCanonSpec(getTag("c"), hdr_mode, body_mode)) {
            ps.syntax_error = true;
            ps.syntax_error_detail = "invalid_canonicalization";
            out.dkim_sigs.push_back(std::move(ps));
            continue;
        }

        // Check weak algorithm early (no need to emit DNS query for rsa-sha1)
        if (ps.info.algorithm_a == "rsa-sha1") {
            ps.info.weak_algorithm = true;
            out.dkim_sigs.push_back(std::move(ps));
            continue;
        }

        // Compute canonical body hash and enforce l= check
        const std::string& canon_body = getCanonBody(body_mode);
        std::string_view hashed_body(canon_body);
        if (ps.info.body_length_l >= 0) {
            const std::size_t l_val = static_cast<std::size_t>(ps.info.body_length_l);
            if (l_val > canon_body.size()) {
                ps.syntax_error = true;
                ps.syntax_error_detail = "l_exceeds_canonical_body";
                out.dkim_sigs.push_back(std::move(ps));
                continue;
            }
            if (l_val < canon_body.size()) {
                ps.info.body_length_tampered = true;
                hashed_body = hashed_body.substr(0, l_val);
            }
        }

        const auto computed_bh = core::sha256Bytes(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(hashed_body.data()), hashed_body.size()));
        const auto declared_bh = core::base64Decode(ps.info.body_hash_b64);
        ps.body_hash_matched =
            declared_bh.has_value() && declared_bh->size() == computed_bh.size() &&
            std::equal(declared_bh->begin(), declared_bh->end(), computed_bh.begin());

        // Compute canonicalized header signing input
        const std::string stripped_sig_hdr = stripBTagValueFromRawHeader(raw_hdr);
        ps.canonical_header_input = buildSignedHeadersInput(
            raw_bytes, msg.headers, ps.info.signed_headers_h, hdr_mode, stripped_sig_hdr);

        // Passive mode canary suppression on selector or d= subdomain
        if (opsec_mode == core::OpSecMode::Passive &&
            isCanaryDkimTarget(ps.info.selector_s, ps.info.domain_d, psl, user_identities)) {
            ps.skipped_canary_risk = true;
            out.dkim_sigs.push_back(std::move(ps));
            continue;
        }

        // Emit DNS query only if body hash matched and algorithm is supported
        if (ps.body_hash_matched &&
            (ps.info.algorithm_a == "rsa-sha256" || ps.info.algorithm_a == "ed25519-sha256")) {
            ps.qname = maybeEnqueueKeyQuery(ps.info.selector_s, ps.info.domain_d);
        } else {
            ps.qname = ps.info.selector_s + "._domainkey." + ps.info.domain_d;
        }

        out.dkim_sigs.push_back(std::move(ps));
    }

    // --- 2. Pre-hash RFC 8617 §5 ARC sets (AAR, AMS, AS) ---
    struct RawArcHeader {
        const core::HeaderSpan* hs = nullptr;
        std::string_view raw_hdr;
        std::string_view raw_val;
    };

    std::map<uint32_t, std::vector<RawArcHeader>> aar_by_i;
    std::map<uint32_t, std::vector<RawArcHeader>> ams_by_i;
    std::map<uint32_t, std::vector<RawArcHeader>> as_by_i;
    bool arc_parse_error = false;
    std::string arc_error_detail;

    auto extractArcInstance = [&](std::string_view raw_val, uint32_t& out_i) -> bool {
        // AAR format starts with "i=N; authserv-id; ..." while AMS/AS are tag=value lists
        const std::size_t semi = raw_val.find(';');
        const std::string_view first = trimFws(
            semi == std::string_view::npos ? raw_val : raw_val.substr(0, semi));
        const std::size_t eq = first.find('=');
        if (eq == std::string_view::npos) {
            // Also scan full tag list in case i= is not first (valid for AMS/AS)
            const auto tags = parseTagList(raw_val);
            if (!tags.ok) {
                return false;
            }
            const auto it = tags.tags.find("i");
            if (it == tags.tags.end()) {
                return false;
            }
            auto iv = parseNonNegativeInt64(it->second);
            if (!iv.has_value() || *iv <= 0 || *iv > static_cast<int64_t>(kMaxArcInstances)) {
                return false;
            }
            out_i = static_cast<uint32_t>(*iv);
            return true;
        }
        const std::string_view k = trimFws(first.substr(0, eq));
        if (k == "i") {
            auto iv = parseNonNegativeInt64(first.substr(eq + 1U));
            if (!iv.has_value() || *iv <= 0 || *iv > static_cast<int64_t>(kMaxArcInstances)) {
                return false;
            }
            out_i = static_cast<uint32_t>(*iv);
            return true;
        }
        // Fallback: scan tag list (for AMS/AS where i= may appear after a= or s=)
        const auto tags = parseTagList(raw_val);
        if (!tags.ok) {
            return false;
        }
        const auto it = tags.tags.find("i");
        if (it == tags.tags.end()) {
            return false;
        }
        auto iv = parseNonNegativeInt64(it->second);
        if (!iv.has_value() || *iv <= 0 || *iv > static_cast<int64_t>(kMaxArcInstances)) {
            return false;
        }
        out_i = static_cast<uint32_t>(*iv);
        return true;
    };

    for (const auto& hs : msg.headers) {
        if (hs.name_lower != "arc-authentication-results" &&
            hs.name_lower != "arc-message-signature" &&
            hs.name_lower != "arc-seal") {
            continue;
        }
        out.arc_present = true;
        if (hs.raw_span.offset + hs.raw_span.length > raw_bytes.size() ||
            hs.value_span.offset + hs.value_span.length > raw_bytes.size()) {
            arc_parse_error = true;
            arc_error_detail = "arc_span_out_of_bounds";
            continue;
        }
        const std::string_view raw_hdr = raw_bytes.substr(hs.raw_span.offset, hs.raw_span.length);
        const std::string_view raw_val = raw_bytes.substr(hs.value_span.offset, hs.value_span.length);

        uint32_t inst = 0;
        if (!extractArcInstance(raw_val, inst)) {
            arc_parse_error = true;
            arc_error_detail = "arc_invalid_or_out_of_range_instance";
            continue;
        }

        RawArcHeader rah{&hs, raw_hdr, raw_val};
        if (hs.name_lower == "arc-authentication-results") {
            aar_by_i[inst].push_back(rah);
        } else if (hs.name_lower == "arc-message-signature") {
            ams_by_i[inst].push_back(rah);
        } else {
            as_by_i[inst].push_back(rah);
        }
    }

    if (!out.arc_present) {
        return out;
    }

    if (arc_parse_error) {
        out.arc_structure_valid = false;
        out.arc_structure_error = arc_error_detail;
        return out;
    }

    // Validate exact contiguous 1..N (1 <= N <= 50) with exactly 1 AAR, 1 AMS, 1 AS per instance
    uint32_t max_i = 0;
    for (const auto& [k, _] : aar_by_i) max_i = std::max(max_i, k);
    for (const auto& [k, _] : ams_by_i) max_i = std::max(max_i, k);
    for (const auto& [k, _] : as_by_i) max_i = std::max(max_i, k);

    if (max_i == 0U || max_i > kMaxArcInstances) {
        out.arc_structure_valid = false;
        out.arc_structure_error = "arc_instance_count_out_of_range";
        return out;
    }
    if (aar_by_i.size() != max_i || ams_by_i.size() != max_i || as_by_i.size() != max_i) {
        out.arc_structure_valid = false;
        out.arc_structure_error = "arc_non_contiguous_or_incomplete_sets";
        return out;
    }
    for (uint32_t k = 1U; k <= max_i; ++k) {
        if (aar_by_i[k].size() != 1U || ams_by_i[k].size() != 1U || as_by_i[k].size() != 1U) {
            out.arc_structure_valid = false;
            out.arc_structure_error = "arc_duplicate_or_missing_set_member";
            return out;
        }
    }

    out.arc_structure_valid = true;
    out.arc_sets.reserve(max_i);

    // Pre-canonicalize all AAR, AMS, AS headers (relaxed) for cumulative ARC-Seal signing inputs
    std::vector<std::string> canon_aar_with_crlf(max_i + 1U);
    std::vector<std::string> canon_ams_with_crlf(max_i + 1U);
    std::vector<std::string> canon_as_with_crlf(max_i + 1U);

    for (uint32_t k = 1U; k <= max_i; ++k) {
        canon_aar_with_crlf[k] = canonicalizeHeaderRelaxed(aar_by_i[k][0].raw_hdr, true);
        canon_ams_with_crlf[k] = canonicalizeHeaderRelaxed(ams_by_i[k][0].raw_hdr, true);
        canon_as_with_crlf[k] = canonicalizeHeaderRelaxed(as_by_i[k][0].raw_hdr, true);
    }

    for (uint32_t k = 1U; k <= max_i; ++k) {
        PrehashedArcSet set;
        set.instance_i = k;
        set.aar_value_utf8 = aar_by_i[k][0].hs->value_utf8;
        set.aar_header_index = aar_by_i[k][0].hs->header_index;

        // Parse ARC-Seal (AS)
        const auto as_tags = parseTagList(as_by_i[k][0].raw_val);
        if (!as_tags.ok) {
            set.as_syntax_error = true;
            set.as_syntax_error_detail = as_tags.error;
        } else {
            auto getAs = [&](const std::string& tag) -> std::string {
                const auto it = as_tags.tags.find(tag);
                return (it == as_tags.tags.end()) ? std::string{} : it->second;
            };
            // RFC 8617 §4.1.3 / §5.2: ARC-Seal MUST NOT contain an h= tag!
            if (as_tags.tags.find("h") != as_tags.tags.end()) {
                set.as_has_forbidden_h_tag = true;
                set.as_syntax_error = true;
                set.as_syntax_error_detail = "arc_seal_forbidden_h_tag";
            }
            set.cv = core::toLowerAscii(stripAllFws(getAs("cv")));
            set.as_algorithm_a = core::toLowerAscii(stripAllFws(getAs("a")));
            set.as_domain_d = core::toLowerAscii(stripAllFws(getAs("d")));
            set.as_selector_s = core::toLowerAscii(stripAllFws(getAs("s")));
            set.as_signature_b64 = stripAllFws(getAs("b"));
            if (const std::string t_str = getAs("t"); !t_str.empty()) {
                if (auto tv = parseNonNegativeInt64(t_str)) {
                    set.as_timestamp_t = *tv;
                }
            }

            if (set.cv.empty() || set.as_algorithm_a.empty() || set.as_domain_d.empty() ||
                set.as_selector_s.empty() || set.as_signature_b64.empty()) {
                set.as_syntax_error = true;
                if (set.as_syntax_error_detail.empty()) {
                    set.as_syntax_error_detail = "arc_seal_missing_required_tags";
                }
            }

            // Validate cv= rules: i==1 MUST be cv=none; i>1 MUST be cv=pass (never cv=fail)
            if (!set.as_syntax_error) {
                if (k == 1U && set.cv != "none") {
                    set.as_syntax_error = true;
                    set.as_syntax_error_detail = "arc_i1_cv_must_be_none";
                } else if (k > 1U && set.cv != "pass") {
                    set.as_syntax_error = true;
                    set.as_syntax_error_detail = (set.cv == "fail") ? "arc_cv_fail" : "arc_cv_must_be_pass";
                }
            }

            // Build cumulative ARC-Seal(k) signing input (RFC 8617 §5.1.1):
            // AAR(1), AMS(1), AS(1), ..., AAR(k), AMS(k), AS(k) [b= stripped, no trailing CRLF]
            if (!set.as_syntax_error) {
                std::string seal_input;
                for (uint32_t j = 1U; j <= k; ++j) {
                    seal_input.append(canon_aar_with_crlf[j]);
                    seal_input.append(canon_ams_with_crlf[j]);
                    if (j < k) {
                        seal_input.append(canon_as_with_crlf[j]);
                    } else {
                        const std::string stripped_as = stripBTagValueFromRawHeader(as_by_i[k][0].raw_hdr);
                        seal_input.append(canonicalizeHeaderRelaxed(stripped_as, false));
                    }
                }
                set.as_canonical_seal_input = std::move(seal_input);

                if (opsec_mode == core::OpSecMode::Passive &&
                    isCanaryDkimTarget(set.as_selector_s, set.as_domain_d, psl, user_identities)) {
                    set.as_skipped_canary_risk = true;
                } else if (set.as_algorithm_a == "rsa-sha256" || set.as_algorithm_a == "ed25519-sha256") {
                    set.as_qname = maybeEnqueueKeyQuery(set.as_selector_s, set.as_domain_d);
                } else {
                    set.as_qname = set.as_selector_s + "._domainkey." + set.as_domain_d;
                }
            }
        }

        // Parse ARC-Message-Signature (AMS) — RFC 8617 §5 requires verifying AMS(i=N) body+headers
        const auto ams_tags = parseTagList(ams_by_i[k][0].raw_val);
        if (!ams_tags.ok) {
            set.ams_syntax_error = true;
            set.ams_syntax_error_detail = ams_tags.error;
        } else {
            auto getAms = [&](const std::string& tag) -> std::string {
                const auto it = ams_tags.tags.find(tag);
                return (it == ams_tags.tags.end()) ? std::string{} : it->second;
            };
            set.ams_algorithm_a = core::toLowerAscii(stripAllFws(getAms("a")));
            set.ams_domain_d = core::toLowerAscii(stripAllFws(getAms("d")));
            set.ams_selector_s = core::toLowerAscii(stripAllFws(getAms("s")));
            set.ams_signature_b64 = stripAllFws(getAms("b"));
            set.ams_signed_headers_h = parseSignedHeaderList(getAms("h"));
            const std::string bh_b64 = stripAllFws(getAms("bh"));

            if (const std::string t_str = getAms("t"); !t_str.empty()) {
                if (auto tv = parseNonNegativeInt64(t_str)) {
                    set.ams_timestamp_t = *tv;
                }
            }
            if (const std::string x_str = getAms("x"); !x_str.empty()) {
                if (auto xv = parseNonNegativeInt64(x_str)) {
                    set.ams_expiration_x = *xv;
                }
            }
            if (const std::string l_str = getAms("l"); !l_str.empty()) {
                if (auto lv = parseNonNegativeInt64(l_str)) {
                    set.ams_body_length_l = *lv;
                } else {
                    set.ams_syntax_error = true;
                    set.ams_syntax_error_detail = "ams_invalid_l_tag";
                }
            }

            if (set.ams_algorithm_a.empty() || set.ams_domain_d.empty() ||
                set.ams_selector_s.empty() || set.ams_signature_b64.empty() ||
                bh_b64.empty() || set.ams_signed_headers_h.empty()) {
                set.ams_syntax_error = true;
                if (set.ams_syntax_error_detail.empty()) {
                    set.ams_syntax_error_detail = "ams_missing_required_tags";
                }
            }

            // Only AMS(i=N) is cryptographically verified per RFC 8617 §5.2
            if (k == max_i && !set.ams_syntax_error) {
                CanonMode hdr_mode = CanonMode::Simple;
                CanonMode body_mode = CanonMode::Simple;
                if (!parseCanonSpec(getAms("c"), hdr_mode, body_mode)) {
                    set.ams_syntax_error = true;
                    set.ams_syntax_error_detail = "ams_invalid_canonicalization";
                } else {
                    const std::string& canon_body = getCanonBody(body_mode);
                    std::string_view hashed_body(canon_body);
                    if (set.ams_body_length_l >= 0) {
                        const std::size_t l_val = static_cast<std::size_t>(set.ams_body_length_l);
                        if (l_val > canon_body.size()) {
                            set.ams_syntax_error = true;
                            set.ams_syntax_error_detail = "ams_l_exceeds_body";
                        } else if (l_val < canon_body.size()) {
                            set.ams_body_length_tampered = true;
                            hashed_body = hashed_body.substr(0, l_val);
                        }
                    }

                    if (!set.ams_syntax_error) {
                        const auto computed_bh = core::sha256Bytes(std::span<const uint8_t>(
                            reinterpret_cast<const uint8_t*>(hashed_body.data()), hashed_body.size()));
                        const auto declared_bh = core::base64Decode(bh_b64);
                        set.ams_body_hash_matched =
                            declared_bh.has_value() && declared_bh->size() == computed_bh.size() &&
                            std::equal(declared_bh->begin(), declared_bh->end(), computed_bh.begin());

                        const std::string stripped_ams = stripBTagValueFromRawHeader(ams_by_i[k][0].raw_hdr);
                        set.ams_canonical_header_input = buildSignedHeadersInput(
                            raw_bytes, msg.headers, set.ams_signed_headers_h, hdr_mode, stripped_ams);

                        if (opsec_mode == core::OpSecMode::Passive &&
                            isCanaryDkimTarget(set.ams_selector_s, set.ams_domain_d, psl, user_identities)) {
                            set.ams_skipped_canary_risk = true;
                        } else if (set.ams_body_hash_matched &&
                                   (set.ams_algorithm_a == "rsa-sha256" || set.ams_algorithm_a == "ed25519-sha256")) {
                            set.ams_qname = maybeEnqueueKeyQuery(set.ams_selector_s, set.ams_domain_d);
                        } else {
                            set.ams_qname = set.ams_selector_s + "._domainkey." + set.ams_domain_d;
                        }
                    }
                }
            }
        }

        out.arc_sets.push_back(std::move(set));
    }

    return out;
}

void fetchDkimArcKeysAsync(
    const PrehashedAuthData& prehashed,
    core::OpSecMode opsec_mode,
    core::IDnsResolver& resolver,
    std::function<void(DkimKeyMap)> cb) {
    if (prehashed.dns_queries.empty()) {
        cb(DkimKeyMap{});
        return;
    }

    struct FanoutState {
        std::mutex mu;
        DkimKeyMap keys;
        std::atomic<std::size_t> remaining{0};
        std::function<void(DkimKeyMap)> cb;
    };

    auto state = std::make_shared<FanoutState>();
    state->remaining.store(prehashed.dns_queries.size(), std::memory_order_release);
    state->cb = std::move(cb);

    for (const auto& q : prehashed.dns_queries) {
        std::string qname = q.qname;
        resolver.resolve(
            qname,
            core::DnsRecordType::TXT,
            opsec_mode,
            [state, qname](core::DnsResponse resp) mutable {
                {
                    std::lock_guard<std::mutex> lock(state->mu);
                    state->keys[qname] = std::move(resp);
                }
                if (state->remaining.fetch_sub(1U, std::memory_order_acq_rel) == 1U) {
                    DkimKeyMap final_map;
                    std::function<void(DkimKeyMap)> done_cb;
                    {
                        std::lock_guard<std::mutex> lock(state->mu);
                        final_map = std::move(state->keys);
                        done_cb = std::move(state->cb);
                    }
                    if (done_cb) {
                        done_cb(std::move(final_map));
                    }
                }
            });
    }
}

DkimArcVerifyResult verifyDkimAndArcCrypto(
    const PrehashedAuthData& prehashed,
    const DkimKeyMap& fetched_keys,
    int64_t trusted_arrival_date_utc,
    const std::vector<core::MailhostRecord>& mailhosts) {
    DkimArcVerifyResult out;
    std::set<std::string> union_h_set;

    // --- 1. Verify DKIM signatures ---
    bool any_dkim_pass = false;
    bool any_dkim_temperror = false;
    bool any_dkim_skipped_canary = false;
    bool any_dkim_fail = false;

    for (const auto& ps : prehashed.dkim_sigs) {
        core::DkimSignatureInfo sig = ps.info;

        if (ps.syntax_error) {
            sig.verdict = core::AuthVerdict::PermError;
            sig.detail = ps.syntax_error_detail;
            any_dkim_fail = true;
            out.dkim_sigs.push_back(std::move(sig));
            continue;
        }

        if (sig.weak_algorithm || sig.algorithm_a == "rsa-sha1") {
            sig.weak_algorithm = true;
            sig.verdict = core::AuthVerdict::Fail;
            sig.detail = "weak_algorithm_rsa_sha1";
            any_dkim_fail = true;
            out.dkim_sigs.push_back(std::move(sig));
            continue;
        }

        if (ps.skipped_canary_risk) {
            sig.verdict = core::AuthVerdict::SkippedCanaryRisk;
            sig.detail = "passive_canary_dkim_suppressed";
            any_dkim_skipped_canary = true;
            out.dkim_sigs.push_back(std::move(sig));
            continue;
        }

        // RFC 6376 §5.4.1 & DMARC: 'from' MUST be in h=
        if (!ps.has_from_in_h) {
            sig.verdict = core::AuthVerdict::Fail;
            sig.detail = "missing_from_in_h";
            any_dkim_fail = true;
            out.dkim_sigs.push_back(std::move(sig));
            continue;
        }

        // Check x= expiration strictly against trusted_arrival_date_utc (never wall-clock now())
        if (sig.expiration_x > 0) {
            if (sig.timestamp_t > 0 && sig.expiration_x < sig.timestamp_t) {
                sig.verdict = core::AuthVerdict::Fail;
                sig.detail = "signature_x_before_t";
                any_dkim_fail = true;
                out.dkim_sigs.push_back(std::move(sig));
                continue;
            }
            if (trusted_arrival_date_utc > 0 && sig.expiration_x < trusted_arrival_date_utc) {
                sig.verdict = core::AuthVerdict::Fail;
                sig.detail = "signature_expired_at_arrival";
                any_dkim_fail = true;
                out.dkim_sigs.push_back(std::move(sig));
                continue;
            }
        }

        // Check body hash match
        if (!ps.body_hash_matched) {
            sig.verdict = core::AuthVerdict::Fail;
            sig.detail = "body_hash_mismatch";
            any_dkim_fail = true;
            out.dkim_sigs.push_back(std::move(sig));
            continue;
        }

        // Fetch key from Phase B results
        const auto key_it = fetched_keys.find(ps.qname);
        if (key_it == fetched_keys.end()) {
            sig.verdict = core::AuthVerdict::TempError;
            sig.detail = "key_not_fetched";
            any_dkim_temperror = true;
            out.dkim_sigs.push_back(std::move(sig));
            continue;
        }

        if (key_it->second.status == core::DnsStatus::SkippedCanaryRisk) {
            sig.verdict = core::AuthVerdict::SkippedCanaryRisk;
            sig.detail = "passive_canary_dkim_suppressed";
            any_dkim_skipped_canary = true;
            out.dkim_sigs.push_back(std::move(sig));
            continue;
        }

        const auto key_rec = parseDkimTxtResponse(key_it->second);
        if (!key_rec.found) {
            if (key_rec.error == "dns_temperror") {
                sig.verdict = core::AuthVerdict::TempError;
                any_dkim_temperror = true;
            } else {
                sig.verdict = core::AuthVerdict::PermError;
                any_dkim_fail = true;
            }
            sig.detail = key_rec.error;
            out.dkim_sigs.push_back(std::move(sig));
            continue;
        }

        if (key_rec.revoked) {
            sig.verdict = core::AuthVerdict::Fail;
            sig.detail = "revoked_empty_key";
            any_dkim_fail = true;
            out.dkim_sigs.push_back(std::move(sig));
            continue;
        }

        if (!key_rec.syntax_ok) {
            sig.verdict = core::AuthVerdict::PermError;
            sig.detail = key_rec.error;
            any_dkim_fail = true;
            out.dkim_sigs.push_back(std::move(sig));
            continue;
        }

        sig.is_test_key = key_rec.is_test_key;

        const auto evp_res = verifySignatureEvp(
            sig.algorithm_a, key_rec, sig.signature_b64, ps.canonical_header_input);
        sig.weak_algorithm = sig.weak_algorithm || evp_res.weak_algorithm;

        if (evp_res.verdict != core::AuthVerdict::Pass) {
            sig.verdict = evp_res.verdict;
            sig.detail = evp_res.detail;
            if (evp_res.verdict == core::AuthVerdict::TempError) {
                any_dkim_temperror = true;
            } else {
                any_dkim_fail = true;
            }
            out.dkim_sigs.push_back(std::move(sig));
            continue;
        }

        // Reject t=y test keys from Class B attribution!
        if (sig.is_test_key) {
            sig.verdict = core::AuthVerdict::Neutral;
            sig.detail = "test_key_t_y_rejected_from_class_b";
            any_dkim_fail = true;
            out.dkim_sigs.push_back(std::move(sig));
            continue;
        }

        // Flag l= body length truncation as DKIM_BODY_LENGTH_TAMPERED (rejected from clean Class B pass!)
        if (sig.body_length_tampered) {
            sig.verdict = core::AuthVerdict::Fail;
            sig.detail = "DKIM_BODY_LENGTH_TAMPERED";
            pushUnique(out.anomalies, "DKIM_BODY_LENGTH_TAMPERED");
            any_dkim_fail = true;
            out.dkim_sigs.push_back(std::move(sig));
            continue;
        }

        // Full cryptographic DKIM PASS!
        sig.verdict = core::AuthVerdict::Pass;
        sig.detail = "pass";
        any_dkim_pass = true;
        for (const auto& hname : sig.signed_headers_h) {
            union_h_set.insert(hname);
        }
        out.dkim_sigs.push_back(std::move(sig));
    }

    if (out.dkim_sigs.empty()) {
        out.dkim_verdict = core::AuthVerdict::None;
    } else if (any_dkim_pass) {
        out.dkim_verdict = core::AuthVerdict::Pass;
    } else if (any_dkim_skipped_canary && !any_dkim_fail && !any_dkim_temperror) {
        out.dkim_verdict = core::AuthVerdict::SkippedCanaryRisk;
    } else if (any_dkim_temperror && !any_dkim_fail) {
        out.dkim_verdict = core::AuthVerdict::TempError;
    } else {
        out.dkim_verdict = core::AuthVerdict::Fail;
    }

    // --- 2. Verify full RFC 8617 §5 ARC chain ---
    if (!prehashed.arc_present) {
        out.arc_verdict = core::AuthVerdict::None;
    } else if (!prehashed.arc_structure_valid || prehashed.arc_sets.empty()) {
        out.arc_verdict = core::AuthVerdict::Fail;
        pushUnique(out.anomalies, prehashed.arc_structure_error.empty()
                                      ? std::string("arc_invalid_structure")
                                      : prehashed.arc_structure_error);
    } else {
        bool all_seals_pass = true;
        bool ams_n_pass = false;
        bool any_arc_temperror = false;
        bool any_arc_skipped_canary = false;

        const std::size_t n_sets = prehashed.arc_sets.size();
        for (std::size_t idx = 0; idx < n_sets; ++idx) {
            const auto& set = prehashed.arc_sets[idx];
            core::ArcSetInfo info;
            info.instance_i = set.instance_i;
            info.cv = set.cv;
            info.seal_domain_d = set.as_domain_d;
            info.seal_selector_s = set.as_selector_s;

            if (set.as_has_forbidden_h_tag) {
                info.verdict = core::AuthVerdict::Fail;
                info.detail = "arc_seal_forbidden_h_tag";
                all_seals_pass = false;
                out.arc_sets.push_back(std::move(info));
                continue;
            }
            if (set.as_syntax_error) {
                info.verdict = core::AuthVerdict::Fail;
                info.detail = set.as_syntax_error_detail;
                all_seals_pass = false;
                out.arc_sets.push_back(std::move(info));
                continue;
            }
            if (set.as_skipped_canary_risk) {
                info.verdict = core::AuthVerdict::SkippedCanaryRisk;
                info.detail = "passive_canary_arc_suppressed";
                all_seals_pass = false;
                any_arc_skipped_canary = true;
                out.arc_sets.push_back(std::move(info));
                continue;
            }

            // Verify ARC-Seal(k)
            const auto as_key_it = fetched_keys.find(set.as_qname);
            if (as_key_it == fetched_keys.end()) {
                info.verdict = core::AuthVerdict::TempError;
                info.detail = "arc_seal_key_not_fetched";
                all_seals_pass = false;
                any_arc_temperror = true;
                out.arc_sets.push_back(std::move(info));
                continue;
            }
            const auto as_key = parseDkimTxtResponse(as_key_it->second);
            if (!as_key.found || as_key.revoked || !as_key.syntax_ok || as_key.is_test_key) {
                info.verdict = (as_key.error == "dns_temperror")
                    ? core::AuthVerdict::TempError
                    : core::AuthVerdict::Fail;
                info.detail = as_key.is_test_key ? "arc_seal_test_key_rejected" : as_key.error;
                all_seals_pass = false;
                if (info.verdict == core::AuthVerdict::TempError) {
                    any_arc_temperror = true;
                }
                out.arc_sets.push_back(std::move(info));
                continue;
            }

            const auto as_evp = verifySignatureEvp(
                set.as_algorithm_a, as_key, set.as_signature_b64, set.as_canonical_seal_input);
            if (as_evp.verdict != core::AuthVerdict::Pass) {
                info.verdict = as_evp.verdict;
                info.detail = "arc_seal_" + as_evp.detail;
                all_seals_pass = false;
                if (as_evp.verdict == core::AuthVerdict::TempError) {
                    any_arc_temperror = true;
                }
                out.arc_sets.push_back(std::move(info));
                continue;
            }

            // For the highest instance i=N, also cryptographically verify AMS(i=N) body + headers!
            if (idx + 1U == n_sets) {
                if (set.ams_syntax_error) {
                    info.verdict = core::AuthVerdict::Fail;
                    info.detail = set.ams_syntax_error_detail;
                    all_seals_pass = false;
                } else if (set.ams_skipped_canary_risk) {
                    info.verdict = core::AuthVerdict::SkippedCanaryRisk;
                    info.detail = "passive_canary_ams_suppressed";
                    all_seals_pass = false;
                    any_arc_skipped_canary = true;
                } else if (set.ams_expiration_x > 0 && trusted_arrival_date_utc > 0 &&
                           set.ams_expiration_x < trusted_arrival_date_utc) {
                    info.verdict = core::AuthVerdict::Fail;
                    info.detail = "ams_expired_at_arrival";
                    all_seals_pass = false;
                } else if (!set.ams_body_hash_matched) {
                    info.verdict = core::AuthVerdict::Fail;
                    info.detail = "ams_body_hash_mismatch";
                    all_seals_pass = false;
                } else if (set.ams_body_length_tampered) {
                    info.verdict = core::AuthVerdict::Fail;
                    info.detail = "DKIM_BODY_LENGTH_TAMPERED";
                    pushUnique(out.anomalies, "DKIM_BODY_LENGTH_TAMPERED");
                    all_seals_pass = false;
                } else {
                    const auto ams_key_it = fetched_keys.find(set.ams_qname);
                    if (ams_key_it == fetched_keys.end()) {
                        info.verdict = core::AuthVerdict::TempError;
                        info.detail = "ams_key_not_fetched";
                        all_seals_pass = false;
                        any_arc_temperror = true;
                    } else {
                        const auto ams_key = parseDkimTxtResponse(ams_key_it->second);
                        if (!ams_key.found || ams_key.revoked || !ams_key.syntax_ok || ams_key.is_test_key) {
                            info.verdict = (ams_key.error == "dns_temperror")
                                ? core::AuthVerdict::TempError
                                : core::AuthVerdict::Fail;
                            info.detail = ams_key.is_test_key ? "ams_test_key_rejected" : ams_key.error;
                            all_seals_pass = false;
                            if (info.verdict == core::AuthVerdict::TempError) {
                                any_arc_temperror = true;
                            }
                        } else {
                            const auto ams_evp = verifySignatureEvp(
                                set.ams_algorithm_a,
                                ams_key,
                                set.ams_signature_b64,
                                set.ams_canonical_header_input);
                            if (ams_evp.verdict == core::AuthVerdict::Pass) {
                                info.verdict = core::AuthVerdict::Pass;
                                info.detail = "pass";
                                ams_n_pass = true;
                            } else {
                                info.verdict = ams_evp.verdict;
                                info.detail = "ams_" + ams_evp.detail;
                                all_seals_pass = false;
                                if (ams_evp.verdict == core::AuthVerdict::TempError) {
                                    any_arc_temperror = true;
                                }
                            }
                        }
                    }
                }
            } else {
                info.verdict = core::AuthVerdict::Pass;
                info.detail = "seal_pass";
            }

            out.arc_sets.push_back(std::move(info));
        }

        if (all_seals_pass && ams_n_pass) {
            out.arc_verdict = core::AuthVerdict::Pass;
            // Include AMS(i=N) signed headers in union_signed_headers for DKIM-Safe munging
            const auto& last_set = prehashed.arc_sets.back();
            for (const auto& hname : last_set.ams_signed_headers_h) {
                union_h_set.insert(hname);
            }

            // Elevate ARC ONLY when sealing d= of the boundary set (i=N) is in mailhosts(TrustedForwarder)!
            if (isTrustedForwarderDomain(last_set.as_domain_d, mailhosts)) {
                out.arc_trusted_forwarder = true;
                // Parse AAR(i=N) after stripping leading "i=N;"
                std::string_view aar_body = last_set.aar_value_utf8;
                const std::size_t first_semi = aar_body.find(';');
                if (first_semi != std::string_view::npos) {
                    aar_body = aar_body.substr(first_semi + 1U);
                }
                out.trusted_arc_aar = parseAuthenticationResultsHeader(
                    aar_body, last_set.aar_header_index);
            } else {
                out.arc_trusted_forwarder = false;
            }
        } else if (any_arc_skipped_canary && !any_arc_temperror) {
            out.arc_verdict = core::AuthVerdict::SkippedCanaryRisk;
        } else if (any_arc_temperror) {
            out.arc_verdict = core::AuthVerdict::TempError;
        } else {
            out.arc_verdict = core::AuthVerdict::Fail;
        }
    }

    out.union_signed_headers.assign(union_h_set.begin(), union_h_set.end());
    return out;
}

} // namespace spamsheriff::forensics
