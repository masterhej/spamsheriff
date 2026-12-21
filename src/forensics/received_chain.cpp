#include "forensics/received_chain.h"

#include "core/sanitize.h"
#include "net/cidr_trie.h"
#include "parser/mime_parser.h"

#include <algorithm>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace spamsheriff::forensics {

namespace {

bool isAsciiSpace(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

std::string_view trimAscii(std::string_view s) noexcept {
    while (!s.empty() && isAsciiSpace(s.front())) {
        s.remove_prefix(1);
    }
    while (!s.empty() && isAsciiSpace(s.back())) {
        s.remove_suffix(1);
    }
    return s;
}

void pushUnique(std::vector<std::string>& vec, std::string value) {
    if (value.empty()) {
        return;
    }
    if (std::find(vec.begin(), vec.end(), value) == vec.end()) {
        vec.push_back(std::move(value));
    }
}

bool containsCaseInsensitive(std::string_view haystack, std::string_view needle_lower) {
    if (needle_lower.empty() || haystack.size() < needle_lower.size()) {
        return false;
    }
    const std::string lower = core::toLowerAscii(haystack);
    return lower.find(needle_lower) != std::string::npos;
}

bool domainMatchesSuffix(std::string_view host_lower, std::string_view suffix_lower) noexcept {
    if (host_lower.empty() || suffix_lower.empty()) {
        return false;
    }
    if (!host_lower.empty() && host_lower.back() == '.') {
        host_lower.remove_suffix(1);
    }
    if (!suffix_lower.empty() && suffix_lower.back() == '.') {
        suffix_lower.remove_suffix(1);
    }
    if (host_lower == suffix_lower) {
        return true;
    }
    if (host_lower.size() > suffix_lower.size()) {
        const std::size_t diff = host_lower.size() - suffix_lower.size();
        if (host_lower[diff - 1U] == '.' && host_lower.substr(diff) == suffix_lower) {
            return true;
        }
    }
    return false;
}

// Strips brackets, optional "IPv6:" prefix, and optional ":port" suffix before parsing an IP.
std::optional<std::string> tryExtractCanonicalIp(std::string_view raw) {
    std::string_view s = trimAscii(raw);
    while (!s.empty() && (s.front() == '(' || s.front() == '[' || s.front() == '<' ||
                          s.front() == '"' || s.front() == '\'')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ')' || s.back() == ']' || s.back() == '>' ||
                          s.back() == ',' || s.back() == ';' || s.back() == '"' || s.back() == '\'')) {
        s.remove_suffix(1);
    }
    s = trimAscii(s);
    if (s.empty()) {
        return std::nullopt;
    }

    // Handle "[1.2.3.4]:54321" or "[IPv6:2001:db8::1]:54321"
    const std::size_t close_br = s.find(']');
    if (close_br != std::string_view::npos) {
        s = s.substr(0, close_br);
    }

    // Strip RFC 5321 "IPv6:" tag (case-insensitive)
    if (s.size() >= 5U && core::toLowerAscii(s.substr(0, 5U)) == "ipv6:") {
        s.remove_prefix(5U);
    }

    // Strip single ":port" on IPv4 (exactly one colon -> IPv4:port)
    const std::size_t first_colon = s.find(':');
    if (first_colon != std::string_view::npos && s.find(':', first_colon + 1U) == std::string_view::npos) {
        s = s.substr(0, first_colon);
    }

    // Strip IPv6 zone identifier "%eth0" if present
    const std::size_t pct = s.find('%');
    if (pct != std::string_view::npos) {
        s = s.substr(0, pct);
    }

    std::vector<uint8_t> bytes;
    if (!net::CidrTrie::parseIp(s, bytes)) {
        return std::nullopt;
    }
    return net::CidrTrie::formatIp(bytes);
}

bool isValidHostnameToken(std::string_view token) noexcept {
    if (token.empty() || token.size() > 253U) {
        return false;
    }
    if (!token.empty() && token.back() == '.') {
        token.remove_suffix(1);
    }
    if (token.empty()) {
        return false;
    }
    bool has_alpha = false;
    for (unsigned char c : token) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
            has_alpha = true;
        } else if ((c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_') {
            // ok
        } else {
            return false;
        }
    }
    return has_alpha;
}

std::string normalizeHostToken(std::string_view token) {
    token = trimAscii(token);
    while (!token.empty() && (token.front() == '(' || token.front() == '[' || token.front() == '<')) {
        token.remove_prefix(1);
    }
    while (!token.empty() && (token.back() == ')' || token.back() == ']' || token.back() == '>' ||
                              token.back() == ',' || token.back() == ';')) {
        token.remove_suffix(1);
    }
    if (auto ip = tryExtractCanonicalIp(token)) {
        return *ip;
    }
    while (!token.empty() && token.back() == '.') {
        token.remove_suffix(1);
    }
    return core::toLowerAscii(token);
}

// Finds a standalone keyword (case-insensitive) at depth 0 (outside parentheses).
std::size_t findKeywordAtDepth0(
    std::string_view text,
    std::string_view kw_lower,
    std::size_t start_pos = 0U) {
    int paren_depth = 0;
    const std::size_t n = text.size();
    const std::size_t m = kw_lower.size();

    for (std::size_t i = start_pos; i < n; ++i) {
        const char c = text[i];
        if (c == '(') {
            ++paren_depth;
            continue;
        }
        if (c == ')' && paren_depth > 0) {
            --paren_depth;
            continue;
        }
        if (paren_depth != 0) {
            continue;
        }
        if (i + m > n) {
            break;
        }
        const bool left_ok = (i == 0U || isAsciiSpace(text[i - 1U]) || text[i - 1U] == ')');
        const bool right_ok = (i + m == n || isAsciiSpace(text[i + m]) ||
                               text[i + m] == '(' || text[i + m] == ';');
        if (!left_ok || !right_ok) {
            continue;
        }
        bool match = true;
        for (std::size_t k = 0; k < m; ++k) {
            unsigned char a = static_cast<unsigned char>(text[i + k]);
            if (a >= 'A' && a <= 'Z') {
                a = static_cast<unsigned char>(a - 'A' + 'a');
            }
            if (static_cast<char>(a) != kw_lower[k]) {
                match = false;
                break;
            }
        }
        if (match) {
            return i;
        }
    }
    return std::string_view::npos;
}

// Tokenizes text into whitespace-separated tokens, keeping parenthesized groups intact or splitting inside.
std::vector<std::string_view> splitWhitespace(std::string_view s) {
    std::vector<std::string_view> out;
    std::size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && isAsciiSpace(s[i])) {
            ++i;
        }
        if (i >= s.size()) {
            break;
        }
        const std::size_t start = i;
        while (i < s.size() && !isAsciiSpace(s[i])) {
            ++i;
        }
        out.push_back(s.substr(start, i - start));
    }
    return out;
}

// Extracts balanced parenthesized groups from a clause (top-level only).
std::vector<std::string_view> extractParenGroups(std::string_view s) {
    std::vector<std::string_view> groups;
    std::size_t i = 0;
    while (i < s.size()) {
        if (s[i] == '(') {
            const std::size_t start = i + 1U;
            int depth = 1;
            ++i;
            while (i < s.size() && depth > 0) {
                if (s[i] == '(') {
                    ++depth;
                } else if (s[i] == ')') {
                    --depth;
                }
                ++i;
            }
            const std::size_t end = (depth == 0) ? (i - 1U) : i;
            groups.push_back(s.substr(start, end - start));
        } else {
            ++i;
        }
    }
    return groups;
}

// Scans a parenthesized block for IP literals (bracketed [ip], bare (ip), ip=..., etc.),
// Exim helo=..., and rDNS hostnames.
void parseFromParenBlock(
    std::string_view block,
    std::string& out_ip,
    std::string& out_rdns,
    std::string& out_helo) {
    // First look for explicit bracketed IP literals [...] inside block (highest priority, e.g. Postfix/Sendmail/Exim/Gmail)
    std::size_t pos = 0;
    while (pos < block.size()) {
        const std::size_t lb = block.find('[', pos);
        if (lb == std::string_view::npos) {
            break;
        }
        const std::size_t rb = block.find(']', lb + 1U);
        if (rb == std::string_view::npos) {
            break;
        }
        if (out_ip.empty()) {
            if (auto ip = tryExtractCanonicalIp(block.substr(lb + 1U, rb - lb - 1U))) {
                out_ip = *ip;
            }
        }
        pos = rb + 1U;
    }

    const auto tokens = splitWhitespace(block);
    for (std::size_t i = 0; i < tokens.size(); ++i) {
        std::string_view tok = tokens[i];
        const std::string tok_lower = core::toLowerAscii(tok);

        // Exim: helo=mail.example.com
        if (tok_lower.rfind("helo=", 0) == 0U || tok_lower.rfind("ehlo=", 0) == 0U) {
            const std::string_view val = tok.substr(5U);
            if (out_helo.empty() && !val.empty()) {
                out_helo = normalizeHostToken(val);
            }
            continue;
        }
        // Postfix/Sendmail: (HELO host)
        if ((tok_lower == "helo" || tok_lower == "ehlo") && i + 1U < tokens.size()) {
            if (out_helo.empty()) {
                out_helo = normalizeHostToken(tokens[i + 1U]);
            }
            ++i;
            continue;
        }
        // Explicit key=val like client-ip=1.2.3.4 or ip=1.2.3.4
        if (tok_lower.rfind("client-ip=", 0) == 0U || tok_lower.rfind("ip=", 0) == 0U) {
            const std::size_t eq = tok.find('=');
            if (out_ip.empty()) {
                if (auto ip = tryExtractCanonicalIp(tok.substr(eq + 1U))) {
                    out_ip = *ip;
                }
            }
            continue;
        }

        // Bare IP token inside parentheses (e.g. Exchange "(104.47.55.170)" or "(2001:db8::1)")
        if (out_ip.empty()) {
            if (auto ip = tryExtractCanonicalIp(tok)) {
                out_ip = *ip;
                continue;
            }
        }

        // Candidate rDNS hostname (skip generic tokens like "unknown", "may", "be", "forged", "port=...")
        if (out_rdns.empty() && tok.find('=') == std::string_view::npos &&
            tok.find('[') == std::string_view::npos && tok.find(']') == std::string_view::npos) {
            std::string cand = normalizeHostToken(tok);
            if (!cand.empty() && cand != "unknown" && cand != "helo" && cand != "ehlo" &&
                cand != "may" && cand != "be" && cand != "forged" &&
                cand.find('.') != std::string::npos && isValidHostnameToken(cand) &&
                !tryExtractCanonicalIp(cand).has_value()) {
                out_rdns = std::move(cand);
            }
        }
    }
}

bool matchMailhostBy(const core::MailhostRecord& mh, std::string_view by_host) {
    if (by_host.empty()) {
        return false;
    }
    const bool by_is_ip = tryExtractCanonicalIp(by_host).has_value();
    if (by_is_ip) {
        for (const auto& cidr : mh.trusted_cidrs) {
            if (ipMatchesCidr(by_host, cidr)) {
                return true;
            }
        }
        return false;
    }
    const std::string lower_by = core::toLowerAscii(by_host);
    for (const auto& dom : mh.trusted_domains) {
        if (domainMatchesSuffix(lower_by, core::toLowerAscii(dom))) {
            return true;
        }
    }
    return false;
}

bool matchMailhostPeer(
    const core::MailhostRecord& mh,
    std::string_view ip,
    std::string_view rdns,
    std::string_view helo) {
    if (!ip.empty()) {
        for (const auto& cidr : mh.trusted_cidrs) {
            if (ipMatchesCidr(ip, cidr)) {
                return true;
            }
        }
    }
    if (!rdns.empty()) {
        const std::string lower_rdns = core::toLowerAscii(rdns);
        for (const auto& dom : mh.trusted_domains) {
            if (domainMatchesSuffix(lower_rdns, core::toLowerAscii(dom))) {
                return true;
            }
        }
    }
    if (!helo.empty() && !tryExtractCanonicalIp(helo).has_value()) {
        const std::string lower_helo = core::toLowerAscii(helo);
        for (const auto& dom : mh.trusted_domains) {
            if (domainMatchesSuffix(lower_helo, core::toLowerAscii(dom))) {
                return true;
            }
        }
    }
    return false;
}

bool isTrustedAuthservId(
    std::string_view authserv_id,
    const std::vector<core::MailhostRecord>& direct_mailhosts) {
    if (authserv_id.empty()) {
        return false;
    }
    const std::string lower_id = core::toLowerAscii(authserv_id);
    for (const auto& mh : direct_mailhosts) {
        for (const auto& allowed : mh.authserv_ids) {
            if (core::toLowerAscii(allowed) == lower_id) {
                return true;
            }
        }
    }
    return false;
}

core::AuthVerdict parseAuthVerdictToken(std::string_view tok) noexcept {
    const std::string lower = core::toLowerAscii(tok);
    if (lower == "pass") return core::AuthVerdict::Pass;
    if (lower == "fail" || lower == "hardfail" || lower == "policy") return core::AuthVerdict::Fail;
    if (lower == "softfail") return core::AuthVerdict::SoftFail;
    if (lower == "neutral") return core::AuthVerdict::Neutral;
    if (lower == "temperror") return core::AuthVerdict::TempError;
    if (lower == "permerror") return core::AuthVerdict::PermError;
    if (lower == "none") return core::AuthVerdict::None;
    return core::AuthVerdict::None;
}

// Strips RFC 5322 comments "(...)" from an Authentication-Results value while keeping quoted strings.
std::string stripCommentsKeepQuotes(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    int cdepth = 0;
    bool in_quote = false;
    bool escaped = false;
    for (char c : s) {
        if (escaped) {
            if (cdepth == 0) {
                out.push_back(c);
            }
            escaped = false;
            continue;
        }
        if (c == '\\' && (in_quote || cdepth > 0)) {
            if (cdepth == 0) {
                out.push_back(c);
            }
            escaped = true;
            continue;
        }
        if (c == '"' && cdepth == 0) {
            in_quote = !in_quote;
            out.push_back(c);
            continue;
        }
        if (!in_quote) {
            if (c == '(') {
                ++cdepth;
                out.push_back(' ');
                continue;
            }
            if (c == ')' && cdepth > 0) {
                --cdepth;
                continue;
            }
        }
        if (cdepth == 0) {
            out.push_back(c);
        }
    }
    return out;
}

std::string extractListIdHost(std::string_view value) {
    value = trimAscii(value);
    if (value.empty()) {
        return {};
    }
    bool in_quote = false;
    std::size_t lt = std::string_view::npos;
    std::string_view candidate;
    for (std::size_t i = 0; i < value.size(); ++i) {
        const char c = value[i];
        if (in_quote) {
            if (c == '\\' && i + 1U < value.size()) {
                ++i;
            } else if (c == '"') {
                in_quote = false;
            }
            continue;
        }
        if (c == '"') {
            in_quote = true;
        } else if (c == '<') {
            lt = i;
        } else if (c == '>' && lt != std::string_view::npos) {
            candidate = trimAscii(value.substr(lt + 1U, i - (lt + 1U)));
            break;
        }
    }
    if (candidate.empty()) {
        std::size_t pos = value.size();
        while (pos > 0U) {
            while (pos > 0U && isAsciiSpace(value[pos - 1U])) {
                --pos;
            }
            const std::size_t end = pos;
            while (pos > 0U && !isAsciiSpace(value[pos - 1U])) {
                --pos;
            }
            const std::string_view tok = value.substr(pos, end - pos);
            if (tok.find('.') != std::string_view::npos) {
                candidate = tok;
                break;
            }
        }
    }
    if (candidate.empty()) {
        return {};
    }
    if (const std::size_t at = candidate.rfind('@'); at != std::string_view::npos) {
        candidate = trimAscii(candidate.substr(at + 1U));
    }
    while (!candidate.empty() && (candidate.front() == '.' || candidate.front() == '<')) {
        candidate.remove_prefix(1);
    }
    while (!candidate.empty() && (candidate.back() == '.' || candidate.back() == '>')) {
        candidate.remove_suffix(1);
    }
    if (candidate.find('.') == std::string_view::npos) {
        return {};
    }
    for (unsigned char c : candidate) {
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_')) {
            return {};
        }
    }
    return core::toLowerAscii(candidate);
}

std::string extractDomainFromHeaderAddress(std::string_view header_val) {
    header_val = trimAscii(header_val);
    if (header_val.empty()) {
        return {};
    }
    const std::size_t lt = header_val.find('<');
    if (lt != std::string_view::npos) {
        const std::size_t gt = header_val.find('>', lt + 1U);
        if (gt != std::string_view::npos) {
            header_val = trimAscii(header_val.substr(lt + 1U, gt - lt - 1U));
        }
    }
    const std::size_t at = header_val.rfind('@');
    if (at == std::string_view::npos || at + 1U >= header_val.size()) {
        return {};
    }
    std::string dom = core::toLowerAscii(trimAscii(header_val.substr(at + 1U)));
    while (!dom.empty() && (dom.back() == '>' || dom.back() == '.')) {
        dom.pop_back();
    }
    return dom;
}

bool isSelfOriginatedListId(
    std::string_view list_id_value,
    std::string_view from_domain,
    bool has_duplicate_or_multi_from) {
    if (has_duplicate_or_multi_from) {
        return false;
    }
    const std::string list_host = extractListIdHost(list_id_value);
    if (list_host.empty()) {
        return false;
    }
    std::string from_norm = core::toLowerAscii(trimAscii(from_domain));
    while (!from_norm.empty() && from_norm.back() == '.') {
        from_norm.pop_back();
    }
    if (from_norm.empty() || from_norm.find('.') == std::string::npos) {
        return false;
    }
    return domainMatchesSuffix(list_host, from_norm);
}

void detectForwarderMarkers(const core::ParsedMessage& msg, ReceivedChainResult& result) {
    std::string from_domain = msg.from_domain;
    if (from_domain.empty()) {
        for (const auto& h : msg.headers) {
            if (h.name_lower == "from") {
                from_domain = extractDomainFromHeaderAddress(h.value_utf8);
                if (!from_domain.empty()) {
                    break;
                }
            }
        }
    }

    for (const auto& h : msg.headers) {
        if (h.name_lower == "x-forwarded-to") {
            result.forwarder_detected = true;
            pushUnique(result.forwarder_markers, "x-forwarded-to");
        } else if (h.name_lower == "list-id") {
            if (!isSelfOriginatedListId(
                    h.value_utf8,
                    from_domain,
                    msg.has_duplicate_or_multi_from)) {
                result.forwarder_detected = true;
                pushUnique(result.forwarder_markers, "list-id");
            }
        } else if (h.name_lower.rfind("resent-", 0) == 0U) {
            result.forwarder_detected = true;
            pushUnique(result.forwarder_markers, h.name_lower);
        } else if (h.name_lower == "return-path" || h.name_lower == "received" ||
                   h.name_lower == "delivered-to" || h.name_lower == "x-original-to" ||
                   h.name_lower == "from" || h.name_lower == "to") {
            if (containsCaseInsensitive(h.value_utf8, "srs0=")) {
                result.forwarder_detected = true;
                pushUnique(result.forwarder_markers, "srs0");
            }
            if (containsCaseInsensitive(h.value_utf8, "srs1=")) {
                result.forwarder_detected = true;
                pushUnique(result.forwarder_markers, "srs1");
            }
        }
    }
    if (msg.has_forwarder_markers && !result.forwarder_detected) {
        result.forwarder_detected = true;
        pushUnique(result.forwarder_markers, "parser_forwarder_marker");
    }
    if (result.forwarder_detected) {
        pushUnique(result.anomalies, "FORWARDER_DETECTED_HOLD");
    }
}

std::string deriveCalibrationDomain(std::string_view host, const core::IPslLookup* psl) {
    const std::string lower = core::toLowerAscii(host);
    if (lower.empty() || tryExtractCanonicalIp(lower).has_value()) {
        return {};
    }
    if (psl != nullptr) {
        const std::string reg = psl->registrableDomain(lower, true);
        if (!reg.empty()) {
            return reg;
        }
    }
    // Fallback without PSL: last 2 labels when multi-label
    const std::size_t last_dot = lower.rfind('.');
    if (last_dot == std::string::npos) {
        return lower;
    }
    const std::size_t prev_dot = lower.rfind('.', last_dot - 1U);
    if (prev_dot == std::string::npos) {
        return lower;
    }
    return lower.substr(prev_dot + 1U);
}

std::string deriveCalibrationCidr(std::string_view ip) {
    std::vector<uint8_t> bytes;
    if (!net::CidrTrie::parseIp(ip, bytes)) {
        return {};
    }
    const uint8_t plen = (bytes.size() == 4U) ? 24U : 32U;
    const auto masked = net::CidrTrie::maskHostBits(bytes, plen);
    return net::CidrTrie::formatPrefix(masked, plen);
}

} // namespace

bool isGlobalUnicastIp(std::string_view ip) {
    std::vector<uint8_t> b;
    if (!net::CidrTrie::parseIp(ip, b)) {
        return false;
    }
    if (b.size() == 4U) {
        const uint8_t o0 = b[0];
        const uint8_t o1 = b[1];
        const uint8_t o2 = b[2];
        if (o0 == 0U) return false;                                     // 0.0.0.0/8
        if (o0 == 10U) return false;                                    // 10.0.0.0/8 (RFC 1918)
        if (o0 == 100U && (o1 & 0xC0U) == 64U) return false;            // 100.64.0.0/10 (RFC 6598 CGNAT)
        if (o0 == 127U) return false;                                   // 127.0.0.0/8 (loopback)
        if (o0 == 169U && o1 == 254U) return false;                     // 169.254.0.0/16 (link-local)
        if (o0 == 172U && (o1 & 0xF0U) == 16U) return false;            // 172.16.0.0/12 (RFC 1918)
        if (o0 == 192U && o1 == 0U && o2 == 0U) return false;           // 192.0.0.0/24 (IETF protocol)
        if (o0 == 192U && o1 == 168U) return false;                     // 192.168.0.0/16 (RFC 1918)
        if (o0 == 198U && (o1 & 0xFEU) == 18U) return false;            // 198.18.0.0/15 (benchmarking)
        if (o0 >= 224U) return false;                                   // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
        return true;
    }
    if (b.size() == 16U) {
        // ::/128 (unspecified) and ::1/128 (loopback)
        bool first15_zero = true;
        for (std::size_t i = 0; i < 15U; ++i) {
            if (b[i] != 0U) {
                first15_zero = false;
                break;
            }
        }
        if (first15_zero && (b[15] == 0U || b[15] == 1U)) {
            return false;
        }
        // ::ffff:0:0/96 (IPv4-mapped IPv6)
        bool mapped_v4 = true;
        for (std::size_t i = 0; i < 10U; ++i) {
            if (b[i] != 0U) {
                mapped_v4 = false;
                break;
            }
        }
        if (mapped_v4 && b[10] == 0xFFU && b[11] == 0xFFU) {
            return false;
        }
        // 64:ff9b::/96 (NAT64 well-known prefix)
        if (b[0] == 0x00U && b[1] == 0x64U && b[2] == 0xFFU && b[3] == 0x9BU) {
            bool zeros = true;
            for (std::size_t i = 4; i < 12U; ++i) {
                if (b[i] != 0U) {
                    zeros = false;
                    break;
                }
            }
            if (zeros) {
                return false;
            }
        }
        // 100::/64 (discard-only)
        if (b[0] == 0x01U && b[1] == 0x00U &&
            b[2] == 0U && b[3] == 0U && b[4] == 0U && b[5] == 0U && b[6] == 0U && b[7] == 0U) {
            return false;
        }
        // 2001::/32 (Teredo)
        if (b[0] == 0x20U && b[1] == 0x01U && b[2] == 0x00U && b[3] == 0x00U) {
            return false;
        }
        // 2002::/16 (6to4)
        if (b[0] == 0x20U && b[1] == 0x02U) {
            return false;
        }
        // fc00::/7 (Unique Local Address)
        if ((b[0] & 0xFEU) == 0xFCU) {
            return false;
        }
        // fe80::/10 (Link-local) and fec0::/10 (deprecated site-local)
        if (b[0] == 0xFEU && (b[1] & 0xC0U) == 0x80U) {
            return false;
        }
        if (b[0] == 0xFEU && (b[1] & 0xC0U) == 0xC0U) {
            return false;
        }
        // ff00::/8 (Multicast)
        if (b[0] == 0xFFU) {
            return false;
        }
        // Must be inside 2000::/3 global unicast range
        return (b[0] & 0xE0U) == 0x20U;
    }
    return false;
}

bool isPrivateOrSpecialIp(std::string_view ip) {
    std::vector<uint8_t> b;
    if (!net::CidrTrie::parseIp(ip, b)) {
        return false;
    }
    return !isGlobalUnicastIp(ip);
}

bool ipMatchesCidr(std::string_view ip, std::string_view cidr_text) {
    std::vector<uint8_t> ip_bytes;
    if (!net::CidrTrie::parseIp(ip, ip_bytes)) {
        return false;
    }
    std::vector<uint8_t> prefix_bytes;
    uint8_t prefix_len = 0;
    if (!net::CidrTrie::parseCidr(cidr_text, prefix_bytes, prefix_len)) {
        // Also allow exact IP literal without /prefix
        std::vector<uint8_t> single;
        if (!net::CidrTrie::parseIp(cidr_text, single)) {
            return false;
        }
        return ip_bytes == single;
    }
    if (ip_bytes.size() != prefix_bytes.size()) {
        return false;
    }
    const auto masked = net::CidrTrie::maskHostBits(ip_bytes, prefix_len);
    return masked == prefix_bytes;
}

bool ipsInSameSubnet(std::string_view ip1, std::string_view ip2) {
    std::vector<uint8_t> b1;
    std::vector<uint8_t> b2;
    if (!net::CidrTrie::parseIp(ip1, b1) || !net::CidrTrie::parseIp(ip2, b2)) {
        return false;
    }
    if (b1.size() != b2.size()) {
        return false;
    }
    const uint8_t plen = (b1.size() == 4U) ? 24U : 48U;
    return net::CidrTrie::maskHostBits(b1, plen) == net::CidrTrie::maskHostBits(b2, plen);
}

core::ReceivedHop parseReceivedHeader(std::string_view value_utf8, uint32_t hop_index) {
    core::ReceivedHop hop;
    hop.hop_index = hop_index;
    hop.raw_line_utf8 = core::sanitizeUtf8(value_utf8);
    hop.trust_class = core::TrustClass::UntrustedBelowBoundary;

    std::string_view body = trimAscii(value_utf8);

    // 1. Split timestamp after the final ';' (RFC 5321 §4.4)
    const std::size_t last_semi = body.rfind(';');
    if (last_semi != std::string_view::npos) {
        const std::string_view date_part = trimAscii(body.substr(last_semi + 1U));
        if (auto ts = parser::parseRfc5322Date(date_part)) {
            hop.timestamp_utc = *ts;
        }
        body = trimAscii(body.substr(0, last_semi));
    }

    // 2. Locate top-level clauses: "from", "by", "with", "id", "for"
    const std::size_t from_pos = findKeywordAtDepth0(body, "from");
    const std::size_t by_pos = findKeywordAtDepth0(body, "by", from_pos == std::string_view::npos ? 0U : from_pos + 4U);
    const std::size_t after_by = (by_pos == std::string_view::npos) ? 0U : (by_pos + 2U);
    const std::size_t with_pos = findKeywordAtDepth0(body, "with", after_by);
    const std::size_t id_pos = findKeywordAtDepth0(body, "id", after_by);
    const std::size_t for_pos = findKeywordAtDepth0(body, "for", after_by);
    const std::size_t via_pos = findKeywordAtDepth0(body, "via", after_by);

    // 3. Parse "from" clause (when present; Gmail internal hops legitimately omit "from")
    if (from_pos != std::string_view::npos) {
        const std::size_t clause_start = from_pos + 4U;
        std::size_t clause_end = body.size();
        for (std::size_t bound : {by_pos, with_pos, id_pos, for_pos, via_pos}) {
            if (bound != std::string_view::npos && bound > from_pos && bound < clause_end) {
                clause_end = bound;
            }
        }
        const std::string_view from_clause = trimAscii(body.substr(clause_start, clause_end - clause_start));

        // Text before the first '(' holds HELO / EHLO name or bracketed IP literal (e.g. Exim "from [1.2.3.4]")
        const std::size_t first_lparen = from_clause.find('(');
        const std::string_view pre_paren = trimAscii(
            first_lparen == std::string_view::npos ? from_clause : from_clause.substr(0, first_lparen));

        if (!pre_paren.empty()) {
            const auto pre_toks = splitWhitespace(pre_paren);
            if (!pre_toks.empty()) {
                if (auto ip = tryExtractCanonicalIp(pre_toks[0])) {
                    hop.from_ip = *ip;
                } else {
                    const std::string helo_cand = normalizeHostToken(pre_toks[0]);
                    if (!helo_cand.empty() && helo_cand != "unknown") {
                        hop.helo = helo_cand;
                    }
                }
            }
        }

        // Parse every parenthesized group inside the "from" clause
        const auto groups = extractParenGroups(from_clause);
        for (const auto& grp : groups) {
            parseFromParenBlock(grp, hop.from_ip, hop.rdns, hop.helo);
        }
    }

    // 4. Parse "by" clause
    if (by_pos != std::string_view::npos) {
        const std::size_t clause_start = by_pos + 2U;
        std::size_t clause_end = body.size();
        for (std::size_t bound : {with_pos, id_pos, for_pos, via_pos}) {
            if (bound != std::string_view::npos && bound > by_pos && bound < clause_end) {
                clause_end = bound;
            }
        }
        const std::string_view by_clause = trimAscii(body.substr(clause_start, clause_end - clause_start));
        const std::size_t first_lparen = by_clause.find('(');
        const std::string_view by_head = trimAscii(
            first_lparen == std::string_view::npos ? by_clause : by_clause.substr(0, first_lparen));
        const auto by_toks = splitWhitespace(by_head);
        if (!by_toks.empty()) {
            hop.by_host = normalizeHostToken(by_toks[0]);
        }
    }

    // 5. Parse "id" clause (Queue-ID)
    if (id_pos != std::string_view::npos) {
        const std::size_t clause_start = id_pos + 2U;
        std::size_t clause_end = body.size();
        for (std::size_t bound : {for_pos, via_pos}) {
            if (bound != std::string_view::npos && bound > id_pos && bound < clause_end) {
                clause_end = bound;
            }
        }
        const std::string_view id_clause = trimAscii(body.substr(clause_start, clause_end - clause_start));
        const auto id_toks = splitWhitespace(id_clause);
        if (!id_toks.empty()) {
            std::string_view qid = id_toks[0];
            while (!qid.empty() && (qid.back() == ';' || qid.back() == ',' || qid.back() == ')')) {
                qid.remove_suffix(1);
            }
            while (!qid.empty() && (qid.front() == '<' || qid.front() == '(')) {
                qid.remove_prefix(1);
            }
            while (!qid.empty() && qid.back() == '>') {
                qid.remove_suffix(1);
            }
            hop.queue_id = core::sanitizeUtf8(qid);
        }
    }

    return hop;
}

std::optional<TrustedAuthResults> parseAuthenticationResultsHeader(
    std::string_view value_utf8,
    uint32_t header_index) {
    const std::string cleaned = stripCommentsKeepQuotes(value_utf8);
    const std::string_view view = trimAscii(cleaned);
    if (view.empty()) {
        return std::nullopt;
    }

    // Split on ';'
    std::vector<std::string_view> parts;
    std::size_t pos = 0;
    while (pos <= view.size()) {
        const std::size_t semi = view.find(';', pos);
        const std::string_view seg = (semi == std::string_view::npos)
            ? view.substr(pos)
            : view.substr(pos, semi - pos);
        parts.push_back(trimAscii(seg));
        if (semi == std::string_view::npos) {
            break;
        }
        pos = semi + 1U;
    }

    if (parts.empty() || parts[0].empty()) {
        return std::nullopt;
    }

    // First token of part 0 is authserv-id (ignoring optional version integer after it)
    const auto head_toks = splitWhitespace(parts[0]);
    if (head_toks.empty()) {
        return std::nullopt;
    }

    TrustedAuthResults res;
    res.header_index = header_index;
    res.authserv_id = core::toLowerAscii(head_toks[0]);
    res.raw_value_utf8 = core::sanitizeUtf8(value_utf8);

    for (std::size_t i = 1U; i < parts.size(); ++i) {
        const std::string_view seg = parts[i];
        if (seg.empty()) {
            continue;
        }
        const auto toks = splitWhitespace(seg);
        if (toks.empty()) {
            continue;
        }
        const std::size_t eq = toks[0].find('=');
        if (eq == std::string_view::npos || eq == 0U || eq + 1U >= toks[0].size()) {
            continue;
        }
        AuthResultMethod m;
        // Strip optional "/version" on method name
        std::string_view method_raw = toks[0].substr(0, eq);
        const std::size_t slash = method_raw.find('/');
        if (slash != std::string_view::npos) {
            method_raw = method_raw.substr(0, slash);
        }
        m.method = core::toLowerAscii(method_raw);
        m.verdict = parseAuthVerdictToken(toks[0].substr(eq + 1U));
        if (toks.size() > 1U) {
            const std::size_t detail_start = seg.find(toks[1]);
            if (detail_start != std::string_view::npos) {
                m.detail = core::sanitizeUtf8(trimAscii(seg.substr(detail_start)));
            }
        }
        res.methods.push_back(std::move(m));
    }

    return res;
}

ReceivedChainResult walkReceivedChain(
    const core::ParsedMessage& msg,
    const std::vector<core::MailhostRecord>& mailhosts) {
    ReceivedChainResult result;

    // Partition mailhosts by kind
    std::vector<core::MailhostRecord> direct_mailhosts;
    std::vector<core::MailhostRecord> forwarder_mailhosts;
    for (const auto& mh : mailhosts) {
        if (mh.kind == core::MailhostKind::DirectIngress) {
            direct_mailhosts.push_back(mh);
        } else if (mh.kind == core::MailhostKind::TrustedForwarder) {
            forwarder_mailhosts.push_back(mh);
        }
    }

    // Collect Received headers (with their header_index in msg.headers for RFC 8601 scoping)
    struct IndexedReceived {
        uint32_t header_index = 0;
        core::ReceivedHop hop;
    };
    std::vector<IndexedReceived> parsed_hops;
    uint32_t hop_idx = 0;
    for (const auto& h : msg.headers) {
        if (h.name_lower == "received") {
            parsed_hops.push_back(IndexedReceived{
                h.header_index,
                parseReceivedHeader(h.value_utf8, hop_idx++),
            });
        }
    }
    // Fallback if caller populated msg.received_hops directly without msg.headers
    if (parsed_hops.empty() && !msg.received_hops.empty()) {
        for (const auto& rh : msg.received_hops) {
            parsed_hops.push_back(IndexedReceived{
                rh.hop_index,
                parseReceivedHeader(rh.raw_line_utf8, hop_idx++),
            });
        }
    }

    // Detect non-ARC forwarder markers across headers
    detectForwarderMarkers(msg, result);

    if (direct_mailhosts.empty()) {
        pushUnique(result.anomalies, "NO_TRUSTED_MAILHOST_CONFIGURED");
        for (auto& ih : parsed_hops) {
            ih.hop.trust_class = core::TrustClass::UntrustedBelowBoundary;
            pushUnique(ih.hop.anomaly_flags, "NO_TRUSTED_MAILHOST_CONFIGURED");
            result.hops.push_back(std::move(ih.hop));
        }
        return result;
    }

    // Walk top-down (index 0 -> N-1) through DirectIngress boundary.
    // Inside a trusted mailhost boundary, relax continuity & private-IP checks
    // (handles Gmail 'by <ipv6>' without 'from' and internal 10/8 AV scanner relays).
    bool inside_trusted_zone = false;
    bool boundary_found = false;
    bool prev_hop_internal_relay = false;
    std::string prev_internal_helo;
    std::string prev_internal_rdns;
    std::string prev_internal_ip;
    int64_t earliest_trusted_ts = 0;
    uint32_t first_untrusted_header_index = UINT32_MAX;

    auto isByDirectIngress = [&](std::string_view by_host) -> bool {
        for (const auto& mh : direct_mailhosts) {
            if (matchMailhostBy(mh, by_host)) {
                return true;
            }
        }
        return false;
    };

    auto isPeerDirectIngress = [&](const core::ReceivedHop& hop) -> bool {
        for (const auto& mh : direct_mailhosts) {
            if (matchMailhostPeer(mh, hop.from_ip, hop.rdns, hop.helo)) {
                return true;
            }
        }
        return false;
    };

    auto isPeerTrustedForwarder = [&](const core::ReceivedHop& hop) -> bool {
        for (const auto& mh : forwarder_mailhosts) {
            if (matchMailhostPeer(mh, hop.from_ip, hop.rdns, hop.helo)) {
                return true;
            }
        }
        return false;
    };

    auto isInternalRelayBy = [&](std::string_view by_host) -> bool {
        if (!inside_trusted_zone) {
            return false;
        }
        if (by_host.empty()) {
            return prev_hop_internal_relay;
        }
        // Private / non-global-unicast IP as 'by' inside trusted zone (e.g. 10.0.0.5 or Gmail 2002:a05:...)
        if (isPrivateOrSpecialIp(by_host)) {
            return true;
        }
        // Matches the previous internal relay's helo/rdns/ip (e.g. "av-scanner.internal")
        if (prev_hop_internal_relay) {
            const std::string low = core::toLowerAscii(by_host);
            if ((!prev_internal_helo.empty() && low == prev_internal_helo) ||
                (!prev_internal_rdns.empty() && low == prev_internal_rdns) ||
                (!prev_internal_ip.empty() && low == prev_internal_ip)) {
                return true;
            }
            // Single-label internal hostname (no dot) or .local / .internal / .lan
            if (low.find('.') == std::string::npos ||
                domainMatchesSuffix(low, "local") ||
                domainMatchesSuffix(low, "internal") ||
                domainMatchesSuffix(low, "lan") ||
                domainMatchesSuffix(low, "corp")) {
                return true;
            }
        }
        return false;
    };

    for (std::size_t i = 0; i < parsed_hops.size(); ++i) {
        auto& hop = parsed_hops[i].hop;

        if (boundary_found) {
            hop.trust_class = core::TrustClass::UntrustedBelowBoundary;
            if (first_untrusted_header_index == UINT32_MAX) {
                first_untrusted_header_index = parsed_hops[i].header_index;
            }
            continue;
        }

        const bool by_matches_direct = isByDirectIngress(hop.by_host);
        const bool by_matches_internal = isInternalRelayBy(hop.by_host);

        if (!by_matches_direct && !by_matches_internal) {
            // Topmost hop doesn't match any configured DirectIngress mailhost,
            // or trust chain ended before seeing an external peer.
            hop.trust_class = core::TrustClass::UntrustedBelowBoundary;
            if (first_untrusted_header_index == UINT32_MAX) {
                first_untrusted_header_index = parsed_hops[i].header_index;
            }
            boundary_found = true;
            continue;
        }

        inside_trusted_zone = true;
        if (hop.timestamp_utc > 0) {
            earliest_trusted_ts = hop.timestamp_utc;
        }

        // Case A: Hop has no from_ip (e.g. Gmail "by 2002:a05:... with SMTP id ..." without "from",
        // or internal pickup hop) -> relax continuity and continue walking down inside trusted zone!
        if (hop.from_ip.empty()) {
            hop.trust_class = core::TrustClass::TrustedIngress;
            prev_hop_internal_relay = true;
            prev_internal_helo = hop.helo;
            prev_internal_rdns = hop.rdns;
            prev_internal_ip.clear();
            continue;
        }

        // Case B: Hop's from_ip is private/non-global-unicast (e.g. 10/8 AV scanner relay,
        // 127.0.0.1 amavis/rspamd, 192.168/16, 172.16/12) OR belongs to DirectIngress trusted_cidrs
        // -> relax private-IP check inside trusted boundary and continue walking down!
        if (isPrivateOrSpecialIp(hop.from_ip) || isPeerDirectIngress(hop)) {
            hop.trust_class = core::TrustClass::TrustedIngress;
            prev_hop_internal_relay = true;
            prev_internal_helo = hop.helo;
            prev_internal_rdns = hop.rdns;
            prev_internal_ip = hop.from_ip;
            continue;
        }

        // Case C: First external globally-routable IP handed off to our DirectIngress boundary!
        boundary_found = true;
        result.has_trusted_boundary = true;
        result.injection_hop_index = static_cast<int32_t>(i);
        result.injection_ip = hop.from_ip;
        result.injection_helo = hop.helo;
        result.injection_rdns = hop.rdns;
        result.injection_queue_id = hop.queue_id;
        result.trusted_by_host = hop.by_host;
        result.arrival_date_utc = (hop.timestamp_utc > 0) ? hop.timestamp_utc : earliest_trusted_ts;

        if (isPeerTrustedForwarder(hop)) {
            hop.trust_class = core::TrustClass::TrustedForwarder;
            result.via_trusted_forwarder = true;
        } else {
            hop.trust_class = core::TrustClass::InjectionBoundary;
        }
    }

    // Check backward clock skew (> 15 min backward jump) along trusted hops up to the injection boundary.
    // Index 0 is newest (topmost); index i+1 is earlier in transit.
    // If hop[i] timestamp is > 15 minutes EARLIER than hop[i+1] timestamp, flag CLOCK_SKEW_BACKWARD.
    const std::size_t skew_limit = result.has_trusted_boundary
        ? static_cast<std::size_t>(result.injection_hop_index)
        : 0U;
    for (std::size_t i = 0; i < skew_limit && i + 1U < parsed_hops.size(); ++i) {
        const int64_t newer_ts = parsed_hops[i].hop.timestamp_utc;
        const int64_t older_ts = parsed_hops[i + 1U].hop.timestamp_utc;
        if (newer_ts > 0 && older_ts > 0 &&
            (older_ts - newer_ts) > kClockSkewBackwardThresholdSeconds) {
            result.has_clock_skew = true;
            pushUnique(parsed_hops[i].hop.anomaly_flags, "CLOCK_SKEW_BACKWARD");
            pushUnique(result.anomalies, "CLOCK_SKEW_BACKWARD");
        }
    }

    // Move parsed hops into result
    result.hops.reserve(parsed_hops.size());
    for (auto& ih : parsed_hops) {
        result.hops.push_back(std::move(ih.hop));
    }

    // Scope Authentication-Results strictly by RFC 8601 trusted authserv-id
    // AND reject any Authentication-Results positioned below an UntrustedBelowBoundary Received header!
    for (const auto& h : msg.headers) {
        if (h.name_lower != "authentication-results") {
            continue;
        }
        if (first_untrusted_header_index != UINT32_MAX &&
            h.header_index > first_untrusted_header_index) {
            continue;
        }
        auto parsed_ar = parseAuthenticationResultsHeader(h.value_utf8, h.header_index);
        if (!parsed_ar.has_value()) {
            continue;
        }
        if (isTrustedAuthservId(parsed_ar->authserv_id, direct_mailhosts)) {
            result.trusted_auth_results.push_back(std::move(*parsed_ar));
        }
    }

    return result;
}

ReceivedChainResult inferInboundBoundaryWhenUncalibrated(const core::ParsedMessage& msg) {
    ReceivedChainResult result;

    struct IndexedReceived {
        uint32_t header_index = 0;
        core::ReceivedHop hop;
    };
    std::vector<IndexedReceived> parsed_hops;
    uint32_t hop_idx = 0;
    for (const auto& h : msg.headers) {
        if (h.name_lower == "received") {
            parsed_hops.push_back(IndexedReceived{
                h.header_index,
                parseReceivedHeader(h.value_utf8, hop_idx++),
            });
        }
    }
    if (parsed_hops.empty() && !msg.received_hops.empty()) {
        for (const auto& rh : msg.received_hops) {
            parsed_hops.push_back(IndexedReceived{
                rh.hop_index,
                parseReceivedHeader(rh.raw_line_utf8, hop_idx++),
            });
        }
    }

    // Detect non-ARC forwarder markers across headers (same guard as walkReceivedChain).
    detectForwarderMarkers(msg, result);

    // Walk top-down skipping internal/LMTP/no-IP/private-IP delivery hops to find the
    // first externally connected public IPv4/IPv6 peer.
    bool boundary_found = false;
    int64_t earliest_ts = 0;

    for (std::size_t i = 0; i < parsed_hops.size(); ++i) {
        auto& hop = parsed_hops[i].hop;
        if (boundary_found) {
            hop.trust_class = core::TrustClass::UntrustedBelowBoundary;
            continue;
        }
        if (hop.timestamp_utc > 0) {
            earliest_ts = hop.timestamp_utc;
        }
        if (hop.from_ip.empty() || isPrivateOrSpecialIp(hop.from_ip)) {
            hop.trust_class = core::TrustClass::TrustedIngress;
            continue;
        }
        if (isGlobalUnicastIp(hop.from_ip)) {
            boundary_found = true;
            result.has_trusted_boundary = true;
            result.inferred_boundary = true;
            result.injection_hop_index = static_cast<int32_t>(i);
            result.injection_ip = hop.from_ip;
            result.injection_helo = hop.helo;
            result.injection_rdns = hop.rdns;
            result.injection_queue_id = hop.queue_id;
            result.trusted_by_host = hop.by_host;
            result.arrival_date_utc = (hop.timestamp_utc > 0) ? hop.timestamp_utc : earliest_ts;
            hop.trust_class = core::TrustClass::InjectionBoundary;
            pushUnique(result.anomalies, "INFERRED_BOUNDARY_UNCONFIGURED_MAILHOST");
            continue;
        }
        hop.trust_class = core::TrustClass::UntrustedBelowBoundary;
    }

    if (!boundary_found) {
        pushUnique(result.anomalies, "NO_TRUSTED_MAILHOST_CONFIGURED");
        for (auto& ih : parsed_hops) {
            ih.hop.trust_class = core::TrustClass::UntrustedBelowBoundary;
            pushUnique(ih.hop.anomaly_flags, "NO_TRUSTED_MAILHOST_CONFIGURED");
        }
    } else {
        const std::size_t skew_limit = static_cast<std::size_t>(result.injection_hop_index);
        for (std::size_t i = 0; i < skew_limit && i + 1U < parsed_hops.size(); ++i) {
            const int64_t newer_ts = parsed_hops[i].hop.timestamp_utc;
            const int64_t older_ts = parsed_hops[i + 1U].hop.timestamp_utc;
            if (newer_ts > 0 && older_ts > 0 &&
                (older_ts - newer_ts) > kClockSkewBackwardThresholdSeconds) {
                result.has_clock_skew = true;
                pushUnique(parsed_hops[i].hop.anomaly_flags, "CLOCK_SKEW_BACKWARD");
                pushUnique(result.anomalies, "CLOCK_SKEW_BACKWARD");
            }
        }
    }

    result.hops.reserve(parsed_hops.size());
    for (auto& ih : parsed_hops) {
        result.hops.push_back(std::move(ih.hop));
    }
    return result;
}

MailhostCalibrationResult calibrateMailhostsFromSamples(
    const std::vector<core::ParsedMessage>& samples,
    const core::IPslLookup* psl,
    int64_t calibrated_at_utc,
    std::string label) {
    MailhostCalibrationResult out;
    out.sample_count = samples.size();

    if (samples.size() < kMinCalibrationSamples) {
        out.error = "calibration requires at least 5 sample emails";
        return out;
    }

    // Count how many distinct sample emails observe each candidate domain, CIDR, and authserv-id
    // in their topmost trusted ingress hops (index 0 and index 1 if hop 0 is an internal IPv6/no-from hop).
    std::map<std::string, std::size_t> domain_counts;
    std::map<std::string, std::size_t> cidr_counts;
    std::map<std::string, std::size_t> authserv_counts;

    std::vector<std::set<std::string>> sample_domains(samples.size());
    std::vector<std::set<std::string>> sample_cidrs(samples.size());

    for (std::size_t idx = 0; idx < samples.size(); ++idx) {
        const auto& msg = samples[idx];
        std::set<std::string> seen_domains;
        std::set<std::string> seen_cidrs;
        std::set<std::string> seen_authservs;

        std::vector<core::ReceivedHop> hops;
        uint32_t hi = 0;
        for (const auto& h : msg.headers) {
            if (h.name_lower == "received") {
                hops.push_back(parseReceivedHeader(h.value_utf8, hi++));
                if (hops.size() >= 3U) {
                    break;
                }
            } else if (h.name_lower == "authentication-results") {
                if (auto ar = parseAuthenticationResultsHeader(h.value_utf8, h.header_index)) {
                    if (!ar->authserv_id.empty()) {
                        seen_authservs.insert(ar->authserv_id);
                    }
                }
            }
        }
        if (hops.empty()) {
            for (const auto& rh : msg.received_hops) {
                hops.push_back(parseReceivedHeader(rh.raw_line_utf8, hi++));
                if (hops.size() >= 3U) {
                    break;
                }
            }
        }

        // Examine hop 0, and also hop 1 if hop 0 had no from_ip or had a private/special from_ip
        for (std::size_t h_i = 0; h_i < hops.size(); ++h_i) {
            const auto& hop = hops[h_i];
            if (!hop.by_host.empty()) {
                if (tryExtractCanonicalIp(hop.by_host).has_value()) {
                    const std::string cidr = deriveCalibrationCidr(hop.by_host);
                    if (!cidr.empty()) {
                        seen_cidrs.insert(cidr);
                    }
                } else {
                    const std::string dom = deriveCalibrationDomain(hop.by_host, psl);
                    if (!dom.empty()) {
                        seen_domains.insert(dom);
                    }
                }
            }
            // Stop after the first hop that received from a global unicast external IP
            if (!hop.from_ip.empty() && isGlobalUnicastIp(hop.from_ip)) {
                break;
            }
        }

        for (const auto& d : seen_domains) {
            ++domain_counts[d];
        }
        for (const auto& c : seen_cidrs) {
            ++cidr_counts[c];
        }
        for (const auto& a : seen_authservs) {
            ++authserv_counts[a];
        }
        sample_domains[idx] = std::move(seen_domains);
        sample_cidrs[idx] = std::move(seen_cidrs);
    }

    auto meetsConsensus = [&](std::size_t count) -> bool {
        return count * 100U >= samples.size() * static_cast<std::size_t>(kCalibrationConsensusPercent);
    };

    core::MailhostRecord mh;
    mh.kind = core::MailhostKind::DirectIngress;
    mh.label = std::move(label);
    mh.calibrated_at = calibrated_at_utc;

    for (const auto& [dom, cnt] : domain_counts) {
        if (meetsConsensus(cnt)) {
            mh.trusted_domains.push_back(dom);
        }
    }
    for (const auto& [cidr, cnt] : cidr_counts) {
        if (meetsConsensus(cnt)) {
            mh.trusted_cidrs.push_back(cidr);
        }
    }
    for (const auto& [asid, cnt] : authserv_counts) {
        if (meetsConsensus(cnt)) {
            mh.authserv_ids.push_back(asid);
        }
    }

    if (mh.trusted_domains.empty() && mh.trusted_cidrs.empty()) {
        out.error = "no mailhost domain or CIDR reached >= 95% consensus across samples";
        return out;
    }

    std::size_t matched = 0;
    for (std::size_t idx = 0; idx < samples.size(); ++idx) {
        bool hit = false;
        for (const auto& d : mh.trusted_domains) {
            if (sample_domains[idx].count(d) > 0U) {
                hit = true;
                break;
            }
        }
        if (!hit) {
            for (const auto& c : mh.trusted_cidrs) {
                if (sample_cidrs[idx].count(c) > 0U) {
                    hit = true;
                    break;
                }
            }
        }
        if (hit) {
            ++matched;
        }
    }

    out.matched_samples = matched;
    out.consensus_ratio = static_cast<double>(matched) / static_cast<double>(samples.size());
    if (!meetsConsensus(matched)) {
        out.error = "overall matched sample consensus below 95%";
        return out;
    }

    out.ok = true;
    out.mailhost = std::move(mh);
    return out;
}

} // namespace spamsheriff::forensics
