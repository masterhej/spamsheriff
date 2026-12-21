#include "parser/url_extract.h"

#include "core/paths.h"
#include "core/sanitize.h"

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace spamsheriff::parser {

namespace {

bool isAsciiSpace(unsigned char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
}

bool isAsciiAlpha(unsigned char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool isAsciiDigit(unsigned char c) noexcept {
    return c >= '0' && c <= '9';
}

bool isAsciiAlnum(unsigned char c) noexcept {
    return isAsciiAlpha(c) || isAsciiDigit(c);
}

int hexVal(unsigned char c) noexcept {
    if (c >= '0' && c <= '9') return static_cast<int>(c - '0');
    if (c >= 'a' && c <= 'f') return 10 + static_cast<int>(c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + static_cast<int>(c - 'A');
    return -1;
}

std::string_view trimAscii(std::string_view s) noexcept {
    while (!s.empty() && isAsciiSpace(static_cast<unsigned char>(s.front()))) {
        s.remove_prefix(1);
    }
    while (!s.empty() && isAsciiSpace(static_cast<unsigned char>(s.back()))) {
        s.remove_suffix(1);
    }
    return s;
}

bool iequalsAscii(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        unsigned char ca = static_cast<unsigned char>(a[i]);
        unsigned char cb = static_cast<unsigned char>(b[i]);
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
        if (ca != cb) {
            return false;
        }
    }
    return true;
}

bool startsWithIgnoreCase(std::string_view s, std::string_view prefix) noexcept {
    if (s.size() < prefix.size()) {
        return false;
    }
    return iequalsAscii(s.substr(0, prefix.size()), prefix);
}

void appendUtf8Codepoint(std::string& out, uint32_t cp) {
    if (cp == 0U || cp > 0x10FFFFU || (cp >= 0xD800U && cp <= 0xDFFFU)) {
        return;
    }
    if (cp < 0x80U) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800U) {
        out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp < 0x10000U) {
        out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else {
        out.push_back(static_cast<char>(0xF0U | (cp >> 18U)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
}

bool lookupNamedEntity(std::string_view name, uint32_t& cp_out) noexcept {
    struct Named {
        std::string_view name;
        uint32_t cp;
    };
    static constexpr std::array<Named, 21> kEntities = {{
        {"amp", '&'},
        {"lt", '<'},
        {"gt", '>'},
        {"quot", '"'},
        {"apos", '\''},
        {"colon", ':'},
        {"sol", '/'},
        {"bsol", '\\'},
        {"period", '.'},
        {"num", '#'},
        {"quest", '?'},
        {"equals", '='},
        {"commat", '@'},
        {"percnt", '%'},
        {"lowbar", '_'},
        {"hyphen", '-'},
        {"dash", '-'},
        {"ast", '*'},
        {"nbsp", ' '},
        {"tab", '\t'},
        {"newline", '\n'},
    }};
    for (const auto& e : kEntities) {
        if (iequalsAscii(name, e.name)) {
            cp_out = e.cp;
            return true;
        }
    }
    return false;
}

std::string percentDecodeOnce(std::string_view input, bool& changed) {
    changed = false;
    std::string out;
    out.reserve(input.size());
    std::size_t i = 0;
    while (i < input.size()) {
        if (input[i] == '%' && i + 2U < input.size()) {
            const int hi = hexVal(static_cast<unsigned char>(input[i + 1U]));
            const int lo = hexVal(static_cast<unsigned char>(input[i + 2U]));
            if (hi >= 0 && lo >= 0) {
                const uint8_t byte = static_cast<uint8_t>((hi << 4) | lo);
                out.push_back(static_cast<char>(byte));
                i += 3U;
                changed = true;
                continue;
            }
        }
        out.push_back(input[i++]);
    }
    return out;
}

struct ParsedUrlParts {
    std::string scheme;
    std::string authority; // raw authority before credential stripping
    std::string host;
    std::string port;
    std::string path;
    std::string query;
    std::string fragment;
    bool valid = false;
};

ParsedUrlParts splitUrlLoose(std::string_view url) {
    ParsedUrlParts p;
    const std::size_t sep = url.find("://");
    if (sep == std::string_view::npos || sep == 0U || sep > 16U) {
        return p;
    }
    p.scheme = core::toLowerAscii(url.substr(0, sep));
    for (char c : p.scheme) {
        if (!isAsciiAlnum(static_cast<unsigned char>(c)) && c != '+' && c != '-' && c != '.') {
            return ParsedUrlParts{};
        }
    }
    if (p.scheme == "hxxp") {
        p.scheme = "http";
    } else if (p.scheme == "hxxps") {
        p.scheme = "https";
    }
    if (p.scheme != "http" && p.scheme != "https" && p.scheme != "ftp") {
        return ParsedUrlParts{};
    }

    const std::size_t auth_start = sep + 3U;
    std::size_t auth_end = auth_start;
    while (auth_end < url.size() &&
           url[auth_end] != '/' && url[auth_end] != '?' &&
           url[auth_end] != '#' && url[auth_end] != '\\') {
        ++auth_end;
    }
    p.authority = std::string(url.substr(auth_start, auth_end - auth_start));

    // Strip credential decoy (e.g. paypal.com@evil.tld or user:pass@evil.tld)
    std::string_view hostport = p.authority;
    const std::size_t last_at = hostport.rfind('@');
    if (last_at != std::string_view::npos) {
        hostport = hostport.substr(last_at + 1U);
    }

    if (hostport.empty()) {
        return ParsedUrlParts{};
    }

    if (hostport.front() == '[') {
        const std::size_t close_br = hostport.find(']');
        if (close_br == std::string_view::npos) {
            return ParsedUrlParts{};
        }
        p.host = std::string(hostport.substr(0, close_br + 1U));
        if (close_br + 1U < hostport.size() && hostport[close_br + 1U] == ':') {
            p.port = std::string(hostport.substr(close_br + 2U));
        }
    } else {
        const std::size_t colon = hostport.rfind(':');
        if (colon != std::string_view::npos) {
            const std::string_view maybe_port = hostport.substr(colon + 1U);
            bool digits_only = !maybe_port.empty();
            for (char c : maybe_port) {
                if (!isAsciiDigit(static_cast<unsigned char>(c))) {
                    digits_only = false;
                    break;
                }
            }
            if (digits_only) {
                p.host = std::string(hostport.substr(0, colon));
                p.port = std::string(maybe_port);
            } else {
                p.host = std::string(hostport);
            }
        } else {
            p.host = std::string(hostport);
        }
    }

    if (p.host.empty()) {
        return ParsedUrlParts{};
    }

    // Parse path, query, fragment
    std::size_t pos = auth_end;
    const std::size_t hash_pos = url.find('#', pos);
    const std::size_t before_hash = (hash_pos == std::string_view::npos) ? url.size() : hash_pos;
    if (hash_pos != std::string_view::npos) {
        p.fragment = std::string(url.substr(hash_pos + 1U));
    }

    const std::size_t q_pos = url.find('?', pos);
    if (q_pos != std::string_view::npos && q_pos < before_hash) {
        p.path = std::string(url.substr(pos, q_pos - pos));
        p.query = std::string(url.substr(q_pos + 1U, before_hash - (q_pos + 1U)));
    } else {
        p.path = std::string(url.substr(pos, before_hash - pos));
    }

    // Normalize leading backslash to slash in path
    for (char& c : p.path) {
        if (c == '\\') {
            c = '/';
        }
    }
    if (p.path.empty()) {
        p.path = "/";
    } else if (p.path.front() != '/') {
        p.path.insert(p.path.begin(), '/');
    }

    p.valid = true;
    return p;
}

std::optional<std::string> getQueryParam(std::string_view query, std::string_view key) {
    std::size_t pos = 0;
    while (pos <= query.size()) {
        const std::size_t amp = query.find('&', pos);
        const std::string_view pair = (amp == std::string_view::npos)
            ? query.substr(pos)
            : query.substr(pos, amp - pos);
        const std::size_t eq = pair.find('=');
        if (eq != std::string_view::npos) {
            const std::string_view k = pair.substr(0, eq);
            if (iequalsAscii(k, key)) {
                return std::string(pair.substr(eq + 1U));
            }
        }
        if (amp == std::string_view::npos) {
            break;
        }
        pos = amp + 1U;
    }
    return std::nullopt;
}

std::string decodeProofpointV2(std::string_view encoded) {
    std::string mapped;
    mapped.reserve(encoded.size());
    for (char c : encoded) {
        if (c == '-') {
            mapped.push_back('%');
        } else if (c == '_') {
            mapped.push_back('/');
        } else {
            mapped.push_back(c);
        }
    }
    return mapped;
}

std::string decodeProofpointV3(std::string_view path_and_query) {
    const std::size_t start = path_and_query.find("__");
    if (start == std::string_view::npos) {
        return {};
    }
    const std::size_t inner_start = start + 2U;
    const std::size_t end = path_and_query.find("__;", inner_start);
    const std::size_t inner_end =
        (end != std::string_view::npos) ? end : path_and_query.find("__", inner_start);
    if (inner_end == std::string_view::npos || inner_end <= inner_start) {
        return {};
    }
    const std::string_view raw = path_and_query.substr(inner_start, inner_end - inner_start);
    // Proofpoint v3 optionally escapes characters as *XX or **XX; normal URLs appear directly
    std::string out;
    out.reserve(raw.size());
    for (std::size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '*' && i + 1U < raw.size() && raw[i + 1U] == '*') {
            // Skip escape marker if followed by two hex digits
            if (i + 3U < raw.size()) {
                const int hi = hexVal(static_cast<unsigned char>(raw[i + 2U]));
                const int lo = hexVal(static_cast<unsigned char>(raw[i + 3U]));
                if (hi >= 0 && lo >= 0) {
                    out.push_back(static_cast<char>((hi << 4) | lo));
                    i += 3U;
                    continue;
                }
            }
        }
        out.push_back(raw[i]);
    }
    return out;
}

bool hostMatchesSuffix(std::string_view host_lower, std::string_view suffix_lower) noexcept {
    if (host_lower == suffix_lower) {
        return true;
    }
    if (host_lower.size() > suffix_lower.size()) {
        const std::size_t diff = host_lower.size() - suffix_lower.size();
        return host_lower[diff - 1U] == '.' && host_lower.substr(diff) == suffix_lower;
    }
    return false;
}

// Decode only until the scheme is visible. Keep query separators inside
// nested redirect targets escaped until the corresponding wrapper is parsed.
void revealScheme(std::string& value, std::size_t& rounds_left) {
    while (rounds_left != 0 && value.find("://") > 16U &&
           value.find('%') != std::string::npos) {
        bool changed = false;
        auto next = percentDecodeOnce(value, changed);
        if (!changed) {
            break;
        }
        --rounds_left;
        value = stripZeroWidthAndControl(next);
    }
}

std::string unwrapStaticRedirectors(std::string url, std::size_t& rounds_left) {
    constexpr std::size_t kMaxUnwrapHops = 5U;
    for (std::size_t hop = 0; hop < kMaxUnwrapHops; ++hop) {
        const ParsedUrlParts parts = splitUrlLoose(url);
        if (!parts.valid) {
            break;
        }
        const std::string host_lower = core::toLowerAscii(parts.host);
        const std::string path_lower = core::toLowerAscii(parts.path);

        std::optional<std::string> candidate;

        // Microsoft SafeLinks: *.safelinks.protection.outlook.com/?url=...
        if (hostMatchesSuffix(host_lower, "safelinks.protection.outlook.com")) {
            if (auto u = getQueryParam(parts.query, "url")) {
                candidate = std::move(*u);
            }
        }
        // Proofpoint URL Defense v1, v2, v3
        else if (hostMatchesSuffix(host_lower, "urldefense.proofpoint.com") ||
                 hostMatchesSuffix(host_lower, "urldefense.com")) {
            if (path_lower.rfind("/v3/", 0) == 0U) {
                std::string full_pq = parts.path;
                if (!parts.query.empty()) {
                    full_pq.push_back('?');
                    full_pq.append(parts.query);
                }
                std::string v3 = decodeProofpointV3(full_pq);
                if (!v3.empty()) {
                    candidate = std::move(v3);
                }
            } else if (path_lower.rfind("/v2/url", 0) == 0U) {
                if (auto u = getQueryParam(parts.query, "u")) {
                    candidate = decodeProofpointV2(*u);
                }
            } else if (path_lower.rfind("/v1/url", 0) == 0U) {
                if (auto u = getQueryParam(parts.query, "u")) {
                    candidate = std::move(*u);
                }
            }
        }
        // Google open redirector: google.com/url?q=... or ?url=...
        else if ((host_lower == "google.com" || host_lower == "www.google.com") &&
                 (path_lower == "/url" || path_lower.rfind("/url/", 0) == 0U)) {
            if (auto q = getQueryParam(parts.query, "q")) {
                candidate = std::move(*q);
            } else if (auto u = getQueryParam(parts.query, "url")) {
                candidate = std::move(*u);
            }
        }
        // Facebook outbound redirector: l.facebook.com/l.php?u=...
        else if ((host_lower == "l.facebook.com" || host_lower == "lm.facebook.com") &&
                 path_lower == "/l.php") {
            if (auto u = getQueryParam(parts.query, "u")) {
                candidate = std::move(*u);
            }
        }

        if (!candidate.has_value()) {
            break;
        }
        std::string unwrapped = stripZeroWidthAndControl(decodeHtmlEntities(*candidate));
        auto remaining = rounds_left;
        revealScheme(unwrapped, remaining);
        const std::string_view trimmed = trimAscii(unwrapped);
        if (trimmed.empty() || trimmed == url) {
            break;
        }
        if (startsWithIgnoreCase(trimmed, "http://") ||
            startsWithIgnoreCase(trimmed, "https://") ||
            startsWithIgnoreCase(trimmed, "hxxp://") ||
            startsWithIgnoreCase(trimmed, "hxxps://")) {
            rounds_left = remaining;
            url = std::string(trimmed);
            continue;
        }
        break;
    }
    return url;
}

std::string resolveRelativeUrl(std::string_view raw, std::string_view base_url) {
    if (raw.empty()) {
        return {};
    }
    if (startsWithIgnoreCase(raw, "http://") ||
        startsWithIgnoreCase(raw, "https://") ||
        startsWithIgnoreCase(raw, "ftp://") ||
        startsWithIgnoreCase(raw, "hxxp://") ||
        startsWithIgnoreCase(raw, "hxxps://")) {
        return std::string(raw);
    }

    // Protocol-relative URL: //evil.tld/path
    if (raw.size() >= 2U && raw[0] == '/' && raw[1] == '/') {
        std::string scheme = "https";
        if (!base_url.empty()) {
            const ParsedUrlParts bp = splitUrlLoose(base_url);
            if (bp.valid) {
                scheme = bp.scheme;
            }
        }
        return scheme + ":" + std::string(raw);
    }

    // Bare www.domain.tld/...
    if (startsWithIgnoreCase(raw, "www.")) {
        return "http://" + std::string(raw);
    }

    if (base_url.empty()) {
        return std::string(raw);
    }

    // Reject non-HTTP schemes (mailto:, javascript:, tel:, data:, cid:, #fragment)
    if (raw.front() == '#') {
        return {};
    }
    const std::size_t colon = raw.find(':');
    const std::size_t slash = raw.find('/');
    if (colon != std::string_view::npos && (slash == std::string_view::npos || colon < slash)) {
        // Has an explicit non-http scheme
        return {};
    }

    const ParsedUrlParts bp = splitUrlLoose(base_url);
    if (!bp.valid) {
        return std::string(raw);
    }

    std::string origin = bp.scheme + "://" + bp.host;
    if (!bp.port.empty()) {
        origin.push_back(':');
        origin.append(bp.port);
    }

    if (raw.front() == '/') {
        return origin + std::string(raw);
    }
    if (raw.front() == '?') {
        return origin + bp.path + std::string(raw);
    }

    // Relative path against base directory
    std::string base_dir = bp.path;
    const std::size_t last_slash = base_dir.rfind('/');
    if (last_slash != std::string::npos) {
        base_dir.resize(last_slash + 1U);
    } else {
        base_dir = "/";
    }
    return origin + base_dir + std::string(raw);
}

bool isUuidSegment(std::string_view seg) noexcept {
    if (seg.size() != 36U) {
        return false;
    }
    for (std::size_t i = 0; i < 36U; ++i) {
        const char c = seg[i];
        if (i == 8U || i == 13U || i == 18U || i == 23U) {
            if (c != '-') {
                return false;
            }
        } else if (hexVal(static_cast<unsigned char>(c)) < 0) {
            return false;
        }
    }
    return true;
}

bool isAllDigits(std::string_view seg) noexcept {
    if (seg.empty()) {
        return false;
    }
    for (char c : seg) {
        if (!isAsciiDigit(static_cast<unsigned char>(c))) {
            return false;
        }
    }
    return true;
}

bool isHighEntropyOrHexToken(std::string_view seg) noexcept {
    if (seg.size() < 12U) {
        return false;
    }
    // Preserve obvious human words / filenames with normal extensions like "verification.html"
    if (seg.find('.') != std::string_view::npos) {
        return false;
    }
    std::size_t digits = 0;
    std::size_t hex_chars = 0;
    std::size_t letters = 0;
    for (unsigned char c : seg) {
        if (isAsciiDigit(c)) {
            ++digits;
            ++hex_chars;
        } else if ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
            ++letters;
            ++hex_chars;
        } else if (isAsciiAlpha(c)) {
            ++letters;
        }
    }
    if (hex_chars == seg.size() && digits > 0U) {
        return true;
    }
    if (digits > 0U && letters > 0U && core::shannonEntropy(seg) > 3.1) {
        return true;
    }
    if (seg.size() >= 20U && core::shannonEntropy(seg) > 3.5) {
        return true;
    }
    return false;
}

// Extracts target URL from a <meta http-equiv="refresh" content="5; url=https://..."> content attribute.
std::optional<std::string> parseMetaRefreshUrl(std::string_view content) {
    const std::string lower = core::toLowerAscii(content);
    const std::size_t url_pos = lower.find("url");
    if (url_pos == std::string::npos) {
        return std::nullopt;
    }
    std::size_t pos = url_pos + 3U;
    while (pos < content.size() && isAsciiSpace(static_cast<unsigned char>(content[pos]))) {
        ++pos;
    }
    if (pos >= content.size() || content[pos] != '=') {
        return std::nullopt;
    }
    ++pos;
    while (pos < content.size() && isAsciiSpace(static_cast<unsigned char>(content[pos]))) {
        ++pos;
    }
    if (pos >= content.size()) {
        return std::nullopt;
    }
    if (content[pos] == '\'' || content[pos] == '"') {
        const char quote = content[pos++];
        const std::size_t close_q = content.find(quote, pos);
        const std::string_view val = (close_q == std::string_view::npos)
            ? content.substr(pos)
            : content.substr(pos, close_q - pos);
        return std::string(trimAscii(val));
    }
    std::size_t end = pos;
    while (end < content.size() && content[end] != ';' &&
           !isAsciiSpace(static_cast<unsigned char>(content[end]))) {
        ++end;
    }
    return std::string(trimAscii(content.substr(pos, end - pos)));
}

// Decodes a data:text/html[;charset=...][;base64],<payload> URI if valid and within byte budget.
std::optional<std::string> decodeDataTextHtml(
    std::string_view uri,
    std::size_t remaining_budget,
    bool& truncated_budget) {
    truncated_budget = false;
    const std::size_t comma = uri.find(',');
    if (comma == std::string_view::npos) {
        return std::nullopt;
    }
    const std::string_view meta = uri.substr(0, comma);
    const std::string meta_lower = core::toLowerAscii(meta);
    if (meta_lower.rfind("data:text/html", 0) != 0U) {
        return std::nullopt;
    }
    const bool is_base64 = (meta_lower.find(";base64") != std::string::npos);
    const std::string_view payload = uri.substr(comma + 1U);

    if (is_base64) {
        // Upper bound check before decoding to avoid huge allocations
        const std::size_t approx_decoded = (payload.size() / 4U) * 3U + 3U;
        if (approx_decoded > remaining_budget + 1024U) {
            truncated_budget = true;
            return std::nullopt;
        }
        auto decoded_bytes = core::base64Decode(payload);
        if (!decoded_bytes.has_value()) {
            return std::nullopt;
        }
        if (decoded_bytes->size() > remaining_budget) {
            truncated_budget = true;
            return std::nullopt;
        }
        return std::string(
            reinterpret_cast<const char*>(decoded_bytes->data()), decoded_bytes->size());
    }

    if (payload.size() > 3U * remaining_budget) {
        truncated_budget = true;
        return std::nullopt;
    }
    std::string decoded = percentDecodeBounded(payload, 1U);
    if (decoded.size() > remaining_budget) {
        truncated_budget = true;
        return std::nullopt;
    }
    return decoded;
}

std::string trimTrailingUrlPunctuation(std::string_view raw) {
    const auto opens = std::count(raw.begin(), raw.end(), '(');
    auto closes = std::count(raw.begin(), raw.end(), ')');
    while (!raw.empty()) {
        const char back = raw.back();
        if (back == '.' || back == ',' || back == ';' || back == ':' ||
            back == '!' || back == '?' || back == '"' || back == '\'' ||
            back == '<' || back == '>' || back == ']' || back == '}') {
            raw.remove_suffix(1);
            continue;
        }
        if (back == ')' && closes > opens) {
            --closes;
            raw.remove_suffix(1);
            continue;
        }
        break;
    }
    return std::string(raw);
}

bool isPlainUrlChar(unsigned char c) noexcept {
    if (c <= 0x20U || c == 0x7FU) {
        return false;
    }
    if (c == '<' || c == '>' || c == '"' || c == '\'' || c == '`' || c == '{' || c == '}') {
        return false;
    }
    return true;
}

// Advance a single cursor for all prefixes. Searching separately for the
// next "www." and the next scheme rescans the tail for every repeated link.
template<class Emit>
void scanTextLinks(std::string_view text, bool script, Emit emit) {
    std::size_t pos = 0;
    while (pos < text.size()) {
        pos = text.find_first_of(":wWhHdD", pos);
        if (pos == std::string_view::npos) {
            break;
        }
        const auto rest = text.substr(pos);
        std::size_t start = pos;
        if (rest.starts_with("://")) {
            while (start > 0 && isAsciiAlnum(static_cast<unsigned char>(text[start - 1U]))) {
                --start;
            }
            pos += 3U;
        } else if (startsWithIgnoreCase(rest, "www.") &&
                   (pos == 0 || (!isAsciiAlnum(static_cast<unsigned char>(text[pos - 1U])) &&
                                 text[pos - 1U] != '/'))) {
            pos += 4U;
        } else if (startsWithIgnoreCase(rest, "https%") || startsWithIgnoreCase(rest, "http%") ||
                   startsWithIgnoreCase(rest, "https&") || startsWithIgnoreCase(rest, "http&") ||
                   startsWithIgnoreCase(rest, "data:text/html") ||
                   startsWithIgnoreCase(rest, "data%")) {
            ++pos;
        } else {
            ++pos;
            continue;
        }
        while (pos < text.size() && isPlainUrlChar(static_cast<unsigned char>(text[pos])) &&
               (!script || text[pos] != ')')) {
            ++pos;
        }
        emit(trimTrailingUrlPunctuation(text.substr(start, pos - start)));
    }
}

} // namespace

struct UrlExtractor::InternalState {
    std::unordered_set<std::string> seen_canonical;
};

std::string decodeHtmlEntities(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    std::size_t i = 0;

    while (i < input.size()) {
        if (input[i] != '&') {
            out.push_back(input[i++]);
            continue;
        }

        if (i + 2U < input.size() && input[i + 1U] == '#') {
            std::size_t p = i + 2U;
            bool is_hex = false;
            if (p < input.size() && (input[p] == 'x' || input[p] == 'X')) {
                is_hex = true;
                ++p;
            }
            const std::size_t digits_start = p;
            uint64_t val = 0;
            while (p < input.size() && (p - digits_start) < 8U) {
                const unsigned char ch = static_cast<unsigned char>(input[p]);
                int d = -1;
                if (is_hex) {
                    d = hexVal(ch);
                } else if (isAsciiDigit(ch)) {
                    d = static_cast<int>(ch - '0');
                }
                if (d < 0) {
                    break;
                }
                val = val * (is_hex ? 16U : 10U) + static_cast<uint64_t>(d);
                ++p;
            }
            if (p > digits_start && val > 0U && val <= 0x10FFFFU) {
                if (p < input.size() && input[p] == ';') {
                    ++p;
                }
                appendUtf8Codepoint(out, static_cast<uint32_t>(val));
                i = p;
                continue;
            }
        } else {
            // Named entity: &name;
            std::size_t p = i + 1U;
            while (p < input.size() && (p - i) <= 16U &&
                   isAsciiAlpha(static_cast<unsigned char>(input[p]))) {
                ++p;
            }
            if (p > i + 1U && p < input.size() && input[p] == ';') {
                uint32_t cp = 0;
                if (lookupNamedEntity(input.substr(i + 1U, p - (i + 1U)), cp)) {
                    appendUtf8Codepoint(out, cp);
                    i = p + 1U;
                    continue;
                }
            }
        }

        out.push_back(input[i++]);
    }
    return out;
}

std::string stripZeroWidthAndControl(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    std::size_t i = 0;
    const std::size_t n = input.size();

    while (i < n) {
        const uint8_t b0 = static_cast<uint8_t>(input[i]);

        // ASCII control chars (0x00..0x1F, 0x7F)
        if (b0 < 0x20U || b0 == 0x7FU) {
            ++i;
            continue;
        }
        // 2-byte UTF-8: U+00AD (C2 AD), U+034F (CD 8F)
        if (i + 1U < n) {
            const uint8_t b1 = static_cast<uint8_t>(input[i + 1U]);
            if ((b0 == 0xC2U && b1 == 0xADU) || (b0 == 0xCDU && b1 == 0x8FU)) {
                i += 2U;
                continue;
            }
        }
        // 3-byte UTF-8: U+200B..U+200F, U+202A..U+202E, U+2060..U+2069, U+FEFF
        if (i + 2U < n) {
            const uint8_t b1 = static_cast<uint8_t>(input[i + 1U]);
            const uint8_t b2 = static_cast<uint8_t>(input[i + 2U]);
            if (b0 == 0xE2U && b1 == 0x80U &&
                ((b2 >= 0x8BU && b2 <= 0x8FU) || (b2 >= 0xAAU && b2 <= 0xAEU))) {
                i += 3U;
                continue;
            }
            if (b0 == 0xE2U && b1 == 0x81U && b2 >= 0xA0U && b2 <= 0xA9U) {
                i += 3U;
                continue;
            }
            if (b0 == 0xEFU && b1 == 0xBBU && b2 == 0xBFU) {
                i += 3U;
                continue;
            }
        }

        out.push_back(input[i++]);
    }
    return out;
}

std::string percentDecodeBounded(std::string_view input, std::size_t max_rounds) {
    max_rounds = std::min(max_rounds, kMaxPercentDecodeRounds);
    std::string cur(input);
    for (std::size_t r = 0; r < max_rounds; ++r) {
        bool changed = false;
        std::string next = percentDecodeOnce(cur, changed);
        cur = std::move(next);
        if (!changed) {
            break;
        }
    }
    return cur;
}

std::optional<std::string> normalizeObfuscatedIpv4(std::string_view host) {
    if (host.empty()) {
        return std::nullopt;
    }
    if (host.back() == '.') {
        host.remove_suffix(1);
    }
    if (host.empty()) {
        return std::nullopt;
    }

    std::vector<std::string_view> parts;
    std::size_t pos = 0;
    while (pos <= host.size()) {
        const std::size_t dot = host.find('.', pos);
        const std::string_view part = (dot == std::string_view::npos)
            ? host.substr(pos)
            : host.substr(pos, dot - pos);
        if (part.empty()) {
            return std::nullopt;
        }
        parts.push_back(part);
        if (parts.size() > 4U) {
            return std::nullopt;
        }
        if (dot == std::string_view::npos) {
            break;
        }
        pos = dot + 1U;
    }

    std::array<uint64_t, 4> vals{};
    for (std::size_t i = 0; i < parts.size(); ++i) {
        const std::string_view p = parts[i];
        uint64_t base = 10U;
        std::size_t idx = 0;

        if (p.size() >= 2U && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
            base = 16U;
            idx = 2U;
            if (idx >= p.size()) {
                return std::nullopt;
            }
        } else if (p.size() >= 2U && p[0] == '0') {
            base = 8U;
            idx = 1U;
        }

        uint64_t v = 0;
        for (; idx < p.size(); ++idx) {
            const int d = hexVal(static_cast<unsigned char>(p[idx]));
            if (d < 0 || static_cast<uint64_t>(d) >= base) {
                return std::nullopt;
            }
            v = v * base + static_cast<uint64_t>(d);
            if (v > 0xFFFFFFFFULL) {
                return std::nullopt;
            }
        }
        vals[i] = v;
    }

    // Validate bounds per WHATWG / inet_aton IPv4 literal rules
    const std::size_t n = parts.size();
    for (std::size_t i = 0; i + 1U < n; ++i) {
        if (vals[i] > 0xFFULL) {
            return std::nullopt;
        }
    }
    const uint64_t last_max =
        (n == 1U) ? 0xFFFFFFFFULL :
        (n == 2U) ? 0x00FFFFFFULL :
        (n == 3U) ? 0x0000FFFFULL : 0x000000FFULL;
    if (vals[n - 1U] > last_max) {
        return std::nullopt;
    }

    uint32_t ip = static_cast<uint32_t>(vals[n - 1U]);
    for (std::size_t i = 0; i + 1U < n; ++i) {
        ip |= static_cast<uint32_t>(vals[i] << (8U * (3U - i)));
    }

    return std::to_string((ip >> 24U) & 0xFFU) + "." +
           std::to_string((ip >> 16U) & 0xFFU) + "." +
           std::to_string((ip >> 8U) & 0xFFU) + "." +
           std::to_string(ip & 0xFFU);
}

std::string buildUrlPathTemplate(std::string_view path) {
    if (path.empty()) {
        return "/";
    }
    std::string out;
    out.reserve(path.size());
    std::size_t pos = 0;
    while (pos < path.size()) {
        while (pos < path.size() && path[pos] == '/') {
            ++pos;
        }
        if (pos >= path.size()) {
            break;
        }
        const std::size_t next = path.find('/', pos);
        const std::size_t end = (next == std::string_view::npos) ? path.size() : next;
        const std::string_view seg = path.substr(pos, end - pos);

        out.push_back('/');
        if (isUuidSegment(seg)) {
            out.append("{uuid}");
        } else if (isAllDigits(seg)) {
            out.append("{id}");
        } else if (isHighEntropyOrHexToken(seg)) {
            out.append("{token}");
        } else {
            out.append(core::toLowerAscii(seg));
        }
        pos = end;
    }
    if (out.empty()) {
        out = "/";
    }
    return out;
}

bool UrlExtractor::loadDefaultBenignDomains(std::string* error) {
    const auto path = core::resolveAssetPath("benign_domains.txt");
    if (!path.has_value()) {
        if (error != nullptr) {
            *error = "could not resolve data/benign_domains.txt";
        }
        return false;
    }
    return loadBenignDomainsFromFile(*path, error);
}

bool UrlExtractor::loadBenignDomainsFromFile(
    const std::filesystem::path& path,
    std::string* error) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
        if (error != nullptr) {
            *error = "failed to open benign domains file: " + path.string();
        }
        return false;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    loadBenignDomainsFromString(oss.str());
    return true;
}

void UrlExtractor::loadBenignDomainsFromString(std::string_view content) {
    benign_domains_.clear();
    std::size_t pos = 0;
    while (pos < content.size()) {
        const std::size_t nl = content.find('\n', pos);
        const std::size_t end = (nl == std::string_view::npos) ? content.size() : nl;
        std::string_view line = content.substr(pos, end - pos);
        const std::size_t comment = line.find('#');
        if (comment != std::string_view::npos) {
            line = line.substr(0, comment);
        }
        line = trimAscii(line);
        if (!line.empty()) {
            std::string lower = core::toLowerAscii(line);
            if (!lower.empty() && lower.back() == '.') {
                lower.pop_back();
            }
            if (!lower.empty()) {
                benign_domains_.insert(std::move(lower));
            }
        }
        if (nl == std::string_view::npos) {
            break;
        }
        pos = nl + 1U;
    }
}

bool UrlExtractor::isBenignDomain(std::string_view host_ascii) const {
    if (host_ascii.empty() || benign_domains_.empty()) {
        return false;
    }
    std::string lower = core::toLowerAscii(host_ascii);
    if (!lower.empty() && lower.back() == '.') {
        lower.pop_back();
    }
    if (benign_domains_.find(lower) != benign_domains_.end()) {
        return true;
    }
    // Check parent suffixes (e.g. "sub.w3.org" matches "w3.org", while
    // "storage.googleapis.com" does NOT match "fonts.googleapis.com").
    std::size_t dot = lower.find('.');
    while (dot != std::string::npos && dot + 1U < lower.size()) {
        const std::string suffix = lower.substr(dot + 1U);
        if (benign_domains_.find(suffix) != benign_domains_.end()) {
            return true;
        }
        dot = lower.find('.', dot + 1U);
    }
    return false;
}

std::optional<core::ExtractedUrl> UrlExtractor::normalizeUrl(
    std::string_view raw_url,
    std::string_view source_context,
    std::string_view base_url,
    const core::IPslLookup* psl,
    const std::vector<std::string>& user_identities) const {
    if (raw_url.empty()) {
        return std::nullopt;
    }

    // 1. Decode HTML entities and strip zero-width / control chars
    std::string cleaned = stripZeroWidthAndControl(decodeHtmlEntities(raw_url));
    cleaned = std::string(trimAscii(cleaned));
    if (cleaned.empty()) {
        return std::nullopt;
    }

    std::size_t rounds_left = kMaxPercentDecodeRounds;
    revealScheme(cleaned, rounds_left);

    // 2. Resolve relative URLs against <base href>
    std::string resolved = resolveRelativeUrl(cleaned, base_url);
    if (resolved.empty()) {
        return std::nullopt;
    }

    // 3. Unwrap static open-redirectors (SafeLinks, Proofpoint URLDefense, Google /url?q=)
    resolved = unwrapStaticRedirectors(std::move(resolved), rounds_left);

    // 4. Split scheme, authority (stripping credential decoys), host, port, path, query
    ParsedUrlParts parts = splitUrlLoose(resolved);
    if (!parts.valid) {
        return std::nullopt;
    }

    // Percent-decode obfuscated host & path (<= 3 rounds)
    std::string decoded_host = stripZeroWidthAndControl(
        percentDecodeBounded(parts.host, rounds_left));
    if (const auto at = decoded_host.rfind('@'); at != std::string::npos) {
        decoded_host.erase(0, at + 1U);
    }
    std::string decoded_path = stripZeroWidthAndControl(
        percentDecodeBounded(parts.path, rounds_left));
    if (decoded_path.empty() || decoded_path.front() != '/') {
        decoded_path.insert(decoded_path.begin(), '/');
    }
    auto stripUnbalancedSuffix = [](std::string& s, std::size_t min_len) {
        auto unbalanced = [&](char open_c, char close_c) {
            return std::count(s.begin(), s.end(), close_c) > std::count(s.begin(), s.end(), open_c);
        };
        while (s.size() > min_len) {
            const char b = s.back();
            if ((b == ']' && unbalanced('[', ']')) ||
                (b == ')' && unbalanced('(', ')')) ||
                (b == '}' && unbalanced('{', '}')) ||
                (b == '>' && unbalanced('<', '>'))) {
                s.pop_back();
                continue;
            }
            break;
        }
    };
    if (parts.query.empty()) {
        stripUnbalancedSuffix(decoded_path, 1U);
    } else {
        stripUnbalancedSuffix(parts.query, 0U);
    }

    core::ExtractedUrl out;
    out.raw_url = core::sanitizeUtf8(raw_url);
    out.source_context = core::sanitizeUtf8(source_context);

    // 5. Check IPv6 bracket literal, then obfuscated IPv4 literal, then IDNA2008 domain
    if (decoded_host.size() >= 3U && decoded_host.front() == '[' && decoded_host.back() == ']') {
        const std::string inner = decoded_host.substr(1U, decoded_host.size() - 2U);
        in6_addr addr6{};
        if (::inet_pton(AF_INET6, inner.c_str(), &addr6) != 1) {
            return std::nullopt;
        }
        char buf[INET6_ADDRSTRLEN]{};
        if (::inet_ntop(AF_INET6, &addr6, buf, sizeof(buf)) == nullptr) {
            return std::nullopt;
        }
        out.is_ip_literal = true;
        out.host_ascii = buf;
    } else if (auto ipv4 = normalizeObfuscatedIpv4(decoded_host)) {
        out.is_ip_literal = true;
        out.host_ascii = *ipv4;
    } else {
        const auto canon = core::canonicalizeDomain(decoded_host);
        if (!canon.valid || canon.ascii_domain.empty()) {
            return std::nullopt;
        }
        // Reject single-label non-localhost hostnames without dots unless it's localhost
        if (canon.ascii_domain.find('.') == std::string::npos &&
            canon.ascii_domain != "localhost") {
            return std::nullopt;
        }
        out.host_ascii = canon.ascii_domain;
        out.is_homoglyph = canon.mixed_script_homoglyph;
        if (psl != nullptr) {
            out.etld_plus_one = psl->registrableDomain(out.host_ascii);
            const auto canary = core::detectCanaryDomain(out.host_ascii, *psl, user_identities);
            out.is_canary = canary.is_canary;
        }
        out.is_benign = isBenignDomain(out.host_ascii);
    }

    // 6. Build canonical URL (without credential decoy, with normalized host and default port stripped)
    std::string canonical = parts.scheme + "://";
    if (out.is_ip_literal && out.host_ascii.find(':') != std::string::npos) {
        canonical.push_back('[');
        canonical.append(out.host_ascii);
        canonical.push_back(']');
    } else {
        canonical.append(out.host_ascii);
    }
    const bool default_port =
        (parts.scheme == "http" && parts.port == "80") ||
        (parts.scheme == "https" && parts.port == "443");
    if (!parts.port.empty() && !default_port) {
        canonical.push_back(':');
        canonical.append(parts.port);
    }
    canonical.append(decoded_path);
    if (!parts.query.empty()) {
        canonical.push_back('?');
        canonical.append(parts.query);
    }

    out.canonical_url = core::sanitizeUtf8(canonical);
    out.path_template = core::sanitizeUtf8(buildUrlPathTemplate(decoded_path));
    return out;
}

void UrlExtractor::handleCandidateValue(
    std::string_view raw_value,
    std::string_view source_context,
    std::string_view base_url,
    const UrlExtractOptions& opts,
    std::size_t smuggling_depth,
    InternalState& state,
    UrlExtractOutput& out) const {
    if (raw_value.empty()) {
        return;
    }

    const std::string decoded = stripZeroWidthAndControl(decodeHtmlEntities(raw_value));
    std::string_view trimmed = trimAscii(decoded);
    if (trimmed.empty()) {
        return;
    }

    // Reveal encoded data URI metadata without spending the payload's decode
    // budget or changing the original candidate used by normalizeUrl.
    std::string data_uri;
    if (trimmed.front() == '%' || trimmed.front() == 'd' || trimmed.front() == 'D') {
        const auto meta = trimmed.substr(0, trimmed.find(','));
        if (meta.find('%') != std::string_view::npos) {
            data_uri = stripZeroWidthAndControl(percentDecodeBounded(meta));
            data_uri.append(trimmed.substr(meta.size()));
            trimmed = trimAscii(data_uri);
        }
    }

    // Detect inline images (cid: / data:image/)
    if (startsWithIgnoreCase(trimmed, "cid:") ||
        startsWithIgnoreCase(trimmed, "data:image/")) {
        out.has_inline_image = true;
        return;
    }

    // Recursive static HTML smuggling: data:text/html[;charset=...][;base64],...
    if (startsWithIgnoreCase(trimmed, "data:text/html")) {
        out.html_smuggling_detected = true;
        if (smuggling_depth >= kMaxHtmlSmugglingDepth) {
            out.warnings.emplace_back("html_smuggling_max_depth_exceeded");
            return;
        }
        if (out.smuggling_bytes_used >= kMaxHtmlSmugglingBytes) {
            out.warnings.emplace_back("html_smuggling_max_bytes_exceeded");
            return;
        }
        bool over_budget = false;
        const std::size_t rem = kMaxHtmlSmugglingBytes - out.smuggling_bytes_used;
        auto smuggled_html = decodeDataTextHtml(trimmed, rem, over_budget);
        if (over_budget) {
            out.warnings.emplace_back("html_smuggling_max_bytes_exceeded");
            return;
        }
        if (smuggled_html.has_value() && !smuggled_html->empty()) {
            out.smuggling_bytes_used += smuggled_html->size();
            extractFromHtmlRecursive(
                *smuggled_html,
                "html_smuggling",
                opts,
                smuggling_depth + 1U,
                state,
                out);
        }
        return;
    }

    if (out.urls.size() >= std::min(opts.max_urls, kMaxExtractedUrls)) {
        out.hit_url_cap = true;
        return;
    }

    static const std::vector<std::string> kEmptyIds;
    const auto& ids = (opts.user_identities != nullptr) ? *opts.user_identities : kEmptyIds;

    auto normalized = normalizeUrl(raw_value, source_context, base_url, opts.psl, ids);
    if (!normalized.has_value()) {
        return;
    }
    if (normalized->is_benign && !opts.include_benign) {
        return;
    }
    if (state.seen_canonical.insert(normalized->canonical_url).second) {
        out.urls.push_back(std::move(*normalized));
    }
}

void UrlExtractor::extractFromCssText(
    std::string_view css,
    std::string_view source_context,
    std::string_view base_url,
    const UrlExtractOptions& opts,
    std::size_t smuggling_depth,
    InternalState& state,
    UrlExtractOutput& out) const {
    std::size_t pos = 0;
    while (pos < css.size()) {
        // Case-insensitive search for "url("
        std::size_t found = std::string_view::npos;
        for (std::size_t i = pos; i + 4U <= css.size(); ++i) {
            if ((css[i] == 'u' || css[i] == 'U') &&
                (css[i + 1U] == 'r' || css[i + 1U] == 'R') &&
                (css[i + 2U] == 'l' || css[i + 2U] == 'L')) {
                std::size_t p = i + 3U;
                while (p < css.size() && isAsciiSpace(static_cast<unsigned char>(css[p]))) {
                    ++p;
                }
                if (p < css.size() && css[p] == '(') {
                    found = p + 1U;
                    break;
                }
            }
        }
        if (found == std::string_view::npos) {
            break;
        }
        pos = found;
        while (pos < css.size() && isAsciiSpace(static_cast<unsigned char>(css[pos]))) {
            ++pos;
        }
        if (pos >= css.size()) {
            break;
        }

        std::string_view val;
        if (css[pos] == '"' || css[pos] == '\'') {
            const char q = css[pos++];
            const std::size_t start = pos;
            while (pos < css.size() && css[pos] != q) {
                if (css[pos] == '\\' && pos + 1U < css.size()) {
                    pos += 2U;
                } else {
                    ++pos;
                }
            }
            val = css.substr(start, pos - start);
            if (pos < css.size()) {
                ++pos;
            }
        } else {
            const std::size_t start = pos;
            while (pos < css.size() && css[pos] != ')' &&
                   !isAsciiSpace(static_cast<unsigned char>(css[pos]))) {
                ++pos;
            }
            val = css.substr(start, pos - start);
        }

        handleCandidateValue(
            val, source_context, base_url, opts,
            smuggling_depth, state, out);
    }
}

void UrlExtractor::extractFromHtmlRecursive(
    std::string_view html,
    std::string_view source_context,
    const UrlExtractOptions& opts,
    std::size_t smuggling_depth,
    InternalState& state,
    UrlExtractOutput& out) const {
    std::string base_url;
    std::size_t pos = 0;
    const std::size_t n = html.size();

    while (pos < n) {
        const std::size_t lt = html.find('<', pos);
        const std::size_t text_end = (lt == std::string_view::npos) ? n : lt;

        auto emit = [&](std::string_view candidate) {
            handleCandidateValue(candidate, source_context, base_url, opts,
                                 smuggling_depth, state, out);
        };
        scanTextLinks(html.substr(pos, text_end - pos), false, emit);

        if (lt == std::string_view::npos) {
            break;
        }
        pos = lt + 1U;
        if (pos >= n) {
            break;
        }

        // Skip HTML comments <!-- ... -->
        if (pos + 2U < n && html[pos] == '!' && html[pos + 1U] == '-' && html[pos + 2U] == '-') {
            const std::size_t end_c = html.find("-->", pos + 3U);
            pos = (end_c == std::string_view::npos) ? n : (end_c + 3U);
            continue;
        }

        // Skip closing tags or declarations
        if (html[pos] == '/' || html[pos] == '!' || html[pos] == '?') {
            const std::size_t gt = html.find('>', pos);
            pos = (gt == std::string_view::npos) ? n : (gt + 1U);
            continue;
        }

        // Read tag name
        const std::size_t name_start = pos;
        while (pos < n && (isAsciiAlnum(static_cast<unsigned char>(html[pos])) ||
                           html[pos] == '-' || html[pos] == ':' || html[pos] == '_')) {
            ++pos;
        }
        const std::string tag_lower = core::toLowerAscii(html.substr(name_start, pos - name_start));

        // Parse tag attributes linearly until '>'
        std::string meta_http_equiv;
        std::string meta_content;

        while (pos < n) {
            while (pos < n && isAsciiSpace(static_cast<unsigned char>(html[pos]))) {
                ++pos;
            }
            if (pos >= n) {
                break;
            }
            if (html[pos] == '>') {
                ++pos;
                break;
            }
            if (html[pos] == '/') {
                ++pos;
                continue;
            }

            // Attribute name
            const std::size_t an_start = pos;
            while (pos < n && !isAsciiSpace(static_cast<unsigned char>(html[pos])) &&
                   html[pos] != '=' && html[pos] != '>' && html[pos] != '/') {
                ++pos;
            }
            const std::string attr_lower =
                core::toLowerAscii(html.substr(an_start, pos - an_start));

            while (pos < n && isAsciiSpace(static_cast<unsigned char>(html[pos]))) {
                ++pos;
            }

            std::string_view attr_val;
            if (pos < n && html[pos] == '=') {
                ++pos;
                while (pos < n && isAsciiSpace(static_cast<unsigned char>(html[pos]))) {
                    ++pos;
                }
                if (pos < n && (html[pos] == '"' || html[pos] == '\'')) {
                    const char quote = html[pos++];
                    const std::size_t av_start = pos;
                    const std::size_t close_q = html.find(quote, pos);
                    if (close_q == std::string_view::npos) {
                        attr_val = html.substr(av_start);
                        pos = n;
                    } else {
                        attr_val = html.substr(av_start, close_q - av_start);
                        pos = close_q + 1U;
                    }
                } else {
                    const std::size_t av_start = pos;
                    while (pos < n && !isAsciiSpace(static_cast<unsigned char>(html[pos])) &&
                           html[pos] != '>') {
                        ++pos;
                    }
                    attr_val = html.substr(av_start, pos - av_start);
                }
            }

            if (attr_lower.empty() || attr_val.empty()) {
                continue;
            }

            if (tag_lower == "base" && attr_lower == "href") {
                if (base_url.empty()) {
                    const std::string b =
                        stripZeroWidthAndControl(decodeHtmlEntities(attr_val));
                    const std::string_view bt = trimAscii(b);
                    if (startsWithIgnoreCase(bt, "http://") ||
                        startsWithIgnoreCase(bt, "https://")) {
                        base_url = std::string(bt);
                    }
                }
            } else if (tag_lower == "meta") {
                if (attr_lower == "http-equiv") {
                    meta_http_equiv = core::toLowerAscii(trimAscii(decodeHtmlEntities(attr_val)));
                } else if (attr_lower == "content") {
                    meta_content = decodeHtmlEntities(attr_val);
                }
            } else if (attr_lower == "href" || attr_lower == "src" ||
                       attr_lower == "action" || attr_lower == "formaction" ||
                       attr_lower == "poster" || attr_lower == "data" ||
                       attr_lower == "xlink:href" || attr_lower == "background") {
                handleCandidateValue(
                    attr_val, source_context, base_url, opts,
                    smuggling_depth, state, out);
            } else if (attr_lower == "srcset") {
                // srcset="url1 1x, url2 2x"
                std::size_t sp = 0;
                while (sp < attr_val.size()) {
                    while (sp < attr_val.size() &&
                           (isAsciiSpace(static_cast<unsigned char>(attr_val[sp])) ||
                            attr_val[sp] == ',')) {
                        ++sp;
                    }
                    if (sp >= attr_val.size()) {
                        break;
                    }
                    const std::size_t u_start = sp;
                    while (sp < attr_val.size() &&
                           !isAsciiSpace(static_cast<unsigned char>(attr_val[sp])) &&
                           attr_val[sp] != ',') {
                        ++sp;
                    }
                    const std::string_view cand = attr_val.substr(u_start, sp - u_start);
                    if (!cand.empty()) {
                        handleCandidateValue(
                            cand, source_context, base_url, opts,
                            smuggling_depth, state, out);
                    }
                    // Skip descriptor until next comma
                    const std::size_t comma = attr_val.find(',', sp);
                    if (comma == std::string_view::npos) {
                        break;
                    }
                    sp = comma + 1U;
                }
            } else if (attr_lower == "style") {
                const std::string style_decoded = decodeHtmlEntities(attr_val);
                extractFromCssText(
                    style_decoded, source_context, base_url, opts,
                    smuggling_depth, state, out);
            }
        }

        if (tag_lower == "meta" && meta_http_equiv == "refresh" && !meta_content.empty()) {
            if (auto refresh_url = parseMetaRefreshUrl(meta_content)) {
                handleCandidateValue(
                    *refresh_url, "meta_refresh", base_url, opts,
                    smuggling_depth, state, out);
            }
        }

        // Special raw-text elements: <style>...</style> and <script>...</script>
        if (tag_lower == "style" || tag_lower == "script") {
            const std::string close_tag = "</" + tag_lower;
            std::size_t close_pos = n;
            for (std::size_t i = pos; i + close_tag.size() <= n; ++i) {
                if (html[i] == '<' && html[i + 1U] == '/' &&
                    iequalsAscii(html.substr(i, close_tag.size()), close_tag)) {
                    close_pos = i;
                    break;
                }
            }
            const std::string_view body = html.substr(pos, close_pos - pos);
            if (tag_lower == "style") {
                extractFromCssText(
                    body, source_context, base_url, opts,
                    smuggling_depth, state, out);
            } else {
                scanTextLinks(body, true, emit);
            }

            if (close_pos < n) {
                const std::size_t gt = html.find('>', close_pos);
                pos = (gt == std::string_view::npos) ? n : (gt + 1U);
            } else {
                pos = n;
            }
        }
    }
}

void UrlExtractor::extractFromHtml(
    std::string_view html,
    std::string_view source_context,
    const UrlExtractOptions& opts,
    UrlExtractOutput& out) const {
    InternalState state;
    for (const auto& existing : out.urls) {
        state.seen_canonical.insert(existing.canonical_url);
    }
    extractFromHtmlRecursive(html, source_context, opts, 0U, state, out);
}

void UrlExtractor::extractFromPlainText(
    std::string_view text,
    std::string_view source_context,
    const UrlExtractOptions& opts,
    UrlExtractOutput& out) const {
    InternalState state;
    for (const auto& existing : out.urls) {
        state.seen_canonical.insert(existing.canonical_url);
    }

    scanTextLinks(text, false, [&](std::string_view candidate) {
        handleCandidateValue(candidate, source_context, {}, opts, 0U, state, out);
    });
}

void UrlExtractor::extractFromIcs(
    std::string_view ics_text,
    const UrlExtractOptions& opts,
    UrlExtractOutput& out) const {
    // Unfold RFC 5545 folded lines (\r\n[ \t] or \n[ \t])
    std::string unfolded;
    unfolded.reserve(ics_text.size());
    for (std::size_t i = 0; i < ics_text.size(); ++i) {
        if (ics_text[i] == '\r' && i + 2U < ics_text.size() &&
            ics_text[i + 1U] == '\n' && (ics_text[i + 2U] == ' ' || ics_text[i + 2U] == '\t')) {
            i += 2U;
            continue;
        }
        if (ics_text[i] == '\n' && i + 1U < ics_text.size() &&
            (ics_text[i + 1U] == ' ' || ics_text[i + 1U] == '\t')) {
            i += 1U;
            continue;
        }
        unfolded.push_back(ics_text[i]);
    }
    // Unescape common ICS escaped sequences (\, \; \n) for clean URL extraction
    std::string cleaned;
    cleaned.reserve(unfolded.size());
    for (std::size_t i = 0; i < unfolded.size(); ++i) {
        if (unfolded[i] == '\\' && i + 1U < unfolded.size()) {
            const char nx = unfolded[i + 1U];
            if (nx == 'n' || nx == 'N') {
                cleaned.push_back(' ');
                ++i;
                continue;
            }
            if (nx == ',' || nx == ';' || nx == ':') {
                cleaned.push_back(nx);
                ++i;
                continue;
            }
        }
        cleaned.push_back(unfolded[i]);
    }

    extractFromPlainText(cleaned, "ics", opts, out);
}

void UrlExtractor::extractFromSvg(
    std::string_view svg_text,
    const UrlExtractOptions& opts,
    UrlExtractOutput& out) const {
    extractFromHtml(svg_text, "svg", opts, out);
}

void UrlExtractor::extractFromListUnsubscribe(
    std::string_view header_value,
    const UrlExtractOptions& opts,
    UrlExtractOutput& out) const {
    InternalState state;
    for (const auto& existing : out.urls) {
        state.seen_canonical.insert(existing.canonical_url);
    }

    std::size_t pos = 0;
    while (pos < header_value.size()) {
        const std::size_t lt = header_value.find('<', pos);
        if (lt == std::string_view::npos) {
            break;
        }
        const std::size_t gt = header_value.find('>', lt + 1U);
        if (gt == std::string_view::npos) {
            break;
        }
        const std::string_view inner = trimAscii(header_value.substr(lt + 1U, gt - (lt + 1U)));
        if (startsWithIgnoreCase(inner, "http://") || startsWithIgnoreCase(inner, "https://")) {
            handleCandidateValue(
                inner, "list_unsubscribe", {}, opts, 0U, state, out);
        }
        pos = gt + 1U;
    }
}

void UrlExtractor::addRawUri(
    std::string_view raw_uri,
    std::string_view source_context,
    const UrlExtractOptions& opts,
    UrlExtractOutput& out,
    std::string_view base_url) const {
    InternalState state;
    for (const auto& existing : out.urls) {
        state.seen_canonical.insert(existing.canonical_url);
    }
    handleCandidateValue(
        raw_uri, source_context, base_url, opts, 0U, state, out);
}

} // namespace spamsheriff::parser
