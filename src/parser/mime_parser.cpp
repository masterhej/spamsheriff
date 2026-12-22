#include "parser/mime_parser.h"

#include "core/sanitize.h"
#include "parser/cluster.h"
#include "parser/pdf_links.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <ctime>
#include <iconv.h>
#include <memory_resource>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_set>
#include <utility>
#include <vector>

namespace spamsheriff::parser {

namespace {

bool isAsciiSpace(unsigned char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

bool isAsciiDigit(unsigned char c) noexcept {
    return c >= '0' && c <= '9';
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

bool endsWithIgnoreCase(std::string_view s, std::string_view suffix) noexcept {
    if (s.size() < suffix.size()) {
        return false;
    }
    const std::string_view tail = s.substr(s.size() - suffix.size());
    for (std::size_t i = 0; i < tail.size(); ++i) {
        unsigned char a = static_cast<unsigned char>(tail[i]);
        unsigned char b = static_cast<unsigned char>(suffix[i]);
        if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b - 'A' + 'a');
        if (a != b) {
            return false;
        }
    }
    return true;
}

void pushWarningUnique(std::vector<std::string>& warnings, std::string w) {
    if (std::find(warnings.begin(), warnings.end(), w) == warnings.end()) {
        warnings.push_back(std::move(w));
    }
}

void appendUtf8Cp(std::string& out, uint32_t cp) {
    if (cp < 0x80U) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800U) {
        out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else {
        out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
}

// Windows-1252 0x80..0x9F Unicode mapping table
constexpr std::array<uint16_t, 32> kCp1252Table = {
    0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
    0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0xFFFD, 0x017D, 0xFFFD,
    0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178,
};

// RFC 5322 header unfolding: replace CRLF/LF followed by WSP with a single space.
std::string unfoldHeaderValue(std::string_view raw_val) {
    std::string out;
    out.reserve(raw_val.size());
    std::size_t i = 0;
    while (i < raw_val.size()) {
        if (raw_val[i] == '\r' && i + 1U < raw_val.size() && raw_val[i + 1U] == '\n') {
            if (i + 2U < raw_val.size() && (raw_val[i + 2U] == ' ' || raw_val[i + 2U] == '\t')) {
                out.push_back(' ');
                i += 3U;
                while (i < raw_val.size() && (raw_val[i] == ' ' || raw_val[i] == '\t')) {
                    ++i;
                }
                continue;
            }
            i += 2U;
            continue;
        }
        if (raw_val[i] == '\n') {
            if (i + 1U < raw_val.size() && (raw_val[i + 1U] == ' ' || raw_val[i + 1U] == '\t')) {
                out.push_back(' ');
                i += 2U;
                while (i < raw_val.size() && (raw_val[i] == ' ' || raw_val[i] == '\t')) {
                    ++i;
                }
                continue;
            }
            ++i;
            continue;
        }
        out.push_back(raw_val[i++]);
    }
    return std::string(trimAscii(out));
}

// Decodes RFC 2047 Q-encoding ('_' -> ' ', '=XX' -> byte)
std::vector<uint8_t> decodeRfc2047Q(std::string_view text) {
    std::vector<uint8_t> out;
    out.reserve(text.size());
    for (std::size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '_') {
            out.push_back(static_cast<uint8_t>(' '));
        } else if (text[i] == '=' && i + 2U < text.size()) {
            const int hi = hexVal(static_cast<unsigned char>(text[i + 1U]));
            const int lo = hexVal(static_cast<unsigned char>(text[i + 2U]));
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<uint8_t>((hi << 4) | lo));
                i += 2U;
                continue;
            }
            out.push_back(static_cast<uint8_t>('='));
        } else {
            out.push_back(static_cast<uint8_t>(text[i]));
        }
    }
    return out;
}

// Tolerant RFC 2045 base64 decoder writing directly into a pmr::vector<uint8_t>
void decodeBase64Pmr(
    std::string_view input,
    std::pmr::vector<uint8_t>& out,
    std::size_t max_bytes,
    bool& truncated) {
    static constexpr std::array<int8_t, 256> kDec = []() {
        std::array<int8_t, 256> t{};
        t.fill(-1);
        for (int c = 'A'; c <= 'Z'; ++c) t[static_cast<std::size_t>(c)] = static_cast<int8_t>(c - 'A');
        for (int c = 'a'; c <= 'z'; ++c) t[static_cast<std::size_t>(c)] = static_cast<int8_t>(c - 'a' + 26);
        for (int c = '0'; c <= '9'; ++c) t[static_cast<std::size_t>(c)] = static_cast<int8_t>(c - '0' + 52);
        t[static_cast<std::size_t>('+')] = 62;
        t[static_cast<std::size_t>('-')] = 62; // url-safe tolerance
        t[static_cast<std::size_t>('/')] = 63;
        t[static_cast<std::size_t>('_')] = 63;
        return t;
    }();

    truncated = false;
    out.clear();
    const std::size_t reserve_sz = std::min<std::size_t>(max_bytes, (input.size() / 4U) * 3U + 4U);
    out.reserve(reserve_sz);

    uint32_t accum = 0;
    int bits = 0;

    for (unsigned char ch : input) {
        if (ch == '=') {
            break;
        }
        const int8_t v = kDec[ch];
        if (v < 0) {
            continue; // skip whitespace & non-base64 noise per RFC 2045
        }
        accum = (accum << 6U) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (out.size() >= max_bytes) {
                truncated = true;
                return;
            }
            out.push_back(static_cast<uint8_t>((accum >> static_cast<unsigned int>(bits)) & 0xFFU));
        }
    }
}

void decodeQuotedPrintablePmr(
    std::string_view input,
    std::pmr::vector<uint8_t>& out,
    std::size_t max_bytes,
    bool& truncated) {
    truncated = false;
    out.clear();
    out.reserve(std::min<std::size_t>(max_bytes, input.size()));

    std::size_t i = 0;
    while (i < input.size()) {
        if (input[i] == '=') {
            // Soft line break: =\r\n or =\n (with optional trailing spaces before EOL per RFC 2045)
            std::size_t j = i + 1U;
            while (j < input.size() && (input[j] == ' ' || input[j] == '\t')) {
                ++j;
            }
            if (j < input.size() && input[j] == '\r') {
                ++j;
                if (j < input.size() && input[j] == '\n') {
                    ++j;
                }
                i = j;
                continue;
            }
            if (j < input.size() && input[j] == '\n') {
                i = j + 1U;
                continue;
            }
            if (i + 2U < input.size()) {
                const int hi = hexVal(static_cast<unsigned char>(input[i + 1U]));
                const int lo = hexVal(static_cast<unsigned char>(input[i + 2U]));
                if (hi >= 0 && lo >= 0) {
                    if (out.size() >= max_bytes) {
                        truncated = true;
                        return;
                    }
                    out.push_back(static_cast<uint8_t>((hi << 4) | lo));
                    i += 3U;
                    continue;
                }
            }
        }
        if (out.size() >= max_bytes) {
            truncated = true;
            return;
        }
        out.push_back(static_cast<uint8_t>(input[i++]));
    }
}

// Strips RFC 5322 comments (...) while preserving quoted strings "..."
std::vector<std::string> splitMailboxList(std::string_view header_val) {
    std::vector<std::string> items;
    std::string cur;
    bool in_quote = false;
    int comment_depth = 0;

    for (std::size_t i = 0; i < header_val.size(); ++i) {
        const char ch = header_val[i];
        if (in_quote) {
            cur.push_back(ch);
            if (ch == '\\' && i + 1U < header_val.size()) {
                cur.push_back(header_val[++i]);
            } else if (ch == '"') {
                in_quote = false;
            }
            continue;
        }
        if (comment_depth > 0) {
            if (ch == '\\' && i + 1U < header_val.size()) {
                ++i;
            } else if (ch == '(') {
                ++comment_depth;
            } else if (ch == ')') {
                --comment_depth;
            }
            continue;
        }
        if (ch == '"') {
            in_quote = true;
            cur.push_back(ch);
        } else if (ch == '(') {
            ++comment_depth;
        } else if (ch == ',') {
            const std::string_view t = trimAscii(cur);
            if (!t.empty()) {
                items.emplace_back(t);
            }
            cur.clear();
        } else {
            cur.push_back(ch);
        }
    }
    const std::string_view t = trimAscii(cur);
    if (!t.empty()) {
        items.emplace_back(t);
    }
    return items;
}

// Extracts addr-spec (local@domain) from a single mailbox string like `"Name" <user@dom.tld>`
std::string extractAddrSpec(std::string_view mailbox) {
    mailbox = trimAscii(mailbox);
    if (mailbox.empty()) {
        return {};
    }
    // Check angle-addr <...> outside quotes
    bool in_quote = false;
    std::size_t lt = std::string_view::npos;
    for (std::size_t i = 0; i < mailbox.size(); ++i) {
        const char c = mailbox[i];
        if (in_quote) {
            if (c == '\\' && i + 1U < mailbox.size()) {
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
            const std::string_view inner = trimAscii(mailbox.substr(lt + 1U, i - (lt + 1U)));
            if (inner.empty()) {
                return {}; // null reverse-path <>
            }
            if (inner.find('@') != std::string_view::npos) {
                return core::toLowerAscii(inner);
            }
            lt = std::string_view::npos;
        }
    }

    // Bare addr-spec without angle brackets
    if (mailbox.find('@') != std::string_view::npos) {
        std::string_view tok = mailbox;
        const std::size_t sp = tok.find_first_of(" \t");
        if (sp != std::string_view::npos) {
            // Take the whitespace-delimited token containing '@'
            std::size_t pos = 0;
            while (pos < mailbox.size()) {
                while (pos < mailbox.size() && isAsciiSpace(static_cast<unsigned char>(mailbox[pos]))) {
                    ++pos;
                }
                const std::size_t start = pos;
                while (pos < mailbox.size() && !isAsciiSpace(static_cast<unsigned char>(mailbox[pos]))) {
                    ++pos;
                }
                const std::string_view part = mailbox.substr(start, pos - start);
                if (part.find('@') != std::string_view::npos) {
                    return core::toLowerAscii(part);
                }
            }
        }
        return core::toLowerAscii(tok);
    }
    return {};
}

std::string domainFromAddress(std::string_view addr) {
    const std::size_t at = addr.rfind('@');
    if (at == std::string_view::npos || at + 1U >= addr.size()) {
        return {};
    }
    std::string dom = core::toLowerAscii(trimAscii(addr.substr(at + 1U)));
    while (!dom.empty() && (dom.back() == '>' || dom.back() == '.')) {
        dom.pop_back();
    }
    return dom;
}

std::string normalizeRecipientDomain(std::string_view raw_dom) {
    if (raw_dom.empty()) {
        return {};
    }
    const auto canon = core::canonicalizeDomain(raw_dom);
    if (canon.valid && !canon.ascii_domain.empty()) {
        return canon.ascii_domain;
    }
    return {};
}

std::string extractFirstMailboxDomain(std::string_view header_val) {
    const auto mailboxes = splitMailboxList(header_val);
    if (mailboxes.empty()) {
        return {};
    }
    return normalizeRecipientDomain(domainFromAddress(extractAddrSpec(mailboxes.front())));
}

struct HeaderParam {
    std::string name_lower;
    std::string value;
    std::size_t raw_val_offset = 0;
    std::size_t raw_val_length = 0;
};

struct ParsedMediaHeader {
    std::string primary_lower; // e.g. "multipart/alternative" or "attachment"
    std::vector<HeaderParam> params;
};

// Parses Content-Type / Content-Disposition header value along with semicolon parameters.
// raw_base_offset is the byte offset of raw_value inside the immutable raw email buffer.
ParsedMediaHeader parseMediaHeader(std::string_view raw_value, std::size_t raw_base_offset) {
    ParsedMediaHeader res;
    std::size_t pos = 0;
    const std::size_t n = raw_value.size();

    auto skipWspAndComments = [&]() {
        while (pos < n) {
            if (isAsciiSpace(static_cast<unsigned char>(raw_value[pos]))) {
                ++pos;
            } else if (raw_value[pos] == '(') {
                int depth = 1;
                ++pos;
                while (pos < n && depth > 0) {
                    if (raw_value[pos] == '\\' && pos + 1U < n) {
                        pos += 2U;
                    } else if (raw_value[pos] == '(') {
                        ++depth;
                        ++pos;
                    } else if (raw_value[pos] == ')') {
                        --depth;
                        ++pos;
                    } else {
                        ++pos;
                    }
                }
            } else {
                break;
            }
        }
    };

    skipWspAndComments();
    const std::size_t p_start = pos;
    while (pos < n && raw_value[pos] != ';' && !isAsciiSpace(static_cast<unsigned char>(raw_value[pos]))) {
        ++pos;
    }
    res.primary_lower = core::toLowerAscii(raw_value.substr(p_start, pos - p_start));

    while (pos < n) {
        const std::size_t semi = raw_value.find(';', pos);
        if (semi == std::string_view::npos) {
            break;
        }
        pos = semi + 1U;
        skipWspAndComments();
        if (pos >= n) {
            break;
        }

        const std::size_t k_start = pos;
        while (pos < n && raw_value[pos] != '=' && raw_value[pos] != ';' &&
               !isAsciiSpace(static_cast<unsigned char>(raw_value[pos]))) {
            ++pos;
        }
        const std::string key_lower = core::toLowerAscii(raw_value.substr(k_start, pos - k_start));
        skipWspAndComments();
        if (pos >= n || raw_value[pos] != '=') {
            continue;
        }
        ++pos;
        skipWspAndComments();
        if (pos >= n) {
            break;
        }

        HeaderParam hp;
        hp.name_lower = key_lower;
        if (raw_value[pos] == '"') {
            ++pos;
            const std::size_t v_start = pos;
            std::string unescaped;
            while (pos < n && raw_value[pos] != '"') {
                if (raw_value[pos] == '\\' && pos + 1U < n) {
                    ++pos;
                    unescaped.push_back(raw_value[pos++]);
                } else {
                    unescaped.push_back(raw_value[pos++]);
                }
            }
            hp.raw_val_offset = raw_base_offset + v_start;
            hp.raw_val_length = pos - v_start;
            hp.value = std::move(unescaped);
            if (pos < n && raw_value[pos] == '"') {
                ++pos;
            }
        } else {
            const std::size_t v_start = pos;
            while (pos < n && raw_value[pos] != ';' &&
                   !isAsciiSpace(static_cast<unsigned char>(raw_value[pos]))) {
                ++pos;
            }
            hp.raw_val_offset = raw_base_offset + v_start;
            hp.raw_val_length = pos - v_start;
            hp.value = std::string(raw_value.substr(v_start, pos - v_start));
        }
        res.params.push_back(std::move(hp));
    }

    return res;
}

// Decodes RFC 2231 extended parameter value: charset'lang'percent-encoded
std::string decodeRfc2231Param(std::string_view val) {
    const std::size_t q1 = val.find('\'');
    if (q1 == std::string_view::npos) {
        return core::sanitizeUtf8(percentDecodeBounded(val, 1U));
    }
    const std::size_t q2 = val.find('\'', q1 + 1U);
    if (q2 == std::string_view::npos) {
        return core::sanitizeUtf8(percentDecodeBounded(val, 1U));
    }
    const std::string_view charset = val.substr(0, q1);
    const std::string decoded_bytes = percentDecodeBounded(val.substr(q2 + 1U), 1U);
    return decodeCharsetToUtf8(
        std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(decoded_bytes.data()), decoded_bytes.size()),
        charset);
}

// Parses headers of a raw message or MIME part starting at [block_offset, block_offset + block_len).
// Returns the byte offset where the body begins (immediately after the blank separator line).
std::size_t parseHeaderBlock(
    std::string_view full_buf,
    std::size_t block_offset,
    std::size_t block_len,
    std::size_t max_header_block_bytes,
    std::size_t max_header_count,
    std::vector<core::HeaderSpan>& out_headers,
    std::vector<std::string>& warnings) {
    const std::size_t block_end = block_offset + block_len;
    const std::size_t scan_limit = block_offset + std::min(block_len, max_header_block_bytes);
    const auto bounded = full_buf.substr(0, scan_limit);

    std::size_t pos = block_offset;
    std::size_t body_start = block_end;
    uint32_t hdr_idx = 0;
    bool found_blank = false;

    while (pos < block_end) {
        if (pos >= scan_limit) {
            pushWarningUnique(warnings, "header_block_cap_exceeded");
            return block_end;
        }

        // Check for empty line (end of header block)
        if (full_buf[pos] == '\n') {
            body_start = pos + 1U;
            found_blank = true;
            break;
        }
        if (full_buf[pos] == '\r' && pos + 1U < block_end && full_buf[pos + 1U] == '\n') {
            body_start = pos + 2U;
            found_blank = true;
            break;
        }

        // Read one potentially folded header
        const std::size_t hdr_start = pos;
        while (pos < block_end) {
            const std::size_t nl = bounded.find('\n', pos);
            if (nl == std::string_view::npos && scan_limit < block_end) {
                // Never unfold or decode an oversized physical line.
                pushWarningUnique(warnings, "header_block_cap_exceeded");
                return block_end;
            }
            pos = nl == std::string_view::npos ? block_end : nl + 1U;
            if (pos < block_end && (full_buf[pos] == ' ' || full_buf[pos] == '\t')) {
                continue; // RFC 5322 folded continuation line
            }
            break;
        }

        const std::size_t hdr_end = pos;
        const std::string_view raw_hdr = full_buf.substr(hdr_start, hdr_end - hdr_start);
        const std::size_t colon = raw_hdr.find(':');
        if (colon == std::string_view::npos || colon == 0U) {
            continue;
        }

        if (out_headers.size() >= max_header_count) {
            pushWarningUnique(warnings, "header_count_cap_exceeded");
            continue; // keep scanning to find body_start without allocating more headers
        }

        // Compute value span after ':' (skipping immediate leading WSP on first line, trimming final EOL)
        std::size_t val_rel_start = colon + 1U;
        while (val_rel_start < raw_hdr.size() &&
               (raw_hdr[val_rel_start] == ' ' || raw_hdr[val_rel_start] == '\t')) {
            ++val_rel_start;
        }
        std::size_t val_rel_end = raw_hdr.size();
        if (val_rel_end > val_rel_start && raw_hdr[val_rel_end - 1U] == '\n') {
            --val_rel_end;
            if (val_rel_end > val_rel_start && raw_hdr[val_rel_end - 1U] == '\r') {
                --val_rel_end;
            }
        }

        core::HeaderSpan hs;
        hs.name_lower = core::sanitizeUtf8(core::toLowerAscii(raw_hdr.substr(0, colon)));
        hs.raw_span = core::ByteSpan{hdr_start, hdr_end - hdr_start};
        hs.name_span = core::ByteSpan{hdr_start, colon};
        hs.value_span = core::ByteSpan{hdr_start + val_rel_start, val_rel_end - val_rel_start};
        const std::string unfolded = unfoldHeaderValue(
            full_buf.substr(hs.value_span.offset, hs.value_span.length));
        hs.value_utf8 = decodeRfc2047(unfolded);
        hs.header_index = hdr_idx++;
        out_headers.push_back(std::move(hs));
    }

    if (!found_blank) {
        body_start = block_end;
    }
    return body_start;
}

bool containsCaseInsensitive(std::string_view haystack, std::string_view needle_lower) noexcept {
    if (needle_lower.empty() || haystack.size() < needle_lower.size()) {
        return false;
    }
    const std::string lower = core::toLowerAscii(haystack);
    return lower.find(needle_lower) != std::string::npos;
}

bool isUnconditionalForwarderHeader(const core::HeaderSpan& h) {
    if (h.name_lower == "x-forwarded-to" ||
        h.name_lower.rfind("resent-", 0) == 0U) {
        return true;
    }
    if (h.name_lower == "return-path" ||
        h.name_lower == "from" ||
        h.name_lower == "to" ||
        h.name_lower == "delivered-to" ||
        h.name_lower == "x-original-to" ||
        h.name_lower == "received") {
        if (containsCaseInsensitive(h.value_utf8, "srs0=") ||
            containsCaseInsensitive(h.value_utf8, "srs1=")) {
            return true;
        }
    }
    return false;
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
            while (pos > 0U && isAsciiSpace(static_cast<unsigned char>(value[pos - 1U]))) {
                --pos;
            }
            const std::size_t end = pos;
            while (pos > 0U && !isAsciiSpace(static_cast<unsigned char>(value[pos - 1U]))) {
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

bool isExactOrSubdomainOf(std::string_view host_lower, std::string_view domain_lower) noexcept {
    if (host_lower.empty() || domain_lower.empty()) {
        return false;
    }
    if (host_lower == domain_lower) {
        return true;
    }
    if (host_lower.size() > domain_lower.size()) {
        const std::size_t diff = host_lower.size() - domain_lower.size();
        return host_lower[diff - 1U] == '.' && host_lower.substr(diff) == domain_lower;
    }
    return false;
}

bool isSelfOriginatedListId(
    std::string_view list_id_value,
    std::string_view from_domain,
    bool has_duplicate_or_multi_from,
    const core::IPslLookup* psl) {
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
    if (psl != nullptr) {
        const std::string list_reg = psl->registrableDomain(list_host, true);
        const std::string from_reg = psl->registrableDomain(from_norm, true);
        return !list_reg.empty() && !from_reg.empty() && list_reg == from_reg;
    }
    return isExactOrSubdomainOf(list_host, from_norm);
}

// Civil date to UTC days since 1970-01-01 (Howard Hinnant algorithm)
int64_t daysFromCivil(int64_t y, unsigned m, unsigned d) noexcept {
    y -= (m <= 2U) ? 1 : 0;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153U * (m > 2U ? (m - 3U) : (m + 9U)) + 2U) / 5U + d - 1U;
    const unsigned doe = yoe * 365U + yoe / 4U - yoe / 100U + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

struct MimeWalkContext {
    std::string_view root_raw;
    const ParseOptions& opts;
    const ParseLimits& limits;
    const UrlExtractor& url_extractor;
    UrlExtractOptions url_opts;
    UrlExtractOutput url_out;
    UrlExtractOutput embedded_url_out;
    core::ParsedMessage& msg;
    std::pmr::monotonic_buffer_resource& arena;
    std::size_t total_decoded_bytes = 0;
    std::size_t total_smuggling_bytes_used = 0;
    bool decoded_cap_hit = false;
    bool has_rfc822_or_headers_part = false;
    bool has_embedded_rfc822 = false;
    std::string plain_text_for_simhash;
    std::string html_for_dom_and_simhash;

    static constexpr std::size_t kMaxSimHashTextCollect = 512U * 1024U;
    static constexpr std::size_t kMaxDomHtmlCollect = 512U * 1024U;

    [[nodiscard]] std::size_t remainingDecodeBudget() const noexcept {
        // Both factors are bounded at ingress.
        const auto cap = std::min(limits.max_decoded_bytes, root_raw.size() * limits.max_expansion_ratio);
        return cap - total_decoded_bytes;
    }

    void rejectOversizedPart() {
        decoded_cap_hit = true;
        const bool ratio = root_raw.size() * limits.max_expansion_ratio < limits.max_decoded_bytes;
        pushWarningUnique(msg.parser_warnings, ratio ? "mime_expansion_ratio_cap_exceeded"
                                                    : "mime_decoded_size_cap_exceeded");
    }

    void linkChild(int32_t parent_idx, int32_t child_idx) {
        if (parent_idx < 0) {
            return;
        }
        auto& parent = msg.parts[static_cast<std::size_t>(parent_idx)];
        if (parent.first_child < 0) {
            parent.first_child = child_idx;
        } else {
            int32_t cur = parent.first_child;
            while (msg.parts[static_cast<std::size_t>(cur)].next_sibling >= 0) {
                cur = msg.parts[static_cast<std::size_t>(cur)].next_sibling;
            }
            msg.parts[static_cast<std::size_t>(cur)].next_sibling = child_idx;
        }
    }

    void processPart(
        std::string_view backing_buf,
        bool backing_is_root,
        std::size_t part_offset,
        std::size_t part_len,
        int32_t parent_idx,
        uint32_t depth,
        const std::vector<core::HeaderSpan>* pre_parsed_headers,
        std::size_t pre_body_offset,
        bool inside_embedded_rfc822 = false) {
        if (depth > limits.max_mime_depth) {
            pushWarningUnique(msg.parser_warnings, "mime_max_depth_exceeded");
            return;
        }
        if (msg.parts.size() >= limits.max_mime_parts) {
            pushWarningUnique(msg.parser_warnings, "mime_max_parts_cap_exceeded");
            return;
        }

        std::vector<core::HeaderSpan> local_headers;
        const std::vector<core::HeaderSpan>* hdrs = pre_parsed_headers;
        std::size_t body_offset = pre_body_offset;

        if (hdrs == nullptr) {
            body_offset = parseHeaderBlock(
                backing_buf,
                part_offset,
                part_len,
                limits.max_header_block_bytes,
                limits.max_header_count,
                local_headers,
                msg.parser_warnings);
            hdrs = &local_headers;
        }

        const std::size_t part_end = part_offset + part_len;
        const std::size_t body_len = (body_offset <= part_end) ? (part_end - body_offset) : 0U;

        core::MimePartInfo info;
        info.parent_index = parent_idx;
        info.depth = depth;
        if (backing_is_root) {
            info.header_span = core::ByteSpan{part_offset, body_offset - part_offset};
            info.body_span = core::ByteSpan{body_offset, body_len};
        }
        info.content_type = "text/plain";
        info.charset = "us-ascii";
        info.transfer_encoding = "7bit";

        std::string boundary;
        bool has_content_id = false;
        std::string filename_ext;

        for (const auto& h : *hdrs) {
            if (h.name_lower == "content-type") {
                const std::string_view raw_ct =
                    backing_buf.substr(h.value_span.offset, h.value_span.length);
                const auto parsed = parseMediaHeader(raw_ct, h.value_span.offset);
                if (!parsed.primary_lower.empty()) {
                    info.content_type = parsed.primary_lower;
                }
                for (const auto& p : parsed.params) {
                    if (p.name_lower == "charset") {
                        info.charset = core::toLowerAscii(p.value);
                    } else if (p.name_lower == "boundary") {
                        boundary = p.value;
                        if (backing_is_root) {
                            info.boundary_span = core::ByteSpan{p.raw_val_offset, p.raw_val_length};
                        }
                    } else if (p.name_lower == "name" && info.filename_utf8.empty()) {
                        info.filename_utf8 = decodeRfc2047(p.value);
                    } else if (p.name_lower == "name*" && filename_ext.empty()) {
                        filename_ext = decodeRfc2231Param(p.value);
                    }
                }
            } else if (h.name_lower == "content-transfer-encoding") {
                info.transfer_encoding = core::toLowerAscii(trimAscii(h.value_utf8));
            } else if (h.name_lower == "content-disposition") {
                const std::string_view raw_cd =
                    backing_buf.substr(h.value_span.offset, h.value_span.length);
                const auto parsed = parseMediaHeader(raw_cd, h.value_span.offset);
                info.content_disposition = parsed.primary_lower;
                if (info.content_disposition == "attachment") {
                    info.is_attachment = true;
                }
                for (const auto& p : parsed.params) {
                    if (p.name_lower == "filename") {
                        info.filename_utf8 = decodeRfc2047(p.value);
                    } else if (p.name_lower == "filename*") {
                        filename_ext = decodeRfc2231Param(p.value);
                    }
                }
            } else if (h.name_lower == "content-id") {
                has_content_id = true;
            }
        }
        if (!filename_ext.empty()) {
            info.filename_utf8 = std::move(filename_ext);
        }
        if (info.content_type.rfind("image/", 0) == 0U &&
            (has_content_id || info.content_disposition == "inline")) {
            info.has_inline_image = true;
        }

        const int32_t my_idx = static_cast<int32_t>(msg.parts.size());
        msg.parts.push_back(std::move(info));
        linkChild(parent_idx, my_idx);

        const std::string ct = msg.parts[static_cast<std::size_t>(my_idx)].content_type;
        const std::string cte = msg.parts[static_cast<std::size_t>(my_idx)].transfer_encoding;
        const std::string charset = msg.parts[static_cast<std::size_t>(my_idx)].charset;
        const std::string filename = msg.parts[static_cast<std::size_t>(my_idx)].filename_utf8;
        const bool is_attachment = msg.parts[static_cast<std::size_t>(my_idx)].is_attachment;

        if (ct == "message/delivery-status" || ct == "message/global-delivery-status") {
            msg.is_bounce_ndr = true;
        }
        if (ct == "message/rfc822" || ct == "message/global" ||
            ct == "text/rfc822-headers" || ct == "message/global-headers") {
            has_rfc822_or_headers_part = true;
        }

        // 1. Multipart container: split on "--" + boundary linearly without copying
        if (ct.rfind("multipart/", 0) == 0U) {
            if (boundary.empty()) {
                pushWarningUnique(msg.parser_warnings, "mime_multipart_missing_boundary");
                return;
            }
            if (depth + 1U > limits.max_mime_depth) {
                pushWarningUnique(msg.parser_warnings, "mime_max_depth_exceeded");
                return;
            }

            const std::string delim = "--" + boundary;
            const std::string_view body_view = backing_buf.substr(body_offset, body_len);

            // Locate all boundary line starts inside body_view
            std::vector<std::pair<std::size_t, bool>> markers; // (line_start_in_body, is_closing)
            const auto available = limits.max_mime_parts - msg.parts.size();
            std::size_t hit = 0;
            while (hit < body_view.size()) {
                if (body_view.substr(hit).starts_with(delim)) {
                    const std::size_t after = hit + delim.size();
                    const bool is_closing =
                        (after + 1U < body_view.size() &&
                         body_view[after] == '-' && body_view[after + 1U] == '-');
                    const std::size_t check_end = is_closing ? (after + 2U) : after;
                    // Verify only optional linear whitespace before EOL/EOF
                    std::size_t ws = check_end;
                    while (ws < body_view.size() && (body_view[ws] == ' ' || body_view[ws] == '\t')) {
                        ++ws;
                    }
                    if (ws >= body_view.size() || body_view[ws] == '\r' || body_view[ws] == '\n') {
                        markers.emplace_back(hit, is_closing);
                        if (is_closing || markers.size() > available) {
                            break;
                        }
                    }
                }
                const auto nl = body_view.find('\n', hit);
                if (nl == std::string_view::npos) {
                    break;
                }
                hit = nl + 1U;
            }

            if (markers.empty()) {
                pushWarningUnique(msg.parser_warnings, "mime_boundary_not_found");
                return;
            }
            if (!markers.back().second && markers.size() <= available) {
                pushWarningUnique(msg.parser_warnings, "mime_missing_closing_boundary");
            }

            for (std::size_t m = 0; m < markers.size(); ++m) {
                if (markers[m].second) {
                    break; // closing boundary
                }
                if (msg.parts.size() >= limits.max_mime_parts) {
                    pushWarningUnique(msg.parser_warnings, "mime_max_parts_cap_exceeded");
                    break;
                }
                // Child starts on the line immediately after the boundary line
                std::size_t nl = body_view.find('\n', markers[m].first);
                if (nl == std::string_view::npos) {
                    break;
                }
                const std::size_t child_rel_start = nl + 1U;
                std::size_t child_rel_end =
                    (m + 1U < markers.size()) ? markers[m + 1U].first : body_view.size();

                // Strip the single CRLF or LF that belongs to the following boundary delimiter
                if (child_rel_end > child_rel_start && body_view[child_rel_end - 1U] == '\n') {
                    --child_rel_end;
                    if (child_rel_end > child_rel_start && body_view[child_rel_end - 1U] == '\r') {
                        --child_rel_end;
                    }
                }

                if (child_rel_end >= child_rel_start) {
                    processPart(
                        backing_buf,
                        backing_is_root,
                        body_offset + child_rel_start,
                        child_rel_end - child_rel_start,
                        my_idx,
                        depth + 1U,
                        nullptr,
                        0U,
                        inside_embedded_rfc822);
                }
            }
            return;
        }

        // 2. Decode leaf/encapsulated body into per-message std::pmr::monotonic_buffer_resource
        if (decoded_cap_hit || body_len == 0U) {
            return;
        }

        const std::size_t budget = remainingDecodeBudget();
        if (budget == 0U) {
            rejectOversizedPart();
            return;
        }

        const std::string_view raw_body = backing_buf.substr(body_offset, body_len);
        std::pmr::vector<uint8_t> decoded_buf(&arena);
        bool truncated = false;

        if (cte == "base64") {
            decodeBase64Pmr(raw_body, decoded_buf, budget, truncated);
        } else if (cte == "quoted-printable") {
            decodeQuotedPrintablePmr(raw_body, decoded_buf, budget, truncated);
        } else {
            const std::size_t take = std::min(raw_body.size(), budget);
            truncated = (take < raw_body.size());
            decoded_buf.assign(
                reinterpret_cast<const uint8_t*>(raw_body.data()),
                reinterpret_cast<const uint8_t*>(raw_body.data()) + take);
        }
        if (truncated) {
            rejectOversizedPart();
            return;
        }
        total_decoded_bytes += decoded_buf.size();

        // 3. Embedded message/rfc822 attachment -> recurse into attached message!
        if (ct == "message/rfc822" || ct == "message/global") {
            if (depth + 1U > limits.max_mime_depth) {
                pushWarningUnique(msg.parser_warnings, "mime_max_depth_exceeded");
                return;
            }
            has_embedded_rfc822 = true;
            if (cte == "7bit" || cte == "8bit" || cte == "binary" || cte.empty()) {
                processPart(
                    backing_buf,
                    backing_is_root,
                    body_offset,
                    body_len,
                    my_idx,
                    depth + 1U,
                    nullptr,
                    0U,
                    true);
            } else {
                const std::string_view inner_view(
                    reinterpret_cast<const char*>(decoded_buf.data()), decoded_buf.size());
                processPart(
                    inner_view,
                    false,
                    0U,
                    inner_view.size(),
                    my_idx,
                    depth + 1U,
                    nullptr,
                    0U,
                    true);
            }
            return;
        }

        UrlExtractOutput& active_url_out = inside_embedded_rfc822 ? embedded_url_out : url_out;

        // 4. Identify specialized payload types (PDF, ICS, SVG, HTML, text/plain)
        const bool is_pdf =
            (ct == "application/pdf") ||
            endsWithIgnoreCase(filename, ".pdf") ||
            (decoded_buf.size() >= 5U &&
             std::string_view(reinterpret_cast<const char*>(decoded_buf.data()), 5U) == "%PDF-");

        if (is_pdf) {
            if (opts.extract_pdf_links) {
                const auto pdf_res = extractPdfLinks(
                    std::span<const uint8_t>(decoded_buf.data(), decoded_buf.size()),
                    limits.pdf_limits);
                for (const auto& w : pdf_res.warnings) {
                    pushWarningUnique(msg.parser_warnings, w);
                }
                if (opts.extract_urls) {
                    for (const auto& uri : pdf_res.raw_uris) {
                        url_extractor.addRawUri(uri, "pdf", url_opts, active_url_out);
                    }
                }
            }
            return;
        }

        const bool is_ics =
            (ct == "text/calendar") || endsWithIgnoreCase(filename, ".ics");
        const bool is_svg =
            (ct == "image/svg+xml") || endsWithIgnoreCase(filename, ".svg");
        const bool is_html =
            (ct == "text/html") ||
            (ct == "application/xhtml+xml") ||
            endsWithIgnoreCase(filename, ".html") ||
            endsWithIgnoreCase(filename, ".htm") ||
            endsWithIgnoreCase(filename, ".shtml");
        const bool is_plain = (ct == "text/plain");

        if (!is_ics && !is_svg && !is_html && !is_plain) {
            return;
        }

        // Convert in chunks so a large run of invalid bytes or CP1252
        // characters cannot allocate or expose text past the message cap.
        std::string utf8_text;
        std::span<const uint8_t> remaining(decoded_buf);
        while (!remaining.empty()) {
            std::size_t count = std::min<std::size_t>(remaining.size(), 16384U);
            if (count < remaining.size()) {
                // Keep a UTF-8 sequence spanning a chunk boundary intact.
                const auto lower = count - 3U;
                while (count > lower && (remaining[count] & 0xC0U) == 0x80U) {
                    --count;
                }
            }
            auto chunk = decodeCharsetToUtf8(remaining.first(count), charset);
            if (chunk.size() > budget - utf8_text.size()) {
                rejectOversizedPart();
                return;
            }
            utf8_text.append(chunk);
            remaining = remaining.subspan(count);
        }
        if (utf8_text.size() > decoded_buf.size()) {
            total_decoded_bytes += (utf8_text.size() - decoded_buf.size());
        }

        if (is_ics) {
            if (opts.extract_urls) {
                url_extractor.extractFromIcs(utf8_text, url_opts, active_url_out);
            }
        } else if (is_svg) {
            if (opts.extract_urls) {
                const bool had_inline = active_url_out.has_inline_image;
                active_url_out.has_inline_image = false;
                url_extractor.extractFromSvg(utf8_text, url_opts, active_url_out);
                if (active_url_out.has_inline_image) {
                    msg.parts[static_cast<std::size_t>(my_idx)].has_inline_image = true;
                }
                active_url_out.has_inline_image = had_inline || active_url_out.has_inline_image;
            }
        } else if (is_html) {
            if (opts.extract_urls) {
                const bool had_inline = active_url_out.has_inline_image;
                active_url_out.has_inline_image = false;
                active_url_out.smuggling_bytes_used = total_smuggling_bytes_used;
                url_extractor.extractFromHtml(
                    utf8_text,
                    is_attachment ? "html_attachment" : "text/html",
                    url_opts,
                    active_url_out);
                total_smuggling_bytes_used = active_url_out.smuggling_bytes_used;
                if (active_url_out.has_inline_image) {
                    msg.parts[static_cast<std::size_t>(my_idx)].has_inline_image = true;
                }
                active_url_out.has_inline_image = had_inline || active_url_out.has_inline_image;
            }
            if ((opts.compute_hashes || opts.extract_urls) && html_for_dom_and_simhash.size() < kMaxDomHtmlCollect) {
                const std::size_t rem = kMaxDomHtmlCollect - html_for_dom_and_simhash.size();
                html_for_dom_and_simhash.append(utf8_text.data(), std::min(utf8_text.size(), rem));
                html_for_dom_and_simhash.push_back('\n');
            }
        } else if (is_plain) {
            if (opts.extract_urls) {
                url_extractor.extractFromPlainText(utf8_text, "text/plain", url_opts, active_url_out);
            }
            if ((opts.compute_hashes || opts.extract_urls) && plain_text_for_simhash.size() < kMaxSimHashTextCollect) {
                const std::size_t rem = kMaxSimHashTextCollect - plain_text_for_simhash.size();
                plain_text_for_simhash.append(utf8_text.data(), std::min(utf8_text.size(), rem));
                plain_text_for_simhash.push_back('\n');
            }
        }
    }
};

} // namespace

std::string decodeCharsetToUtf8(
    std::span<const uint8_t> bytes,
    std::string_view charset) {
    if (bytes.empty()) return {};
    const std::string cs = core::toLowerAscii(trimAscii(charset));
    if (cs.empty() || cs == "utf-8" || cs == "utf8" || cs == "us-ascii" || cs == "ascii") {
        return core::sanitizeUtf8(
            std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    }

    if (cs == "iso-8859-1" || cs == "iso8859-1" || cs == "latin1" || cs == "latin-1" || cs == "l1") {
        std::string out;
        out.reserve(bytes.size() + bytes.size() / 4U);
        for (uint8_t b : bytes) {
            if (b < 0x80U) {
                out.push_back(static_cast<char>(b));
            } else {
                appendUtf8Cp(out, static_cast<uint32_t>(b));
            }
        }
        return out;
    }

    if (cs == "windows-1252" || cs == "cp1252" || cs == "win-1252" || cs == "x-cp1252") {
        std::string out;
        out.reserve(bytes.size() + bytes.size() / 4U);
        for (uint8_t b : bytes) {
            if (b < 0x80U) {
                out.push_back(static_cast<char>(b));
            } else if (b <= 0x9FU) {
                appendUtf8Cp(out, kCp1252Table[b - 0x80U]);
            } else {
                appendUtf8Cp(out, static_cast<uint32_t>(b));
            }
        }
        return out;
    }

    // General POSIX iconv transcoding for CJK/legacy charsets (Big5, GBK/GB2312/GB18030,
    // Shift_JIS, EUC-KR, KOI8-R, Windows-125x, ISO-8859-2..15, etc.).
    if (cs.find('\0') == cs.npos) {
        std::string iconv_cs = cs;
        if (cs == "big5" || cs == "big-5" || cs == "csbig5" || cs == "cn-big5") {
            iconv_cs = "BIG5-HKSCS";
        } else if (cs == "gb2312" || cs == "gbk" || cs == "gb_2312-80" || cs == "csgb2312") {
            iconv_cs = "GB18030";
        } else if (cs == "shift_jis" || cs == "shift-jis" || cs == "sjis" || cs == "x-sjis" || cs == "csshiftjis") {
            iconv_cs = "CP932";
        } else if (cs == "ks_c_5601-1987" || cs == "euc-kr" || cs == "cp949") {
            iconv_cs = "CP949";
        } else if (cs.rfind("win-", 0) == 0U && cs.size() > 4U) {
            iconv_cs = "CP" + cs.substr(4U);
        } else if (cs.rfind("windows-", 0) == 0U && cs.size() > 8U) {
            iconv_cs = "CP" + cs.substr(8U);
        }

        auto tryIconv = [&](const char* from_enc) -> std::optional<std::string> {
            iconv_t cd = ::iconv_open("UTF-8//IGNORE", from_enc);
            if (cd == reinterpret_cast<iconv_t>(-1)) {
                cd = ::iconv_open("UTF-8", from_enc);
                if (cd == reinterpret_cast<iconv_t>(-1)) return std::nullopt;
            }
            constexpr std::size_t cap = 4U * 1024U * 1024U;
            std::string out(std::min(bytes.size(), (cap - 64U) / 4U) * 4U + 64U, '\0');
            // POSIX iconv takes char**, some libiconv headers take const char**.
            // Neither writes to the input bytes.
            using Input = std::conditional_t<
                std::is_invocable_v<decltype(&::iconv), iconv_t, const char**, std::size_t*,
                                    char**, std::size_t*>, const char, char>;
            auto* in_ptr = const_cast<Input*>(reinterpret_cast<const char*>(bytes.data()));
            std::size_t in_left = bytes.size();
            char* out_ptr = out.data();
            std::size_t out_left = out.size();

            while (in_left > 0U && out_left > 0U) {
                const std::size_t rc = ::iconv(cd, &in_ptr, &in_left, &out_ptr, &out_left);
                if (rc != static_cast<std::size_t>(-1)) {
                    break;
                }
                // Some //IGNORE implementations report EILSEQ after consuming all input.
                if (in_left != 0U && (errno == EILSEQ || errno == EINVAL)) {
                    // Skip invalid byte sequence and emit replacement char so we never spin.
                    ++in_ptr;
                    --in_left;
                    if (out_left >= 3U) {
                        out_ptr[0] = static_cast<char>(0xEF);
                        out_ptr[1] = static_cast<char>(0xBF);
                        out_ptr[2] = static_cast<char>(0xBD);
                        out_ptr += 3U;
                        out_left -= 3U;
                    }
                    continue;
                }
                break; // E2BIG or unrecoverable error
            }
            (void)::iconv_close(cd);
            out.resize(out.size() - out_left);
            return core::sanitizeUtf8(out);
        };

        if (auto converted = tryIconv(iconv_cs.c_str()); converted.has_value()) {
            return *converted;
        }
        if (iconv_cs != cs) {
            if (auto converted = tryIconv(cs.c_str()); converted.has_value()) {
                return *converted;
            }
        }
    }

    return core::sanitizeUtf8(
        std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
}

std::vector<uint8_t> decodeQuotedPrintable(
    std::string_view input,
    std::size_t max_output_bytes,
    bool* truncated) {
    std::array<std::byte, 4096> stack_buf{};
    std::pmr::monotonic_buffer_resource res(stack_buf.data(), stack_buf.size());
    std::pmr::vector<uint8_t> tmp(&res);
    bool was_trunc = false;
    decodeQuotedPrintablePmr(input, tmp, max_output_bytes, was_trunc);
    if (truncated != nullptr) {
        *truncated = was_trunc;
    }
    return std::vector<uint8_t>(tmp.begin(), tmp.end());
}

std::string decodeRfc2047(std::string_view input) {
    if (input.find("=?") == std::string_view::npos) {
        return core::sanitizeUtf8(input);
    }

    std::string out;
    out.reserve(input.size());
    std::size_t pos = 0;
    bool prev_was_encoded_word = false;

    while (pos < input.size()) {
        const std::size_t start = input.find("=?", pos);
        if (start == std::string_view::npos) {
            out.append(input.data() + pos, input.size() - pos);
            break;
        }

        // RFC 2047 §6.2: linear whitespace solely between two adjacent encoded-words is ignored
        const std::string_view between = input.substr(pos, start - pos);
        bool only_wsp = true;
        for (char c : between) {
            if (c != ' ' && c != '\t') {
                only_wsp = false;
                break;
            }
        }

        const std::size_t q1 = input.find('?', start + 2U);
        const std::size_t q2 = (q1 != std::string_view::npos) ? input.find('?', q1 + 1U) : std::string_view::npos;
        const std::size_t end = (q2 != std::string_view::npos) ? input.find("?=", q2 + 1U) : std::string_view::npos;

        bool valid_word = false;
        std::string decoded_word;

        if (q1 != std::string_view::npos && q2 != std::string_view::npos &&
            end != std::string_view::npos && q2 == q1 + 2U) {
            std::string_view charset = input.substr(start + 2U, q1 - (start + 2U));
            // Strip optional RFC 2231 language tag (*lang) from charset
            const std::size_t star = charset.find('*');
            if (star != std::string_view::npos) {
                charset = charset.substr(0, star);
            }
            const char enc = input[q1 + 1U];
            const std::string_view payload = input.substr(q2 + 1U, end - (q2 + 1U));

            if (enc == 'Q' || enc == 'q') {
                const auto raw = decodeRfc2047Q(payload);
                decoded_word = decodeCharsetToUtf8(raw, charset);
                valid_word = true;
            } else if (enc == 'B' || enc == 'b') {
                if (auto raw = core::base64Decode(payload)) {
                    decoded_word = decodeCharsetToUtf8(*raw, charset);
                    valid_word = true;
                }
            }
        }

        if (valid_word) {
            if (!(prev_was_encoded_word && only_wsp)) {
                out.append(between.data(), between.size());
            }
            out.append(decoded_word);
            pos = end + 2U;
            prev_was_encoded_word = true;
        } else {
            out.append(input.data() + pos, (start + 2U) - pos);
            pos = start + 2U;
            prev_was_encoded_word = false;
        }
    }

    return core::sanitizeUtf8(out);
}

Mailboxes statisticsMailboxes(const core::ParsedMessage& message, const std::vector<std::string>& identities) {
    Mailboxes result;
    auto mailbox = [](std::string_view addr) -> std::string {
        const auto at = addr.find('@');
        if (!at || at == addr.npos || at != addr.rfind('@') || addr.size() > 254 ||
            addr.find_first_of(" \t\r\n<>;,") != addr.npos) return {};
        const auto domain = normalizeRecipientDomain(addr.substr(at + 1));
        if (domain.empty()) return {};
        return core::toLowerAscii(addr.substr(0, at)) + "@" + domain;
    };
    if (!message.has_duplicate_or_multi_from) result.sender = mailbox(message.from_address);
    // A delivery chain can have several Delivered-To lines. The uppermost
    // mailbox is the final delivery, and aliases remain individually visible.
    for (const auto name : {"delivered-to", "x-original-to", "envelope-to", "x-envelope-to", "to"}) {
        std::unordered_set<std::string> candidates;
        const bool visible = std::string_view(name) == "to";
        for (const auto& h : message.headers) {
            if (h.name_lower != name) continue;
            for (const auto& mb : splitMailboxList(h.value_utf8)) {
                auto address = mailbox(extractAddrSpec(mb));
                if (!address.empty()) candidates.insert(std::move(address));
            }
            if (!visible && !candidates.empty()) break;
        }
        if (candidates.empty()) continue;
        // Do not count all the other people on a mailing list as local recipients.
        if (candidates.size() > 1) {
            std::erase_if(candidates, [&](const auto& addr) {
                return std::none_of(identities.begin(), identities.end(),
                                    [&](const auto& identity) { return core::toLowerAscii(identity) == addr; });
            });
        }
        if (std::string_view(name) == "delivered-to") {
            if (candidates.size() == 1) result.delivered_to = *candidates.begin();
            continue;
        }
        if (visible && !result.delivered_to.empty()) break;
        if (candidates.size() == 1) {
            result.recipient = *candidates.begin();
            result.inferred_recipient = visible;
        }
        break;
    }
    if (result.recipient.empty()) result.recipient = result.delivered_to;
    return result;
}

std::optional<int64_t> parseRfc5322Date(std::string_view date_str) {
    // Strip RFC 5322 comments (...) and optional weekday prefix "Fri,"
    std::string cleaned;
    cleaned.reserve(date_str.size());
    int cdepth = 0;
    for (char c : date_str) {
        if (c == '(') {
            ++cdepth;
        } else if (c == ')' && cdepth > 0) {
            --cdepth;
        } else if (cdepth == 0) {
            cleaned.push_back(c);
        }
    }

    std::string_view s = trimAscii(cleaned);
    const std::size_t comma = s.find(',');
    if (comma != std::string_view::npos && comma <= 5U) {
        s = trimAscii(s.substr(comma + 1U));
    }

    std::vector<std::string_view> toks;
    std::size_t pos = 0;
    while (pos < s.size()) {
        while (pos < s.size() && isAsciiSpace(static_cast<unsigned char>(s[pos]))) {
            ++pos;
        }
        if (pos >= s.size()) {
            break;
        }
        const std::size_t start = pos;
        while (pos < s.size() && !isAsciiSpace(static_cast<unsigned char>(s[pos]))) {
            ++pos;
        }
        toks.push_back(s.substr(start, pos - start));
    }
    if (toks.size() < 4U) {
        return std::nullopt;
    }

    int day = 0;
    {
        const auto res = std::from_chars(toks[0].data(), toks[0].data() + toks[0].size(), day);
        if (res.ec != std::errc{} || res.ptr != toks[0].data() + toks[0].size() || day < 1 || day > 31) {
            return std::nullopt;
        }
    }

    unsigned month = 0;
    {
        static constexpr std::array<std::string_view, 12> kMonths = {
            "jan", "feb", "mar", "apr", "may", "jun",
            "jul", "aug", "sep", "oct", "nov", "dec",
        };
        const std::string m_lower = core::toLowerAscii(toks[1]);
        for (unsigned i = 0; i < 12U; ++i) {
            if (m_lower == kMonths[i]) {
                month = i + 1U;
                break;
            }
        }
        if (month == 0U) {
            return std::nullopt;
        }
    }

    int year = 0;
    {
        const auto res = std::from_chars(toks[2].data(), toks[2].data() + toks[2].size(), year);
        if (res.ec != std::errc{} || res.ptr != toks[2].data() + toks[2].size()) {
            return std::nullopt;
        }
        if (year < 50) {
            year += 2000;
        } else if (year < 100) {
            year += 1900;
        }
        if (year < 1970 || year > 2999) {
            return std::nullopt;
        }
    }

    int hh = 0;
    int mm = 0;
    int ss = 0;
    {
        const std::string_view t = toks[3];
        const std::size_t c1 = t.find(':');
        if (c1 == std::string_view::npos) {
            return std::nullopt;
        }
        const std::size_t c2 = t.find(':', c1 + 1U);
        const std::string_view sh = t.substr(0, c1);
        const std::string_view sm = (c2 == std::string_view::npos)
            ? t.substr(c1 + 1U)
            : t.substr(c1 + 1U, c2 - (c1 + 1U));
        const std::string_view ssec = (c2 == std::string_view::npos)
            ? std::string_view("0")
            : t.substr(c2 + 1U);

        auto r1 = std::from_chars(sh.data(), sh.data() + sh.size(), hh);
        auto r2 = std::from_chars(sm.data(), sm.data() + sm.size(), mm);
        auto r3 = std::from_chars(ssec.data(), ssec.data() + ssec.size(), ss);
        if (r1.ec != std::errc{} || r2.ec != std::errc{} || r3.ec != std::errc{} ||
            hh < 0 || hh > 23 || mm < 0 || mm > 59 || ss < 0 || ss > 60) {
            return std::nullopt;
        }
    }

    int64_t tz_offset_sec = 0;
    if (toks.size() >= 5U) {
        const std::string_view tz = toks[4];
        if (tz.size() == 5U && (tz[0] == '+' || tz[0] == '-') &&
            isAsciiDigit(static_cast<unsigned char>(tz[1])) &&
            isAsciiDigit(static_cast<unsigned char>(tz[2])) &&
            isAsciiDigit(static_cast<unsigned char>(tz[3])) &&
            isAsciiDigit(static_cast<unsigned char>(tz[4]))) {
            const int tzh = (tz[1] - '0') * 10 + (tz[2] - '0');
            const int tzm = (tz[3] - '0') * 10 + (tz[4] - '0');
            if (tzh <= 23 && tzm <= 59) {
                tz_offset_sec = static_cast<int64_t>(tzh * 3600 + tzm * 60);
                if (tz[0] == '-') {
                    tz_offset_sec = -tz_offset_sec;
                }
            }
        } else {
            const std::string tzu = core::toLowerAscii(tz);
            if (tzu == "est" || tzu == "cdt") tz_offset_sec = -5 * 3600;
            else if (tzu == "edt") tz_offset_sec = -4 * 3600;
            else if (tzu == "cst" || tzu == "mdt") tz_offset_sec = -6 * 3600;
            else if (tzu == "mst" || tzu == "pdt") tz_offset_sec = -7 * 3600;
            else if (tzu == "pst") tz_offset_sec = -8 * 3600;
        }
    }

    const int64_t days = daysFromCivil(year, month, static_cast<unsigned>(day));
    return days * 86400 + static_cast<int64_t>(hh) * 3600 + static_cast<int64_t>(mm) * 60 +
           static_cast<int64_t>(ss) - tz_offset_sec;
}

core::ParsedMessage MimeParser::parse(
    std::string_view raw_bytes,
    const ParseOptions& options) const {
    core::ParsedMessage msg;
    msg.raw_size = raw_bytes.size();
    // Callers can tighten these limits for a particular feed.
    constexpr ParseLimits hard{};
    auto limits = options.limits;
    limits.max_raw_bytes = std::min(limits.max_raw_bytes, hard.max_raw_bytes);
    limits.max_header_block_bytes = std::min(limits.max_header_block_bytes, hard.max_header_block_bytes);
    limits.max_header_count = std::min(limits.max_header_count, hard.max_header_count);
    limits.max_received_count = std::min(limits.max_received_count, hard.max_received_count);
    limits.max_mime_depth = std::min(limits.max_mime_depth, hard.max_mime_depth);
    limits.max_mime_parts = std::min(limits.max_mime_parts, hard.max_mime_parts);
    limits.max_decoded_bytes = std::min(limits.max_decoded_bytes, hard.max_decoded_bytes);
    if (limits.max_expansion_ratio == 0 || limits.max_expansion_ratio > hard.max_expansion_ratio) {
        limits.max_expansion_ratio = hard.max_expansion_ratio;
    }
    if (raw_bytes.size() > limits.max_raw_bytes) {
        pushWarningUnique(msg.parser_warnings, "raw_size_exceeds_25mib_cap");
        return msg;
    }

    msg.sha256_hex = core::sha256Hex(raw_bytes);

    // 1. Single linear scan over immutable raw bytes for transport-safety flags
    {
        std::size_t line_len = 0;
        for (std::size_t i = 0; i < raw_bytes.size(); ++i) {
            const uint8_t b = static_cast<uint8_t>(raw_bytes[i]);
            if (b == 0x00U) {
                msg.has_nul_bytes = true;
            }
            if (b >= 0x80U) {
                msg.has_8bit_octets = true;
            }
            if (b == '\n') {
                if (line_len > 998U) {
                    msg.has_overlong_lines = true;
                }
                line_len = 0;
            } else if (b == '\r') {
                if (i + 1U < raw_bytes.size() && raw_bytes[i + 1U] == '\n') {
                    // CRLF pair: do not count CR toward line length
                } else {
                    ++line_len;
                }
            } else {
                ++line_len;
            }
        }
        if (line_len > 998U) {
            msg.has_overlong_lines = true;
        }
    }

    // 2. Zero-copy RFC 5322 top-level header block parsing
    const std::size_t body_offset = parseHeaderBlock(
        raw_bytes,
        0U,
        raw_bytes.size(),
        limits.max_header_block_bytes,
        limits.max_header_count,
        msg.headers,
        msg.parser_warnings);

    // 3. Extract structured header metadata & safety flags
    std::size_t from_header_count = 0;
    std::size_t received_count = 0;
    std::vector<std::string> list_unsubscribe_values;
    std::string delivered_to_dom;
    std::string envelope_to_dom;
    std::string x_original_to_dom;
    std::string to_dom;
    std::size_t to_header_count = 0;
    bool has_return_path_header = false;
    bool has_bounce_auto_submitted = false;

    for (const auto& h : msg.headers) {
        if (isUnconditionalForwarderHeader(h)) {
            msg.has_forwarder_markers = true;
        }

        if (h.name_lower == "subject" && msg.subject_utf8.empty()) {
            msg.subject_utf8 = h.value_utf8;
        } else if (h.name_lower == "from") {
            ++from_header_count;
            const auto mailboxes = splitMailboxList(h.value_utf8);
            if (mailboxes.size() > 1U) {
                msg.has_duplicate_or_multi_from = true;
                pushWarningUnique(msg.parser_warnings, "multi_mailbox_from_header");
            }
            if (from_header_count == 1U) {
                msg.from_raw_utf8 = h.value_utf8;
                if (!mailboxes.empty()) {
                    msg.from_address = extractAddrSpec(mailboxes.front());
                    msg.from_domain = domainFromAddress(msg.from_address);
                }
            }
        } else if (h.name_lower == "reply-to" && msg.reply_to_domain.empty()) {
            const auto mailboxes = splitMailboxList(h.value_utf8);
            if (!mailboxes.empty()) {
                msg.reply_to_address = extractAddrSpec(mailboxes.front());
                msg.reply_to_domain = domainFromAddress(msg.reply_to_address);
            }
        } else if (h.name_lower == "return-path") {
            has_return_path_header = true;
            if (msg.return_path_address.empty()) {
                msg.return_path_address = extractAddrSpec(h.value_utf8);
                msg.return_path_domain = domainFromAddress(msg.return_path_address);
            }
        } else if (h.name_lower == "delivered-to" && delivered_to_dom.empty()) {
            delivered_to_dom = extractFirstMailboxDomain(h.value_utf8);
        } else if (h.name_lower == "envelope-to" && envelope_to_dom.empty()) {
            envelope_to_dom = extractFirstMailboxDomain(h.value_utf8);
        } else if (h.name_lower == "x-original-to" && x_original_to_dom.empty()) {
            x_original_to_dom = extractFirstMailboxDomain(h.value_utf8);
        } else if (h.name_lower == "to") {
            ++to_header_count;
            const auto mailboxes = splitMailboxList(h.value_utf8);
            if (to_header_count == 1U && mailboxes.size() == 1U) {
                to_dom = normalizeRecipientDomain(domainFromAddress(extractAddrSpec(mailboxes.front())));
            } else {
                to_dom.clear();
            }
        } else if (h.name_lower == "content-type") {
            const std::string_view raw_ct =
                raw_bytes.substr(h.value_span.offset, h.value_span.length);
            const auto parsed_ct = parseMediaHeader(raw_ct, h.value_span.offset);
            if (parsed_ct.primary_lower == "multipart/report") {
                for (const auto& p : parsed_ct.params) {
                    if (p.name_lower == "report-type" &&
                        core::toLowerAscii(trimAscii(p.value)) == "delivery-status") {
                        msg.is_bounce_ndr = true;
                        break;
                    }
                }
            }
        } else if (h.name_lower == "auto-submitted") {
            const auto parsed_as = parseMediaHeader(h.value_utf8, 0U);
            if (parsed_as.primary_lower == "auto-replied" ||
                parsed_as.primary_lower == "auto-generated") {
                has_bounce_auto_submitted = true;
            }
        } else if (h.name_lower == "message-id" && msg.message_id.empty()) {
            msg.message_id = std::string(trimAscii(h.value_utf8));
        } else if (h.name_lower == "feedback-id" && msg.feedback_id.empty()) {
            msg.feedback_id = std::string(trimAscii(h.value_utf8));
        } else if (h.name_lower == "date" && msg.header_date_utc == 0) {
            if (auto ts = parseRfc5322Date(h.value_utf8)) {
                msg.header_date_utc = *ts;
            }
        } else if (h.name_lower == "received") {
            if (received_count < limits.max_received_count) {
                core::ReceivedHop hop;
                hop.hop_index = static_cast<uint32_t>(received_count);
                hop.raw_line_utf8 = h.value_utf8;
                msg.received_hops.push_back(std::move(hop));
            } else {
                pushWarningUnique(msg.parser_warnings, "received_header_cap_exceeded");
            }
            ++received_count;
        } else if (h.name_lower == "list-unsubscribe") {
            list_unsubscribe_values.push_back(h.value_utf8);
        }
    }

    if (!delivered_to_dom.empty()) {
        msg.recipient_domain = std::move(delivered_to_dom);
    } else if (!envelope_to_dom.empty()) {
        msg.recipient_domain = std::move(envelope_to_dom);
    } else if (!x_original_to_dom.empty()) {
        msg.recipient_domain = std::move(x_original_to_dom);
    }
    (void)to_header_count;
    (void)to_dom;

    bool is_bounce_from = false;
    if (!msg.from_address.empty()) {
        const std::size_t at = msg.from_address.find('@');
        const std::string_view local = (at == std::string_view::npos)
            ? std::string_view(msg.from_address)
            : std::string_view(msg.from_address).substr(0, at);
        is_bounce_from = (local == "mailer-daemon" || local == "postmaster");
    } else if (!msg.from_raw_utf8.empty()) {
        const std::string raw_lower = core::toLowerAscii(trimAscii(msg.from_raw_utf8));
        is_bounce_from = (raw_lower == "mailer-daemon" || raw_lower == "postmaster");
    }

    if (from_header_count > 1U) {
        msg.has_duplicate_or_multi_from = true;
        pushWarningUnique(msg.parser_warnings, "duplicate_from_header");
    }

    if (!msg.has_forwarder_markers) {
        for (const auto& h : msg.headers) {
            if (h.name_lower == "list-id" &&
                !isSelfOriginatedListId(
                    h.value_utf8,
                    msg.from_domain,
                    msg.has_duplicate_or_multi_from,
                    options.psl)) {
                msg.has_forwarder_markers = true;
                break;
            }
        }
    }

    // 4. Per-message std::pmr::monotonic_buffer_resource arena for recursive MIME extraction
    std::vector<std::byte> initial_arena_buf(64U * 1024U);
    std::pmr::monotonic_buffer_resource arena(
        initial_arena_buf.data(), initial_arena_buf.size());

    UrlExtractor fallback_url_extractor;
    const UrlExtractor* active_url_extractor = options.url_extractor;
    if (active_url_extractor == nullptr) {
        (void)fallback_url_extractor.loadDefaultBenignDomains();
        active_url_extractor = &fallback_url_extractor;
    }

    UrlExtractOptions url_opts;
    url_opts.psl = options.psl;
    url_opts.user_identities = &options.user_identities;
    url_opts.max_urls = limits.max_urls;
    url_opts.include_benign = options.include_benign_urls;

    MimeWalkContext ctx{
        raw_bytes,
        options,
        limits,
        *active_url_extractor,
        url_opts,
        UrlExtractOutput{},
        UrlExtractOutput{},
        msg,
        arena,
        0U,
        0U,
        false,
        false,
        false,
        {},
        {},
    };

    // Extract List-Unsubscribe header URLs
    if (options.extract_urls) {
        for (const auto& lu : list_unsubscribe_values) {
            active_url_extractor->extractFromListUnsubscribe(lu, ctx.url_opts, ctx.url_out);
        }
    }

    // Recursively walk MIME tree starting at root part (depth 0)
    ctx.processPart(raw_bytes, true, 0U, raw_bytes.size(), -1, 0U, &msg.headers, body_offset, false);

    if (!msg.is_bounce_ndr &&
        has_return_path_header &&
        msg.return_path_address.empty() &&
        (has_bounce_auto_submitted || is_bounce_from) &&
        ctx.has_rfc822_or_headers_part) {
        msg.is_bounce_ndr = true;
    }

    if (msg.is_bounce_ndr && ctx.has_embedded_rfc822) {
        if (ctx.embedded_url_out.hit_url_cap) {
            pushWarningUnique(msg.parser_warnings, "url_extraction_cap_exceeded");
        }
        for (const auto& w : ctx.embedded_url_out.warnings) {
            pushWarningUnique(msg.parser_warnings, w);
        }
        msg.urls = std::move(ctx.embedded_url_out.urls);
    } else {
        const std::size_t max_urls = std::min(limits.max_urls, kMaxExtractedUrls);
        bool hit_cap = ctx.url_out.hit_url_cap || ctx.embedded_url_out.hit_url_cap;
        for (const auto& w : ctx.url_out.warnings) {
            pushWarningUnique(msg.parser_warnings, w);
        }
        for (const auto& w : ctx.embedded_url_out.warnings) {
            pushWarningUnique(msg.parser_warnings, w);
        }
        msg.urls = std::move(ctx.url_out.urls);
        if (!ctx.embedded_url_out.urls.empty()) {
            std::unordered_set<std::string> seen;
            seen.reserve(msg.urls.size() + ctx.embedded_url_out.urls.size());
            for (const auto& u : msg.urls) {
                seen.insert(u.canonical_url);
            }
            for (auto& u : ctx.embedded_url_out.urls) {
                if (msg.urls.size() >= max_urls) {
                    hit_cap = true;
                    break;
                }
                if (seen.insert(u.canonical_url).second) {
                    msg.urls.push_back(std::move(u));
                }
            }
        }
        if (hit_cap) {
            pushWarningUnique(msg.parser_warnings, "url_extraction_cap_exceeded");
        }
    }

    // 5. Compute 64-bit Charikar SimHash and 64-bit HTML DOM tag-skeleton hash
    if (options.compute_hashes) {
        if (!ctx.plain_text_for_simhash.empty()) {
            msg.simhash64 = computeSimHash64(ctx.plain_text_for_simhash);
        } else if (!ctx.html_for_dom_and_simhash.empty()) {
            msg.simhash64 = computeSimHash64(ctx.html_for_dom_and_simhash);
        }
        if (!ctx.html_for_dom_and_simhash.empty()) {
            msg.dom_hash64 = computeDomHash64(ctx.html_for_dom_and_simhash);
        }
    }

    // 5b. Extract scam drop-box email candidates (Reply-To + body mailto:/contact emails),
    //     strictly excluding recipient addresses, user identities, From/Return-Path, and system accounts.
    {
        std::unordered_set<std::string> excluded_addrs;
        auto addExcludedMailboxHeader = [&](std::string_view val) {
            for (const auto& mb : splitMailboxList(val)) {
                const std::string addr = extractAddrSpec(mb);
                if (!addr.empty()) {
                    excluded_addrs.insert(addr);
                }
            }
        };
        for (const auto& h : msg.headers) {
            if (h.name_lower == "to" || h.name_lower == "cc" ||
                h.name_lower == "delivered-to" || h.name_lower == "envelope-to" ||
                h.name_lower == "x-original-to") {
                addExcludedMailboxHeader(h.value_utf8);
            }
        }
        if (!msg.from_address.empty()) {
            excluded_addrs.insert(core::toLowerAscii(msg.from_address));
        }
        if (!msg.return_path_address.empty()) {
            excluded_addrs.insert(core::toLowerAscii(msg.return_path_address));
        }
        for (const auto& uid : options.user_identities) {
            const std::string low = core::toLowerAscii(trimAscii(uid));
            if (!low.empty()) {
                excluded_addrs.insert(low);
            }
        }

        auto isSystemOrBounceLocal = [](std::string_view local) noexcept -> bool {
            return local == "unsubscribe" || local == "unsub" || local == "bounce" ||
                   local == "bounces" || local == "noreply" || local == "no-reply" ||
                   local == "donotreply" || local == "do-not-reply" || local == "postmaster" ||
                   local == "mailer-daemon" || local == "abuse" || local == "dmarc" ||
                   local == "privacy" || local == "support" || local == "help" ||
                   local == "remove" || local == "optout" || local == "opt-out";
        };
        auto isEmailLocalChar = [](unsigned char c) noexcept -> bool {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '%' ||
                   c == '+' || c == '-';
        };
        auto isEmailHostChar = [](unsigned char c) noexcept -> bool {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '.' || c == '-';
        };

        std::unordered_set<std::string> seen_dropboxes;
        auto considerDropbox = [&](std::string_view raw_candidate) {
            if (msg.dropbox_emails.size() >= 8U) {
                return;
            }
            std::string dec = core::toLowerAscii(percentDecodeBounded(raw_candidate, 1U));
            // Strip common prefixes from mangled mailto: links (e.g. "mailto:email:foo@gmail.com")
            for (int strip_pass = 0; strip_pass < 3; ++strip_pass) {
                if (dec.rfind("mailto:", 0) == 0U) {
                    dec.erase(0, 7U);
                } else if (dec.rfind("email:", 0) == 0U) {
                    dec.erase(0, 6U);
                } else if (dec.rfind("e-mail:", 0) == 0U) {
                    dec.erase(0, 7U);
                } else if (dec.rfind("mail:", 0) == 0U) {
                    dec.erase(0, 5U);
                } else {
                    break;
                }
            }
            if (const std::size_t q = dec.find('?'); q != std::string::npos) {
                dec.resize(q);
            }
            while (!dec.empty() && (dec.front() == '<' || dec.front() == '"' || dec.front() == '\'' || dec.front() == ' ')) {
                dec.erase(dec.begin());
            }
            while (!dec.empty() && (dec.back() == '>' || dec.back() == '"' || dec.back() == '\'' ||
                                    dec.back() == '.' || dec.back() == ',' || dec.back() == ';' ||
                                    dec.back() == ')' || dec.back() == ' ')) {
                dec.pop_back();
            }
            const std::size_t at = dec.find('@');
            if (at == std::string::npos || at == 0U || at + 3U >= dec.size() ||
                dec.find('@', at + 1U) != std::string::npos) {
                return;
            }
            const std::string_view local = std::string_view(dec).substr(0, at);
            const std::string_view host = std::string_view(dec).substr(at + 1U);
            if (host.find('.') == std::string_view::npos || host.front() == '.' || host.back() == '.') {
                return;
            }
            const std::size_t last_dot = host.rfind('.');
            if (last_dot != std::string_view::npos) {
                const std::string_view tld = host.substr(last_dot + 1U);
                if (tld.size() < 2U ||
                    tld == "png" || tld == "jpg" || tld == "jpeg" || tld == "gif" ||
                    tld == "webp" || tld == "svg" || tld == "ico" || tld == "css" ||
                    tld == "js" || tld == "woff" || tld == "woff2" || tld == "ttf" ||
                    tld == "eot" || tld == "pdf") {
                    return;
                }
            }
            for (unsigned char c : local) {
                if (!isEmailLocalChar(c)) return;
            }
            for (unsigned char c : host) {
                if (!isEmailHostChar(c)) return;
            }
            if (isSystemOrBounceLocal(local) || excluded_addrs.count(dec) > 0U) {
                return;
            }
            auto isSharedFreemailProvider = [](std::string_view dom) noexcept -> bool {
                return dom == "gmail.com" || dom == "googlemail.com" ||
                       dom == "outlook.com" || dom == "hotmail.com" ||
                       dom == "live.com" || dom == "msn.com" ||
                       dom == "yahoo.com" || dom == "ymail.com" ||
                       dom == "rocketmail.com" || dom == "aol.com" ||
                       dom == "icloud.com" || dom == "me.com" || dom == "mac.com" ||
                       dom == "proton.me" || dom == "protonmail.com" || dom == "pm.me" ||
                       dom == "zoho.com" || dom == "zohomail.com" ||
                       dom == "gmx.com" || dom == "gmx.net" || dom == "gmx.de" ||
                       dom == "fastmail.com" || dom == "fastmail.fm" ||
                       dom == "yandex.com" || dom == "yandex.ru" || dom == "mail.ru";
            };
            if (!msg.recipient_domain.empty() &&
                !isSharedFreemailProvider(msg.recipient_domain) &&
                isExactOrSubdomainOf(host, msg.recipient_domain)) {
                return;
            }
            if (seen_dropboxes.insert(dec).second) {
                msg.dropbox_emails.push_back(std::move(dec));
            }
        };

        if (!msg.reply_to_address.empty()) {
            considerDropbox(msg.reply_to_address);
        }

        auto scanTextForDropboxes = [&](std::string_view text) {
            // 1. Scan explicit mailto: URIs case-insensitively (handles %3A-encoded prefixes like mailto:Email%3Afoo@gmail.com)
            std::size_t pos = 0;
            while (pos + 7U < text.size() && msg.dropbox_emails.size() < 8U) {
                std::size_t hit = std::string_view::npos;
                for (std::size_t p = pos; p + 7U <= text.size(); ++p) {
                    const char c0 = text[p];
                    if ((c0 == 'm' || c0 == 'M') &&
                        (text[p + 1U] == 'a' || text[p + 1U] == 'A') &&
                        (text[p + 2U] == 'i' || text[p + 2U] == 'I') &&
                        (text[p + 3U] == 'l' || text[p + 3U] == 'L') &&
                        (text[p + 4U] == 't' || text[p + 4U] == 'T') &&
                        (text[p + 5U] == 'o' || text[p + 5U] == 'O') &&
                        text[p + 6U] == ':') {
                        hit = p;
                        break;
                    }
                }
                if (hit == std::string_view::npos) {
                    break;
                }
                std::size_t end = hit + 7U;
                while (end < text.size()) {
                    const unsigned char c = static_cast<unsigned char>(text[end]);
                    if (c <= 0x20U || c == '"' || c == '\'' || c == '<' || c == '>' || c == ')' || c == ']') {
                        break;
                    }
                    ++end;
                }
                considerDropbox(text.substr(hit, end - hit));
                pos = end;
            }
            // 2. Scan plain email tokens around '@'
            pos = 0;
            while (pos < text.size() && msg.dropbox_emails.size() < 8U) {
                const std::size_t at = text.find('@', pos);
                if (at == std::string_view::npos) {
                    break;
                }
                std::size_t start = at;
                while (start > 0U && isEmailLocalChar(static_cast<unsigned char>(text[start - 1U]))) {
                    --start;
                }
                std::size_t end = at + 1U;
                while (end < text.size() && isEmailHostChar(static_cast<unsigned char>(text[end]))) {
                    ++end;
                }
                if (start < at && end > at + 1U &&
                    (start == 0U || text[start - 1U] != '/')) {
                    considerDropbox(text.substr(start, end - start));
                }
                pos = end;
            }
        };

        if (!ctx.plain_text_for_simhash.empty()) {
            scanTextForDropboxes(ctx.plain_text_for_simhash);
        }
        if (!ctx.html_for_dom_and_simhash.empty()) {
            scanTextForDropboxes(ctx.html_for_dom_and_simhash);
        }
    }

    // 6. Declarative ESP / compromised-host / SaaS attribution
    if (options.run_esp_saas_rules) {
        EspRuleEngine fallback_esp;
        const EspRuleEngine* active_esp = options.esp_engine;
        if (active_esp == nullptr) {
            (void)fallback_esp.loadDefaults();
            active_esp = &fallback_esp;
        }
        msg.esp_matches = active_esp->matchEsp(msg);
        msg.saas_matches = active_esp->matchSaas(msg.urls);
    }

    return msg;
}

} // namespace spamsheriff::parser
