#include "parser/pdf_links.h"

#include "core/sanitize.h"

#include <zlib.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace spamsheriff::parser {

namespace {

bool isPdfWhitespace(uint8_t b) noexcept {
    return b == 0x00U || b == 0x09U || b == 0x0AU || b == 0x0CU || b == 0x0DU || b == 0x20U;
}

bool isPdfDelimiter(uint8_t b) noexcept {
    return isPdfWhitespace(b) ||
           b == '(' || b == ')' || b == '<' || b == '>' ||
           b == '[' || b == ']' || b == '{' || b == '}' ||
           b == '/' || b == '%';
}

int hexNibble(uint8_t b) noexcept {
    if (b >= '0' && b <= '9') return static_cast<int>(b - '0');
    if (b >= 'a' && b <= 'f') return 10 + static_cast<int>(b - 'a');
    if (b >= 'A' && b <= 'F') return 10 + static_cast<int>(b - 'A');
    return -1;
}

// Decodes a PDF literal string starting at data[pos] == '(' and advances pos past ')'.
bool parsePdfLiteralString(std::string_view data, std::size_t& pos, std::string& out) {
    if (pos >= data.size() || data[pos] != '(') {
        return false;
    }
    ++pos;
    out.clear();
    int depth = 1;
    constexpr std::size_t kMaxUriLen = 8192U;

    while (pos < data.size() && depth > 0) {
        const char ch = data[pos++];
        if (ch == '\\') {
            if (pos >= data.size()) {
                break;
            }
            if (out.size() >= kMaxUriLen) {
                return false;
            }
            const char esc = data[pos++];
            switch (esc) {
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case '(': out.push_back('('); break;
                case ')': out.push_back(')'); break;
                case '\\': out.push_back('\\'); break;
                case '\r':
                    if (pos < data.size() && data[pos] == '\n') {
                        ++pos;
                    }
                    break;
                case '\n':
                    break;
                default:
                    if (esc >= '0' && esc <= '7') {
                        unsigned int val = static_cast<unsigned int>(esc - '0');
                        for (int k = 0; k < 2 && pos < data.size(); ++k) {
                            const char od = data[pos];
                            if (od >= '0' && od <= '7') {
                                val = (val << 3U) | static_cast<unsigned int>(od - '0');
                                ++pos;
                            } else {
                                break;
                            }
                        }
                        out.push_back(static_cast<char>(val & 0xFFU));
                    } else {
                        out.push_back(esc);
                    }
                    break;
            }
        } else if (ch == '(') {
            ++depth;
            if (out.size() < kMaxUriLen) {
                out.push_back('(');
            }
        } else if (ch == ')') {
            --depth;
            if (depth > 0 && out.size() < kMaxUriLen) {
                out.push_back(')');
            }
        } else {
            if (out.size() < kMaxUriLen) {
                out.push_back(ch);
            }
        }
    }
    return depth == 0 && !out.empty();
}

// Decodes a PDF hex string starting at data[pos] == '<' (not "<<") and advances pos past '>'.
bool parsePdfHexString(std::string_view data, std::size_t& pos, std::string& out) {
    if (pos >= data.size() || data[pos] != '<') {
        return false;
    }
    if (pos + 1U < data.size() && data[pos + 1U] == '<') {
        return false;
    }
    ++pos;
    out.clear();
    constexpr std::size_t kMaxUriLen = 8192U;
    int hi = -1;

    while (pos < data.size()) {
        const uint8_t b = static_cast<uint8_t>(data[pos++]);
        if (b == '>') {
            if (hi >= 0 && out.size() < kMaxUriLen) {
                out.push_back(static_cast<char>(hi << 4));
            }
            return !out.empty();
        }
        if (isPdfWhitespace(b)) {
            continue;
        }
        const int nib = hexNibble(b);
        if (nib < 0) {
            return false;
        }
        if (hi < 0) {
            hi = nib;
        } else {
            if (out.size() < kMaxUriLen) {
                out.push_back(static_cast<char>((hi << 4) | nib));
            }
            hi = -1;
        }
    }
    return false;
}

void pushUniqueUri(
    std::string uri,
    std::vector<std::string>& out,
    std::unordered_set<std::string>& seen,
    std::size_t max_links) {
    if (out.size() >= max_links) {
        return;
    }
    // Strip UTF-16BE BOM if PDF encoded a URI as UTF-16BE hex string (FE FF ...)
    if (uri.size() >= 2U &&
        static_cast<uint8_t>(uri[0]) == 0xFEU &&
        static_cast<uint8_t>(uri[1]) == 0xFFU) {
        std::string ascii_utf8;
        ascii_utf8.reserve(uri.size() / 2U);
        for (std::size_t i = 2U; i + 1U < uri.size(); i += 2U) {
            const uint16_t cp =
                (static_cast<uint16_t>(static_cast<uint8_t>(uri[i])) << 8U) |
                static_cast<uint16_t>(static_cast<uint8_t>(uri[i + 1U]));
            if (cp < 0x80U) {
                ascii_utf8.push_back(static_cast<char>(cp));
            } else if (cp < 0x800U) {
                ascii_utf8.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
                ascii_utf8.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
            } else {
                ascii_utf8.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
                ascii_utf8.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
                ascii_utf8.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
            }
        }
        uri = std::move(ascii_utf8);
    }

    std::string clean = core::sanitizeUtf8(uri);
    std::size_t start = 0;
    while (start < clean.size() && isPdfWhitespace(static_cast<uint8_t>(clean[start]))) {
        ++start;
    }
    clean.erase(0, start);
    while (!clean.empty() && isPdfWhitespace(static_cast<uint8_t>(clean.back()))) {
        clean.pop_back();
    }
    if (clean.empty()) {
        return;
    }
    if (seen.insert(clean).second) {
        out.push_back(std::move(clean));
    }
}

void scanBufferForPdfUris(
    std::string_view buf,
    std::vector<std::string>& out,
    std::unordered_set<std::string>& seen,
    std::size_t max_links) {
    std::size_t pos = 0;
    while (pos < buf.size() && out.size() < max_links) {
        const std::size_t hit = buf.find("/URI", pos);
        if (hit == std::string_view::npos) {
            break;
        }
        pos = hit + 4U;
        if (pos < buf.size() && !isPdfDelimiter(static_cast<uint8_t>(buf[pos]))) {
            // Part of a longer PDF name like /URIAction
            continue;
        }
        while (pos < buf.size() && isPdfWhitespace(static_cast<uint8_t>(buf[pos]))) {
            ++pos;
        }
        if (pos >= buf.size()) {
            break;
        }
        std::string decoded;
        if (buf[pos] == '(') {
            if (parsePdfLiteralString(buf, pos, decoded)) {
                pushUniqueUri(std::move(decoded), out, seen, max_links);
            }
        } else if (buf[pos] == '<' && (pos + 1U >= buf.size() || buf[pos + 1U] != '<')) {
            if (parsePdfHexString(buf, pos, decoded)) {
                pushUniqueUri(std::move(decoded), out, seen, max_links);
            }
        }
    }
}

std::optional<std::size_t> directStreamLength(std::string_view dict) noexcept {
    constexpr std::string_view key = "/Length";
    std::size_t pos = 0;
    while ((pos = dict.find(key, pos)) != std::string_view::npos) {
        pos += key.size();
        if (pos == dict.size() || !isPdfWhitespace(static_cast<uint8_t>(dict[pos]))) {
            continue; // e.g. /Length1
        }
        while (pos < dict.size() && isPdfWhitespace(static_cast<uint8_t>(dict[pos]))) {
            ++pos;
        }
        if (pos < dict.size() && dict[pos] == '+') {
            ++pos;
        }
        std::size_t length = 0;
        const auto parsed = std::from_chars(dict.data() + pos, dict.data() + dict.size(), length);
        if (parsed.ec != std::errc{}) {
            return std::nullopt;
        }
        pos = static_cast<std::size_t>(parsed.ptr - dict.data());
        while (pos < dict.size() && isPdfWhitespace(static_cast<uint8_t>(dict[pos]))) {
            ++pos;
        }
        // An indirect reference such as /Length 12 0 R is not a byte count.
        if (dict.substr(pos).starts_with('/') || dict.substr(pos).starts_with(">>")) {
            return length;
        }
        return std::nullopt;
    }
    return std::nullopt;
}

bool dictionaryRequestsFlate(std::string_view dict) noexcept {
    if (dict.find("/FlateDecode") != std::string_view::npos) {
        return true;
    }
    // PDF also permits the abbreviation /Fl inside inline/abbreviated filters
    const std::size_t fl = dict.find("/Fl");
    if (fl != std::string_view::npos) {
        const std::size_t after = fl + 3U;
        if (after >= dict.size() || isPdfDelimiter(static_cast<uint8_t>(dict[after]))) {
            return true;
        }
    }
    return false;
}

enum class InflateStatus {
    Ok,
    InvalidStream,
    BombInflatedLimit,
    BombRatioLimit,
};

InflateStatus boundedInflateZlib(
    std::span<const uint8_t> compressed,
    const PdfLimits& limits,
    std::size_t& cumulative_inflated,
    std::string& out_inflated,
    int window_bits) {
    out_inflated.clear();
    if (compressed.empty()) {
        return InflateStatus::InvalidStream;
    }

    z_stream zs{};
    if (inflateInit2(&zs, window_bits) != Z_OK) {
        return InflateStatus::InvalidStream;
    }

    struct ZStreamGuard {
        z_stream* ptr;
        ~ZStreamGuard() { inflateEnd(ptr); }
    } guard{&zs};

    zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(compressed.data()));
    // Feed in chunks safely even if compressed.size() > UINT_MAX (never happens under 25 MiB cap)
    zs.avail_in = static_cast<uInt>(compressed.size());

    std::array<uint8_t, 16384U> chunk{};
    std::size_t stream_inflated = 0;

    while (true) {
        zs.next_out = chunk.data();
        const auto space = std::min(chunk.size(), limits.max_inflated_bytes - cumulative_inflated);
        if (space == 0U) {
            return InflateStatus::BombInflatedLimit;
        }
        zs.avail_out = static_cast<uInt>(space);

        const int rc = inflate(&zs, Z_NO_FLUSH);
        const std::size_t produced = space - zs.avail_out;

        if (produced > 0U) {
            // Strictly reject total inflated >= max_inflated_bytes (1 MiB)
            if (cumulative_inflated + produced >= limits.max_inflated_bytes) {
                cumulative_inflated += produced;
                out_inflated.clear();
                return InflateStatus::BombInflatedLimit;
            }
            stream_inflated += produced;
            cumulative_inflated += produced;

            // Use consumed bytes, so trailing padding cannot hide a bomb.
            if (stream_inflated > zs.total_in * limits.max_compression_ratio) {
                out_inflated.clear();
                return InflateStatus::BombRatioLimit;
            }

            out_inflated.append(reinterpret_cast<const char*>(chunk.data()), produced);
        }

        if (rc == Z_STREAM_END) {
            return InflateStatus::Ok;
        }
        if (rc != Z_OK) {
            out_inflated.clear();
            return InflateStatus::InvalidStream;
        }
        if (zs.avail_in == 0U && produced == 0U) {
            out_inflated.clear();
            return InflateStatus::InvalidStream;
        }
    }
}

} // namespace

PdfExtractResult extractPdfLinks(
    std::span<const uint8_t> pdf_bytes,
    const PdfLimits& requested) {
    constexpr PdfLimits hard{};
    auto limits = requested;
    limits.max_inflated_bytes = std::min(limits.max_inflated_bytes, hard.max_inflated_bytes);
    if (limits.max_compression_ratio == 0 || limits.max_compression_ratio > hard.max_compression_ratio) {
        limits.max_compression_ratio = hard.max_compression_ratio;
    }
    limits.max_streams = std::min(limits.max_streams, hard.max_streams);
    limits.max_links = std::min(limits.max_links, hard.max_links);
    PdfExtractResult result;
    if (pdf_bytes.empty()) {
        return result;
    }

    const std::string_view view(
        reinterpret_cast<const char*>(pdf_bytes.data()), pdf_bytes.size());
    std::unordered_set<std::string> seen_uris;

    // 1. Scan uncompressed PDF bytes for direct /URI (...) and /URI <hex>
    scanBufferForPdfUris(view, result.raw_uris, seen_uris, limits.max_links);

    // 2. Scan PDF stream ... endstream blocks for FlateDecode & /ObjStm compressed objects
    std::size_t pos = 0;
    std::size_t streams_seen = 0;

    while (pos < view.size() &&
           streams_seen < limits.max_streams &&
           result.raw_uris.size() < limits.max_links &&
           !result.bomb_detected) {
        const std::size_t kw = view.find("stream", pos);
        if (kw == std::string_view::npos) {
            break;
        }

        // Ensure "stream" is a standalone keyword (not "endstream" or part of an identifier)
        const bool prev_ok = (kw == 0U) || isPdfDelimiter(static_cast<uint8_t>(view[kw - 1U]));
        const std::size_t after_kw = kw + 6U;
        if (!prev_ok || after_kw >= view.size()) {
            pos = kw + 6U;
            continue;
        }

        // PDF spec §7.3.8.1: "stream" is followed immediately by CRLF or LF (optionally preceded by spaces)
        std::size_t data_start = after_kw;
        while (data_start < view.size() && view[data_start] == ' ') {
            ++data_start;
        }
        if (data_start < view.size() && view[data_start] == '\r') {
            ++data_start;
            if (data_start < view.size() && view[data_start] == '\n') {
                ++data_start;
            }
        } else if (data_start < view.size() && view[data_start] == '\n') {
            ++data_start;
        } else {
            pos = after_kw;
            continue;
        }

        // Look backward up to 4 KiB for the preceding stream dictionary << ... >>
        const std::size_t dict_search_start = (kw > 4096U) ? (kw - 4096U) : 0U;
        const std::string_view pre_window = view.substr(dict_search_start, kw - dict_search_start);
        const std::size_t dict_open = pre_window.rfind("<<");
        const std::string_view dict_view =
            (dict_open != std::string_view::npos) ? pre_window.substr(dict_open) : std::string_view{};

        // Compressed bytes may contain "endstream" or end with CR/LF.
        // Trust a direct count only when it lands at the stream terminator.
        constexpr std::string_view terminator = "endstream";
        std::size_t data_end = data_start;
        std::size_t end_kw = std::string_view::npos;
        if (const auto length = directStreamLength(dict_view);
            length && *length <= view.size() - data_start) {
            data_end = data_start + *length;
            auto marker = data_end;
            while (marker < view.size() && isPdfWhitespace(static_cast<uint8_t>(view[marker]))) {
                ++marker;
            }
            if (view.substr(marker).starts_with(terminator)) {
                end_kw = marker;
            }
        }
        if (end_kw == std::string_view::npos) {
            end_kw = view.find(terminator, data_start);
            if (end_kw == std::string_view::npos) {
                break;
            }
            data_end = end_kw;
            if (data_end > data_start && view[data_end - 1U] == '\n') {
                --data_end;
            }
            if (data_end > data_start && view[data_end - 1U] == '\r') {
                --data_end;
            }
        }
        pos = end_kw + terminator.size();
        ++streams_seen;

        if (!dictionaryRequestsFlate(dict_view)) {
            continue;
        }
        if (data_end <= data_start) {
            continue;
        }

        const std::span<const uint8_t> comp_slice(
            pdf_bytes.data() + data_start, data_end - data_start);
        std::string inflated;
        std::size_t next_total = result.total_inflated_bytes;
        InflateStatus st = boundedInflateZlib(
            comp_slice, limits, next_total, inflated, MAX_WBITS);

        if (st == InflateStatus::InvalidStream) {
            // Fallback to raw deflate in case a malformed PDF omitted the 2-byte zlib wrapper
            next_total = result.total_inflated_bytes;
            st = boundedInflateZlib(
                comp_slice, limits, next_total, inflated, -MAX_WBITS);
        }

        if (st == InflateStatus::BombInflatedLimit) {
            result.bomb_detected = true;
            result.total_inflated_bytes = next_total;
            result.warnings.emplace_back("pdf_flatedecode_inflated_size_limit_exceeded");
            break;
        }
        if (st == InflateStatus::BombRatioLimit) {
            result.bomb_detected = true;
            result.total_inflated_bytes = next_total;
            result.warnings.emplace_back("pdf_flatedecode_compression_ratio_bomb_detected");
            break;
        }
        if (st == InflateStatus::Ok) {
            result.total_inflated_bytes = next_total;
            ++result.streams_decompressed;
            // Works identically for regular compressed streams AND /ObjStm object streams
            scanBufferForPdfUris(inflated, result.raw_uris, seen_uris, limits.max_links);
        }
    }

    if (streams_seen >= limits.max_streams) {
        result.warnings.emplace_back("pdf_max_streams_cap_reached");
    }

    return result;
}

} // namespace spamsheriff::parser
