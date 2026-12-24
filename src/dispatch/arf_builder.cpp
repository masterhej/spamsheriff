#include "dispatch/arf_builder.h"

#include "core/paths.h"
#include "core/sanitize.h"
#include "parser/mime_parser.h"
#include "parser/url_extract.h"

#include <nuski/core/json.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#else
#include <future>
#include <spawn.h>
#include <sys/wait.h>
#include <system_error>
#include <thread>
#ifdef __APPLE__
#include <crt_externs.h>
#else
extern char** environ;
#endif
#endif

namespace spamsheriff::dispatch {

namespace {

constexpr std::size_t kMaxSmtpLineOctets = 998U;
constexpr std::string_view kRedactedEmail = "redacted@redacted.invalid";
constexpr std::string_view kRedactedToken = "[REDACTED]";

bool isAsciiSpace(unsigned char c) noexcept {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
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

bool equalsIgnoreCase(std::string_view a, std::string_view b) noexcept {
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
    return equalsIgnoreCase(s.substr(0, prefix.size()), prefix);
}

std::string randomHexBytes(std::size_t num_bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::vector<uint8_t> buf(num_bytes, 0U);
    if (RAND_bytes(buf.data(), static_cast<int>(buf.size())) != 1) {
        throw std::runtime_error("ARF random byte generation failed");
    }
    std::string out;
    out.reserve(num_bytes * 2U);
    for (uint8_t b : buf) {
        out.push_back(kHex[(b >> 4U) & 0x0FU]);
        out.push_back(kHex[b & 0x0FU]);
    }
    return out;
}

std::string urlEncode(std::string_view s, bool encode_all) {
    static constexpr char kHexUpper[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size() * 3U);
    for (unsigned char c : s) {
        const bool unreserved =
            (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~';
        if (!encode_all && unreserved) {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHexUpper[(c >> 4U) & 0x0FU]);
            out.push_back(kHexUpper[c & 0x0FU]);
        }
    }
    return out;
}

std::string urlEncodeWithDots(std::string_view s) {
    static constexpr char kHexUpper[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size() * 3U);
    for (unsigned char c : s) {
        const bool keep =
            (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (keep) {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHexUpper[(c >> 4U) & 0x0FU]);
            out.push_back(kHexUpper[c & 0x0FU]);
        }
    }
    return out;
}

// Decodes base64 tolerating whitespace (CR/LF/spaces) and optional missing '=' padding.
std::optional<std::vector<uint8_t>> decodeMimeBase64(std::string_view input) {
    std::string clean;
    clean.reserve(input.size());
    for (unsigned char c : input) {
        if (isAsciiSpace(c)) {
            continue;
        }
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=') {
            clean.push_back(static_cast<char>(c));
        } else {
            return std::nullopt;
        }
    }
    while ((clean.size() % 4U) != 0U) {
        clean.push_back('=');
    }
    return core::base64Decode(clean);
}

// Encodes bytes to 7-bit safe RFC 2045 quoted-printable (<= 76 chars per line, CRLF).
std::string encodeQuotedPrintable7Bit(std::string_view input) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(input.size() + input.size() / 8U + 16U);

    std::size_t line_len = 0;
    auto softBreak = [&]() {
        out.append("=\r\n");
        line_len = 0;
    };
    auto emitEncoded = [&](unsigned char b) {
        if (line_len + 3U > 75U) {
            softBreak();
        }
        out.push_back('=');
        out.push_back(kHex[(b >> 4U) & 0x0FU]);
        out.push_back(kHex[b & 0x0FU]);
        line_len += 3U;
    };

    for (std::size_t i = 0; i < input.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(input[i]);
        if (c == '\0') {
            continue;
        }
        if (c == '\r') {
            if (i + 1U < input.size() && input[i + 1U] == '\n') {
                ++i;
            }
            out.append("\r\n");
            line_len = 0;
            continue;
        }
        if (c == '\n') {
            out.append("\r\n");
            line_len = 0;
            continue;
        }

        const bool at_eol = (i + 1U == input.size()) ||
                            input[i + 1U] == '\r' || input[i + 1U] == '\n';
        const bool is_space = (c == ' ' || c == '\t');
        const bool safe_literal =
            (c >= 33U && c <= 126U && c != '=') || (is_space && !at_eol);

        // Protect leading "From " and leading "." at start of line.
        if (line_len == 0 && (c == '.' || c == 'F')) {
            emitEncoded(c);
            continue;
        }

        if (safe_literal) {
            if (line_len + 1U > 75U) {
                softBreak();
            }
            out.push_back(static_cast<char>(c));
            ++line_len;
        } else {
            emitEncoded(c);
        }
    }
    return out;
}

struct RawHeaderEntry {
    std::string name_lower;
    std::size_t offset = 0;
    std::size_t length = 0;
    std::size_t colon_offset = 0; // relative to raw_email
};

struct SplitMessage {
    std::string_view header_block; // excludes blank separator line
    std::string_view separator;    // "\r\n" or "\n" blank line, or empty if no body
    std::string_view body;
    std::vector<RawHeaderEntry> headers;
};

SplitMessage splitRawHeaders(std::string_view raw) {
    SplitMessage out;

    // Locate header/body separator ("\r\n\r\n" or "\n\n", or leading blank line).
    std::size_t hdr_end = raw.size();
    std::size_t body_start = raw.size();
    std::size_t sep_start = raw.size();

    if (raw.size() >= 2U && raw[0] == '\r' && raw[1] == '\n') {
        hdr_end = 0;
        sep_start = 0;
        body_start = 2U;
    } else if (!raw.empty() && raw[0] == '\n') {
        hdr_end = 0;
        sep_start = 0;
        body_start = 1U;
    } else {
        for (std::size_t i = 0; i < raw.size(); ++i) {
            if (raw[i] == '\r' && i + 3U < raw.size() &&
                raw[i + 1U] == '\n' && raw[i + 2U] == '\r' && raw[i + 3U] == '\n') {
                hdr_end = i + 2U;
                sep_start = i + 2U;
                body_start = i + 4U;
                break;
            }
            if (raw[i] == '\n' && i + 1U < raw.size() && raw[i + 1U] == '\n') {
                hdr_end = i + 1U;
                sep_start = i + 1U;
                body_start = i + 2U;
                break;
            }
        }
    }

    out.header_block = raw.substr(0, hdr_end);
    out.separator = raw.substr(sep_start, body_start - sep_start);
    out.body = raw.substr(body_start);

    // Parse unfolded logical headers preserving exact byte spans.
    std::size_t pos = 0;
    while (pos < hdr_end) {
        std::size_t line_end = pos;
        while (line_end < hdr_end && raw[line_end] != '\n') {
            ++line_end;
        }
        if (line_end < hdr_end && raw[line_end] == '\n') {
            ++line_end;
        }

        const bool is_fold =
            !out.headers.empty() && pos < hdr_end && (raw[pos] == ' ' || raw[pos] == '\t');
        if (is_fold) {
            out.headers.back().length = line_end - out.headers.back().offset;
        } else {
            const std::string_view line = raw.substr(pos, line_end - pos);
            const std::size_t colon = line.find(':');
            RawHeaderEntry entry;
            entry.offset = pos;
            entry.length = line_end - pos;
            if (colon != std::string_view::npos) {
                entry.colon_offset = pos + colon;
                entry.name_lower = core::toLowerAscii(trimAscii(line.substr(0, colon)));
            } else {
                entry.colon_offset = pos;
            }
            out.headers.push_back(std::move(entry));
        }
        pos = line_end;
    }
    return out;
}

std::string unfoldValue(std::string_view raw_val) {
    std::string out;
    out.reserve(raw_val.size());
    for (std::size_t i = 0; i < raw_val.size(); ++i) {
        if (raw_val[i] == '\r' || raw_val[i] == '\n') {
            if (!out.empty() && out.back() != ' ') {
                out.push_back(' ');
            }
            continue;
        }
        out.push_back(raw_val[i]);
    }
    return std::string(trimAscii(out));
}

// Extracts the value of a MIME header parameter like boundary="..." or charset=...
std::string extractHeaderParam(std::string_view header_val, std::string_view param_name) {
    const std::string lower = core::toLowerAscii(header_val);
    const std::string needle = core::toLowerAscii(param_name) + "=";
    std::size_t pos = 0;
    while (pos < lower.size()) {
        const std::size_t found = lower.find(needle, pos);
        if (found == std::string::npos) {
            return {};
        }
        if (found > 0U) {
            const char prev = lower[found - 1U];
            if (prev != ';' && prev != ' ' && prev != '\t') {
                pos = found + 1U;
                continue;
            }
        }
        std::size_t val_start = found + needle.size();
        while (val_start < header_val.size() && isAsciiSpace(static_cast<unsigned char>(header_val[val_start]))) {
            ++val_start;
        }
        if (val_start >= header_val.size()) {
            return {};
        }
        if (header_val[val_start] == '"') {
            ++val_start;
            std::string out;
            while (val_start < header_val.size() && header_val[val_start] != '"') {
                if (header_val[val_start] == '\\' && val_start + 1U < header_val.size()) {
                    ++val_start;
                }
                out.push_back(header_val[val_start++]);
            }
            return out;
        }
        std::size_t val_end = val_start;
        while (val_end < header_val.size() && header_val[val_end] != ';' &&
               !isAsciiSpace(static_cast<unsigned char>(header_val[val_end]))) {
            ++val_end;
        }
        return std::string(header_val.substr(val_start, val_end - val_start));
    }
    return {};
}

// Extracts base media type (e.g., "text/html", "multipart/alternative") from Content-Type value.
std::string extractMediaType(std::string_view content_type_val) {
    const std::size_t semi = content_type_val.find(';');
    const std::string_view base = (semi == std::string_view::npos)
        ? content_type_val
        : content_type_val.substr(0, semi);
    return core::toLowerAscii(trimAscii(base));
}

bool isDirectRecipientHeader(std::string_view name_lower) noexcept {
    return name_lower == "delivered-to" ||
           name_lower == "x-original-to" ||
           name_lower == "envelope-to" ||
           name_lower == "x-forwarded-to" ||
           name_lower == "x-delivered-to" ||
           name_lower == "x-envelope-to" ||
           name_lower == "x-alidm-rcptto" ||
           name_lower == "x-failed-recipients" ||
           name_lower == "original-recipient" ||
           name_lower == "final-recipient";
}

bool isRecipientHeader(std::string_view name) noexcept {
    return isDirectRecipientHeader(name) || name == "to" || name == "cc" || name == "bcc" ||
           name == "resent-to" || name == "resent-cc" || name == "resent-bcc";
}

bool isPreservedEspHeader(std::string_view name_lower) noexcept {
    return name_lower == "x-sg-eid" ||
           name_lower == "x-sg-id" ||
           name_lower == "x-ses-outgoing" ||
           name_lower == "feedback-id" ||
           name_lower == "x-mailgun-sending-ip" ||
           name_lower == "x-mailgun-sid" ||
           name_lower == "x-mc-user" ||
           name_lower == "x-campaign-id" ||
           name_lower == "x-pm-message-id";
}

void pushUniqueNonEmpty(std::vector<std::string>& out, std::string val) {
    if (val.empty()) {
        return;
    }
    if (std::find(out.begin(), out.end(), val) == out.end()) {
        out.push_back(std::move(val));
    }
}

struct IdentityNeedles {
    // Lowercased needles for case-insensitive matching (raw, URL-encoded, VERP, hashes).
    std::vector<std::string> ci_needles;
    // Exact-case needles for base64/base64url matching (plus lowercase base64).
    std::vector<std::string> cs_needles;
    // Raw lowercased identity strings for HTML-entity-decoded span matching.
    std::vector<std::string> raw_lower_identities;
};

IdentityNeedles buildStrictIdentityNeedles(
    const std::vector<core::UserIdentityRecord>& identities,
    std::string_view raw_email = {},
    std::string_view original_rcpt_to = {}) {
    IdentityNeedles result;

    auto addDerivatives = [&](std::string_view token_raw) {
        const std::string_view trimmed = trimAscii(token_raw);
        if (trimmed.size() < 3U) {
            return;
        }
        const std::string lower = core::toLowerAscii(trimmed);
        pushUniqueNonEmpty(result.raw_lower_identities, lower);
        pushUniqueNonEmpty(result.ci_needles, lower);

        // URL-encoded variants
        const std::string ue_std = core::toLowerAscii(urlEncode(lower, false));
        if (ue_std != lower) {
            pushUniqueNonEmpty(result.ci_needles, ue_std);
        }
        const std::string ue_dots = core::toLowerAscii(urlEncodeWithDots(lower));
        if (ue_dots != lower) {
            pushUniqueNonEmpty(result.ci_needles, ue_dots);
        }
        const std::string ue_all = core::toLowerAscii(urlEncode(lower, true));
        pushUniqueNonEmpty(result.ci_needles, ue_all);

        // Base64 & Base64URL (of lowercase and original case, with and without padding)
        auto addBase64Forms = [&](std::string_view src) {
            const auto bytes = std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(src.data()), src.size());
            std::string b64 = core::base64Encode(bytes);
            if (b64.size() >= 4U) {
                pushUniqueNonEmpty(result.cs_needles, b64);
                std::string unpadded = b64;
                while (!unpadded.empty() && unpadded.back() == '=') {
                    unpadded.pop_back();
                }
                if (unpadded.size() >= 4U) {
                    pushUniqueNonEmpty(result.cs_needles, unpadded);
                }
            }
            const std::string b64u = core::base64UrlEncode(bytes);
            if (b64u.size() >= 4U) {
                pushUniqueNonEmpty(result.cs_needles, b64u);
            }
        };
        addBase64Forms(lower);
        if (trimmed != lower) {
            addBase64Forms(trimmed);
        }

        // Cryptographic hashes (MD5, SHA-1, SHA-256)
        pushUniqueNonEmpty(result.ci_needles, core::md5Hex(lower));
        pushUniqueNonEmpty(result.ci_needles, core::sha1Hex(lower));
        pushUniqueNonEmpty(result.ci_needles, core::sha256Hex(lower));
        if (trimmed != lower) {
            pushUniqueNonEmpty(result.ci_needles, core::md5Hex(trimmed));
            pushUniqueNonEmpty(result.ci_needles, core::sha1Hex(trimmed));
            pushUniqueNonEmpty(result.ci_needles, core::sha256Hex(trimmed));
        }

        // VERP local=domain form for email addresses
        const std::size_t at = lower.find('@');
        if (at != std::string::npos && at > 0U && at + 1U < lower.size()) {
            std::string verp = lower;
            verp[at] = '=';
            pushUniqueNonEmpty(result.ci_needles, verp);
            const std::string verp_ue = core::toLowerAscii(urlEncode(verp, false));
            pushUniqueNonEmpty(result.ci_needles, verp_ue);
        }
    };

    for (const auto& id : identities) {
        addDerivatives(id.email_lower);
        const std::string lower_email = core::toLowerAscii(trimAscii(id.email_lower));
        const std::size_t at = lower_email.find('@');
        if (at != std::string::npos && at >= 3U) {
            addDerivatives(std::string_view(lower_email).substr(0, at));
        }
        for (const auto& alias : id.aliases) {
            addDerivatives(alias);
            const std::string lower_alias = core::toLowerAscii(trimAscii(alias));
            const std::size_t a_at = lower_alias.find('@');
            if (a_at != std::string::npos && a_at >= 3U) {
                addDerivatives(std::string_view(lower_alias).substr(0, a_at));
            }
        }
        if (trimAscii(id.display_name).size() >= 3U) {
            addDerivatives(id.display_name);
        }
    }

    // A message may have arrived through an unconfigured alias. Match the full
    // mailbox only, since common local parts such as "info" also occur in URLs.
    if (!original_rcpt_to.empty()) addDerivatives(original_rcpt_to);
    if (!raw_email.empty()) {
        std::vector<std::string> recipients;
        for (const auto& h : splitRawHeaders(raw_email).headers) {
            if (!isRecipientHeader(h.name_lower)) continue;
            auto value = raw_email.substr(h.colon_offset + 1, h.offset + h.length - h.colon_offset - 1);
            // Bound derivative generation for large mailing lists. Strict Privacy
            // masks the recipient headers even when no usable mailbox is found.
            while (!value.empty() && recipients.size() < 8) {
                const auto end = value.find_first_of(" \t\r\n<>,;\"");
                const auto token = value.substr(0, end);
                const auto at = token.find('@');
                if (at != token.npos && at > 0 && at + 1 < token.size() && token.size() <= 254) {
                    pushUniqueNonEmpty(recipients, std::string(token));
                }
                if (end == value.npos) break;
                value.remove_prefix(end + 1);
            }
            if (recipients.size() >= 8) break;
        }
        for (const auto& mailbox : recipients) addDerivatives(mailbox);
    }

    // Sort longest-first so full emails/hashes match before shorter local-part substrings.
    auto byLenDesc = [](const std::string& a, const std::string& b) {
        return a.size() > b.size();
    };
    std::sort(result.ci_needles.begin(), result.ci_needles.end(), byLenDesc);
    std::sort(result.cs_needles.begin(), result.cs_needles.end(), byLenDesc);
    std::sort(result.raw_lower_identities.begin(), result.raw_lower_identities.end(), byLenDesc);
    return result;
}

// Decodes HTML entities character-by-character while tracking source byte spans so
// arbitrary partial/full HTML-entity obfuscations (e.g. "a&#108;ice&#64;example.com")
// are replaced cleanly in-place.
std::string scrubHtmlEntityEncodedIdentities(
    std::string_view input,
    const std::vector<std::string>& raw_lower_identities,
    std::size_t* redactions) {
    if (input.empty() || raw_lower_identities.empty() || input.find_first_of("&%") == std::string_view::npos) {
        return std::string(input);
    }

    struct MappedChar {
        char lower_ch;
        std::size_t orig_start;
        std::size_t orig_end;
    };

    std::vector<MappedChar> mapped;
    mapped.reserve(input.size());

    auto toLower = [](unsigned char c) noexcept -> char {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : static_cast<char>(c);
    };

    std::size_t i = 0;
    while (i < input.size()) {
        if (input[i] == '%' && i + 2 < input.size()) {
            const auto decoded = parser::percentDecodeBounded(input.substr(i, 3));
            if (decoded.size() == 1) {
                mapped.push_back({toLower(decoded.front()), i, i + 3});
                i += 3;
                continue;
            }
        }
        if (input[i] == '&') {
            const auto end = input.substr(i, 17).find(';');
            if (end != std::string_view::npos) {
                const auto semi = i + end;
                const std::string_view ent = input.substr(i, semi - i + 1U);
                std::string decoded;
                if (equalsIgnoreCase(ent, "&commat;")) {
                    decoded = "@";
                } else if (equalsIgnoreCase(ent, "&period;")) {
                    decoded = ".";
                } else if (equalsIgnoreCase(ent, "&plus;")) {
                    decoded = "+";
                } else {
                    decoded = parser::decodeHtmlEntities(ent);
                }
                if (decoded != ent && !decoded.empty()) {
                    for (unsigned char c : decoded) {
                        mapped.push_back({toLower(c), i, semi + 1U});
                    }
                    i = semi + 1U;
                    continue;
                }
            }
        }
        mapped.push_back({toLower(static_cast<unsigned char>(input[i])), i, i + 1U});
        ++i;
    }

    std::string decoded_lower;
    decoded_lower.reserve(mapped.size());
    for (const auto& mc : mapped) {
        decoded_lower.push_back(mc.lower_ch);
    }

    std::vector<std::pair<std::size_t, std::size_t>> spans;
    for (const auto& needle : raw_lower_identities) {
        if (needle.size() < 3U) {
            continue;
        }
        std::size_t pos = 0;
        while ((pos = decoded_lower.find(needle, pos)) != std::string::npos) {
            const std::size_t orig_start = mapped[pos].orig_start;
            const std::size_t orig_end = mapped[pos + needle.size() - 1U].orig_end;
            spans.emplace_back(orig_start, orig_end);
            pos += needle.size();
        }
    }

    if (spans.empty()) {
        return std::string(input);
    }

    std::sort(spans.begin(), spans.end());
    std::vector<std::pair<std::size_t, std::size_t>> merged;
    for (const auto& sp : spans) {
        if (merged.empty() || sp.first > merged.back().second) {
            merged.push_back(sp);
        } else if (sp.second > merged.back().second) {
            merged.back().second = sp.second;
        }
    }

    std::string out;
    out.reserve(input.size());
    std::size_t cursor = 0;
    for (const auto& sp : merged) {
        out.append(input.substr(cursor, sp.first - cursor));
        out.append(kRedactedToken);
        cursor = sp.second;
        if (redactions != nullptr) {
            ++(*redactions);
        }
    }
    out.append(input.substr(cursor));
    return out;
}

std::string replaceAllCaseInsensitive(
    std::string_view input,
    std::string_view needle_lower,
    std::string_view replacement,
    std::size_t* count) {
    if (needle_lower.empty() || input.size() < needle_lower.size()) {
        return std::string(input);
    }
    const std::string lower = core::toLowerAscii(input);
    std::string out;
    out.reserve(input.size());
    std::size_t pos = 0;
    while (pos < input.size()) {
        const std::size_t found = lower.find(needle_lower, pos);
        if (found == std::string::npos) {
            out.append(input.substr(pos));
            break;
        }
        out.append(input.substr(pos, found - pos));
        out.append(replacement);
        if (count != nullptr) {
            ++(*count);
        }
        pos = found + needle_lower.size();
    }
    return out;
}

std::string replaceAllCaseSensitive(
    std::string_view input,
    std::string_view needle,
    std::string_view replacement,
    std::size_t* count) {
    if (needle.empty() || input.size() < needle.size()) {
        return std::string(input);
    }
    std::string out;
    out.reserve(input.size());
    std::size_t pos = 0;
    while (pos < input.size()) {
        const std::size_t found = input.find(needle, pos);
        if (found == std::string::npos) {
            out.append(input.substr(pos));
            break;
        }
        out.append(input.substr(pos, found - pos));
        out.append(replacement);
        if (count != nullptr) {
            ++(*count);
        }
        pos = found + needle.size();
    }
    return out;
}

// Scrubs common recipient/tracking query parameter values (e.g. ?email=..., &trk=..., &mc_eid=...).
std::string scrubTrackingQueryTokens(std::string_view input, std::size_t* count) {
    static constexpr std::array<std::string_view, 14> kTrackingParams = {
        "email=", "e=", "recipient=", "rcpt=", "subscriber=", "sub_id=",
        "userid=", "uid=", "mc_eid=", "vero_id=", "trk=", "track=",
        "recipient_id=", "utm_id=",
    };
    std::string cur(input);
    for (const auto param : kTrackingParams) {
        const std::string lower = core::toLowerAscii(cur);
        std::string next;
        next.reserve(cur.size());
        std::size_t pos = 0;
        while (pos < cur.size()) {
            const std::size_t found = lower.find(param, pos);
            if (found == std::string::npos) {
                next.append(cur.substr(pos));
                break;
            }
            const bool valid_delim = (found > 0U) &&
                (cur[found - 1U] == '?' || cur[found - 1U] == '&' || cur[found - 1U] == ';');
            if (!valid_delim) {
                next.append(cur.substr(pos, found - pos + 1U));
                pos = found + 1U;
                continue;
            }
            const std::size_t val_start = found + param.size();
            std::size_t val_end = val_start;
            while (val_end < cur.size()) {
                const unsigned char c = static_cast<unsigned char>(cur[val_end]);
                if (c == '&' || c == '#' || c == '"' || c == '\'' || c == '<' || c == '>' ||
                    c == ')' || isAsciiSpace(c)) {
                    break;
                }
                ++val_end;
            }
            next.append(cur.substr(pos, val_start - pos));
            if (val_end > val_start) {
                next.append(kRedactedToken);
                if (count != nullptr && std::string_view(cur).substr(val_start, val_end - val_start) != kRedactedToken) {
                    ++(*count);
                }
            }
            pos = val_end;
        }
        cur = std::move(next);
    }
    return cur;
}

std::string redactWithNeedles(
    std::string_view input,
    const IdentityNeedles& needles,
    std::string_view replacement,
    bool scrub_tracking_params,
    std::size_t* redactions) {
    std::string cur = scrubHtmlEntityEncodedIdentities(
        input, needles.raw_lower_identities, redactions);
    for (const auto& needle : needles.ci_needles) {
        cur = replaceAllCaseInsensitive(cur, needle, replacement, redactions);
    }
    for (const auto& needle : needles.cs_needles) {
        cur = replaceAllCaseSensitive(cur, needle, replacement, redactions);
    }
    if (scrub_tracking_params) {
        cur = scrubTrackingQueryTokens(cur, redactions);
    }
    return cur;
}

// Redacts "for <addr>" / "for addr@domain" inside Received: headers while keeping
// all upstream IP, host, queue ID, and timestamp evidence intact.
std::string redactReceivedForClause(
    std::string_view raw_received_header,
    const IdentityNeedles& needles,
    std::size_t* redactions) {
    std::string out(raw_received_header);
    const std::string lower = core::toLowerAscii(out);

    std::size_t search_pos = 0;
    while (search_pos < lower.size()) {
        const std::size_t found = lower.find("for", search_pos);
        if (found == std::string::npos) {
            break;
        }
        const bool left_ok = (found > 0U) && isAsciiSpace(static_cast<unsigned char>(lower[found - 1U]));
        const bool right_ok = (found + 3U < lower.size()) &&
                              isAsciiSpace(static_cast<unsigned char>(lower[found + 3U]));
        if (!left_ok || !right_ok) {
            search_pos = found + 3U;
            continue;
        }

        std::size_t addr_start = found + 3U;
        while (addr_start < out.size() && isAsciiSpace(static_cast<unsigned char>(out[addr_start]))) {
            ++addr_start;
        }
        if (addr_start >= out.size()) {
            break;
        }

        std::size_t addr_end = addr_start;
        if (out[addr_start] == '<') {
            const std::size_t close = out.find('>', addr_start + 1U);
            if (close != std::string::npos) {
                addr_end = close + 1U;
            }
        } else {
            while (addr_end < out.size() && out[addr_end] != ';' &&
                   !isAsciiSpace(static_cast<unsigned char>(out[addr_end]))) {
                ++addr_end;
            }
        }

        if (addr_end > addr_start) {
            const std::string_view token = std::string_view(out).substr(addr_start, addr_end - addr_start);
            if (token.find('@') != std::string_view::npos) {
                const std::string repl = (token.front() == '<')
                    ? ("<" + std::string(kRedactedEmail) + ">")
                    : std::string(kRedactedEmail);
                out.replace(addr_start, addr_end - addr_start, repl);
                if (redactions != nullptr) {
                    ++(*redactions);
                }
                break;
            }
        }
        search_pos = addr_end;
    }

    return redactWithNeedles(out, needles, kRedactedEmail, false, redactions);
}

// Parses h= header list from a raw DKIM-Signature or ARC-Message-Signature value.
void parseHTagIntoSet(std::string_view raw_sig_val, std::unordered_set<std::string>& out) {
    const std::string unfolded = unfoldValue(raw_sig_val);
    std::size_t pos = 0;
    while (pos < unfolded.size()) {
        std::size_t semi = unfolded.find(';', pos);
        if (semi == std::string::npos) {
            semi = unfolded.size();
        }
        const std::string_view part = trimAscii(std::string_view(unfolded).substr(pos, semi - pos));
        const std::size_t eq = part.find('=');
        if (eq != std::string_view::npos) {
            const std::string tag = core::toLowerAscii(trimAscii(part.substr(0, eq)));
            if (tag == "h") {
                const std::string_view val = trimAscii(part.substr(eq + 1U));
                std::size_t hp = 0;
                while (hp <= val.size()) {
                    const std::size_t colon = val.find(':', hp);
                    const std::string_view hname = (colon == std::string_view::npos)
                        ? trimAscii(val.substr(hp))
                        : trimAscii(val.substr(hp, colon - hp));
                    if (!hname.empty()) {
                        out.insert(core::toLowerAscii(hname));
                    }
                    if (colon == std::string_view::npos) {
                        break;
                    }
                    hp = colon + 1U;
                }
            }
        }
        pos = (semi < unfolded.size()) ? (semi + 1U) : unfolded.size();
    }
}

bool containsAnyIdentity(std::string_view text, const IdentityNeedles& needles) {
    if (text.empty()) {
        return false;
    }
    const std::string lower = core::toLowerAscii(text);
    for (const auto& n : needles.ci_needles) {
        if (lower.find(n) != std::string::npos) {
            return true;
        }
    }
    for (const auto& n : needles.cs_needles) {
        if (text.find(n) != std::string_view::npos) {
            return true;
        }
    }
    return false;
}

// Recursively munges a MIME entity for Strict Privacy mode.
std::string mungeStrictMimeEntity(
    std::string_view raw_entity,
    const IdentityNeedles& needles,
    bool is_top_level,
    uint32_t depth,
    std::size_t* redactions) {
    constexpr uint32_t kMaxDepth = 16U;
    if (depth > kMaxDepth) {
        return "Content-Type: text/plain\r\n\r\n[Excessive MIME nesting omitted]\r\n";
    }

    const SplitMessage split = splitRawHeaders(raw_entity);

    std::string content_type_val;
    std::string transfer_encoding;
    for (const auto& h : split.headers) {
        const std::string_view raw_hdr = raw_entity.substr(h.offset, h.length);
        const std::string_view val = (h.colon_offset + 1U <= h.offset + h.length)
            ? raw_entity.substr(h.colon_offset + 1U, (h.offset + h.length) - (h.colon_offset + 1U))
            : std::string_view{};
        if (h.name_lower == "content-type" && content_type_val.empty()) {
            content_type_val = unfoldValue(val);
        } else if (h.name_lower == "content-transfer-encoding" && transfer_encoding.empty()) {
            transfer_encoding = core::toLowerAscii(unfoldValue(val));
        }
        (void)raw_hdr;
    }

    const std::string media_type = content_type_val.empty()
        ? std::string("text/plain")
        : extractMediaType(content_type_val);
    const bool is_multipart = startsWithIgnoreCase(media_type, "multipart/");
    const bool is_text = startsWithIgnoreCase(media_type, "text/");
    const bool is_embedded_rfc822 = (media_type == "message/rfc822");

    std::string new_body;
    bool rewrite_cte_qp = false;

    if (is_multipart) {
        const std::string boundary = extractHeaderParam(content_type_val, "boundary");
        if (!boundary.empty()) {
            const std::string delim = "--" + boundary;
            const std::string close_delim = delim + "--";
            const std::string_view body = split.body;

            std::size_t pos = 0;
            bool first = true;
            while (pos < body.size()) {
                const std::size_t found = body.find(delim, pos);
                if (found == std::string_view::npos) {
                    const std::string_view tail = body.substr(pos);
                    new_body.append(normalizeToCrlfNoNul(
                        redactWithNeedles(tail, needles, kRedactedToken, true, redactions)));
                    break;
                }

                const std::string_view chunk = body.substr(pos, found - pos);
                if (first) {
                    // Preamble
                    new_body.append(normalizeToCrlfNoNul(
                        redactWithNeedles(chunk, needles, kRedactedToken, true, redactions)));
                    first = false;
                } else {
                    // Trim single trailing CRLF/LF that belongs to the boundary delimiter.
                    std::string_view part_view = chunk;
                    if (part_view.size() >= 2U &&
                        part_view[part_view.size() - 2U] == '\r' &&
                        part_view[part_view.size() - 1U] == '\n') {
                        part_view.remove_suffix(2);
                    } else if (!part_view.empty() && part_view.back() == '\n') {
                        part_view.remove_suffix(1);
                    }
                    new_body.append(mungeStrictMimeEntity(
                        part_view, needles, false, depth + 1U, redactions));
                    if (!new_body.empty() && new_body.back() != '\n') {
                        new_body.append("\r\n");
                    }
                }

                const bool is_close = (body.substr(found, close_delim.size()) == close_delim);
                if (is_close) {
                    new_body.append(close_delim);
                    new_body.append("\r\n");
                    pos = found + close_delim.size();
                    while (pos < body.size() && (body[pos] == '\r' || body[pos] == '\n')) {
                        ++pos;
                    }
                    if (pos < body.size()) {
                        new_body.append(normalizeToCrlfNoNul(
                            redactWithNeedles(body.substr(pos), needles, kRedactedToken, true, redactions)));
                    }
                    break;
                }

                new_body.append(delim);
                new_body.append("\r\n");
                pos = found + delim.size();
                if (pos < body.size() && body[pos] == '\r') {
                    ++pos;
                }
                if (pos < body.size() && body[pos] == '\n') {
                    ++pos;
                }
            }
        } else {
            new_body = encodeQuotedPrintable7Bit(
                redactWithNeedles(split.body, needles, kRedactedToken, true, redactions));
            rewrite_cte_qp = true;
        }
    } else if (is_embedded_rfc822) {
        new_body = mungeStrictMimeEntity(split.body, needles, false, depth + 1U, redactions);
    } else if (is_text) {
        std::string decoded_text;
        if (transfer_encoding == "base64") {
            const auto dec = decodeMimeBase64(split.body);
            if (dec.has_value()) {
                decoded_text.assign(reinterpret_cast<const char*>(dec->data()), dec->size());
            } else {
                decoded_text = "[Invalid base64 omitted]";
            }
        } else if (transfer_encoding == "quoted-printable") {
            const auto dec = parser::decodeQuotedPrintable(split.body);
            decoded_text.assign(reinterpret_cast<const char*>(dec.data()), dec.size());
        } else {
            decoded_text.assign(split.body);
        }

        const std::string scrubbed = redactWithNeedles(
            decoded_text, needles, kRedactedToken, true, redactions);
        new_body = encodeQuotedPrintable7Bit(scrubbed);
        rewrite_cte_qp = true;
    } else {
        // Strict mode cannot certify opaque binary content as free of identities.
        new_body.clear();
    }

    // Reconstruct headers cleanly with CRLF, scrubbing PII headers while preserving ESP IDs.
    std::string new_headers;
    new_headers.reserve(split.header_block.size() + 128U);
    bool emitted_cte = false;

    for (const auto& h : split.headers) {
        const std::string_view raw_hdr = raw_entity.substr(h.offset, h.length);
        if (rewrite_cte_qp && h.name_lower == "content-transfer-encoding") {
            if (!emitted_cte) {
                new_headers.append("Content-Transfer-Encoding: quoted-printable\r\n");
                emitted_cte = true;
            }
            continue;
        }
        if (h.name_lower == "content-length") {
            continue;
        }

        std::string hdr_out;
        if (h.name_lower == "received") {
            hdr_out = normalizeToCrlfNoNul(redactReceivedForClause(raw_hdr, needles, redactions));
        } else if (isRecipientHeader(h.name_lower)) {
            const std::string_view hdr_name = raw_entity.substr(h.offset, h.colon_offset - h.offset);
            hdr_out = std::string(hdr_name) + ": " + std::string(kRedactedEmail) + "\r\n";
            if (redactions != nullptr) {
                ++(*redactions);
            }
        } else {
            hdr_out = normalizeToCrlfNoNul(
                redactWithNeedles(raw_hdr, needles, kRedactedEmail, true, redactions));
        }
        if (hdr_out.find("=?") != std::string::npos || inspectWireSafety(hdr_out).has_8bit_octets) {
            const auto colon = hdr_out.find(':');
            if (colon != std::string::npos) {
                const auto decoded = parser::decodeRfc2047(unfoldValue(std::string_view(hdr_out).substr(colon + 1)));
                const auto clean = redactWithNeedles(decoded, needles, kRedactedEmail, true, redactions);
                hdr_out.resize(colon + 1);
                hdr_out.append(" ").append(encodeRfc2047HeaderValue(clean));
            }
        }
        if (!hdr_out.empty() && hdr_out.back() != '\n') {
            hdr_out.append("\r\n");
        }
        new_headers.append(hdr_out);
    }

    if (rewrite_cte_qp && !emitted_cte) {
        new_headers.append("Content-Transfer-Encoding: quoted-printable\r\n");
    }
    if (is_top_level) {
        new_headers.append("X-SpamSheriff-Redacted: pii-scrubbed (DKIM invalidated)\r\n");
    }

    std::string result = std::move(new_headers);
    result.append("\r\n");
    result.append(new_body);
    return result;
}

// Sanitizes a header-only block for text/rfc822-headers fallback: zero NULs, CRLF,
// 7-bit-safe if required, and folds any >998-char line safely.
std::string sanitizeHeadersOnlyFallback(
    std::string_view header_block,
    bool relay_supports_8bitmime) {
    const std::string crlf = normalizeToCrlfNoNul(header_block);
    std::string out;
    out.reserve(crlf.size() + 32U);

    std::size_t pos = 0;
    while (pos < crlf.size()) {
        std::size_t eol = crlf.find("\r\n", pos);
        const bool has_eol = (eol != std::string::npos);
        const std::string_view line = has_eol
            ? std::string_view(crlf).substr(pos, eol - pos)
            : std::string_view(crlf).substr(pos);

        std::string safe_line;
        safe_line.reserve(line.size());
        for (unsigned char c : line) {
            if (!relay_supports_8bitmime && c >= 0x80U) {
                safe_line.push_back('?');
            } else {
                safe_line.push_back(static_cast<char>(c));
            }
        }

        // Fold lines > 990 chars (only in text/rfc822-headers fallback where DKIM body is dropped).
        std::size_t lp = 0;
        while (lp < safe_line.size()) {
            const std::size_t chunk = std::min<std::size_t>(990U, safe_line.size() - lp);
            if (lp > 0U) {
                out.append("\r\n ");
            }
            out.append(safe_line.data() + lp, chunk);
            lp += chunk;
        }
        out.append("\r\n");
        if (!has_eol) {
            break;
        }
        pos = eol + 2U;
    }
    return out;
}

void collectWebformUrlsFromJsonFile(
    const std::filesystem::path& path,
    std::vector<std::string>& out) {
    if (path.empty()) {
        return;
    }
    std::ifstream in(path);
    if (!in.is_open()) {
        return;
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    const auto parsed = nuski::core::JsonValue::parse(ss.str());
    if (!parsed.has_value()) {
        return;
    }

    auto visit = [&](auto& self, const nuski::core::JsonValue& node) -> void {
        if (const auto* obj = node.getIf<nuski::core::JsonValue::Object>()) {
            for (const auto& [k, v] : *obj) {
                if (k == "webform_url") {
                    if (const auto* s = v.getIf<std::string>(); s != nullptr && !s->empty()) {
                        pushUniqueNonEmpty(out, *s);
                    }
                } else {
                    self(self, v);
                }
            }
        } else if (const auto* arr = node.getIf<nuski::core::JsonValue::Array>()) {
            for (const auto& elem : *arr) {
                self(self, elem);
            }
        }
    };
    visit(visit, *parsed);
}

} // namespace

std::string normalizeToCrlfNoNul(std::string_view input) {
    std::string out;
    out.reserve(input.size() + input.size() / 32U);
    for (std::size_t i = 0; i < input.size(); ++i) {
        const char c = input[i];
        if (c == '\0') {
            continue;
        }
        if (c == '\r') {
            out.append("\r\n");
            if (i + 1U < input.size() && input[i + 1U] == '\n') {
                ++i;
            }
        } else if (c == '\n') {
            out.append("\r\n");
        } else {
            out.push_back(c);
        }
    }
    return out;
}

std::string dotStuffSmtpData(std::string_view rfc5322_message) {
    const std::string normalized = normalizeToCrlfNoNul(rfc5322_message);
    std::string out;
    out.reserve(normalized.size() + 32U);

    bool at_line_start = true;
    for (std::size_t i = 0; i < normalized.size(); ++i) {
        const char c = normalized[i];
        if (at_line_start && c == '.') {
            out.push_back('.');
        }
        out.push_back(c);
        at_line_start = (c == '\n');
    }

    if (out.size() < 2U || out[out.size() - 2U] != '\r' || out[out.size() - 1U] != '\n') {
        out.append("\r\n");
    }
    out.append(".\r\n");
    return out;
}

std::string encodeRfc2047HeaderValue(std::string_view utf8_value) {
    const std::string clean = core::stripCrLf(core::sanitizeUtf8(utf8_value));
    bool pure_ascii = true;
    for (unsigned char c : clean) {
        if (c < 0x20U || c > 0x7EU) {
            pure_ascii = false;
            break;
        }
    }
    if (pure_ascii) {
        return clean;
    }

    // Encode in UTF-8 Base64 encoded-word chunks (<= 75 chars per RFC 2047 §2).
    // "=?UTF-8?B?" (10) + base64(<= 45 bytes -> 60 chars) + "?=" (2) = 72 chars.
    std::string out;
    std::size_t pos = 0;
    while (pos < clean.size()) {
        std::size_t take = std::min<std::size_t>(45U, clean.size() - pos);
        // Do not split mid-UTF-8 codepoint.
        while (pos + take < clean.size() && take > 1U &&
               (static_cast<unsigned char>(clean[pos + take]) & 0xC0U) == 0x80U) {
            --take;
        }
        if (!out.empty()) {
            out.push_back(' ');
        }
        const auto bytes = std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(clean.data() + pos), take);
        out.append("=?UTF-8?B?");
        out.append(core::base64Encode(bytes));
        out.append("?=");
        pos += take;
    }
    return out;
}

std::string defangUrl(std::string_view url) {
    const std::string clean = core::stripCrLf(url);
    std::string out;
    out.reserve(clean.size() + 12U);

    std::size_t rest_pos = 0;
    if (startsWithIgnoreCase(clean, "https://")) {
        out.append("hxxps://");
        rest_pos = 8U;
    } else if (startsWithIgnoreCase(clean, "http://")) {
        out.append("hxxp://");
        rest_pos = 7U;
    }

    const std::size_t slash = clean.find_first_of("/?#", rest_pos);
    const std::string_view authority = (slash == std::string::npos)
        ? std::string_view(clean).substr(rest_pos)
        : std::string_view(clean).substr(rest_pos, slash - rest_pos);

    for (char c : authority) {
        if (c == '.') {
            out.append("[.]");
        } else {
            out.push_back(c);
        }
    }
    if (slash != std::string::npos) {
        out.append(clean.substr(slash));
    }
    return out;
}

std::string formatRfc5322UtcDate(int64_t epoch_seconds) {
    static constexpr std::array<const char*, 7> kDays = {
        "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"
    };
    static constexpr std::array<const char*, 12> kMonths = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };

    const std::time_t tt = (epoch_seconds > 0)
        ? static_cast<std::time_t>(epoch_seconds)
        : std::time(nullptr);
    std::tm utc_tm{};
#ifdef _WIN32
    if (::gmtime_s(&utc_tm, &tt) != 0) {
#else
    if (::gmtime_r(&tt, &utc_tm) == nullptr) {
#endif
        return {};
    }

    char buf[64];
    const int n = std::snprintf(
        buf,
        sizeof(buf),
        "%s, %02d %s %04d %02d:%02d:%02d +0000",
        kDays[static_cast<std::size_t>(utc_tm.tm_wday % 7)],
        utc_tm.tm_mday,
        kMonths[static_cast<std::size_t>(utc_tm.tm_mon % 12)],
        utc_tm.tm_year + 1900,
        utc_tm.tm_hour,
        utc_tm.tm_min,
        utc_tm.tm_sec);
    if (n <= 0 || static_cast<std::size_t>(n) >= sizeof(buf)) {
        return {};
    }
    return std::string(buf, static_cast<std::size_t>(n));
}

std::string generateRandomBoundary(std::string_view avoided_content) {
    for (int attempt = 0; attempt < 16; ++attempt) {
        const std::string candidate = "=_sk_arf_" + randomHexBytes(16U);
        if (avoided_content.find(candidate) == std::string_view::npos) {
            return candidate;
        }
    }
    throw std::runtime_error("No collision-free ARF boundary");
}

WireInspectResult inspectWireSafety(std::string_view data) noexcept {
    WireInspectResult res;
    std::size_t line_len = 0;
    for (std::size_t i = 0; i < data.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(data[i]);
        if (c == '\0') {
            res.has_nul_bytes = true;
        }
        if (c >= 0x80U) {
            res.has_8bit_octets = true;
        }
        if (c == '\r') {
            if (i + 1U < data.size() && data[i + 1U] == '\n') {
                ++i;
            } else {
                res.has_bare_lf_or_cr = true;
            }
            if (line_len > kMaxSmtpLineOctets) {
                res.has_overlong_lines = true;
            }
            line_len = 0;
        } else if (c == '\n') {
            res.has_bare_lf_or_cr = true;
            if (line_len > kMaxSmtpLineOctets) {
                res.has_overlong_lines = true;
            }
            line_len = 0;
        } else {
            ++line_len;
        }
    }
    if (line_len > kMaxSmtpLineOctets) {
        res.has_overlong_lines = true;
    }
    return res;
}

// --- PrivacyMunger ---

static bool hasValidDkim(const core::AuthSummary& auth) noexcept {
    if (auth.dkim_sigs.empty() && auth.dkim_verdict == core::AuthVerdict::Pass) {
        return true;
    }
    for (const auto& sig : auth.dkim_sigs) {
        if (sig.verdict == core::AuthVerdict::Pass && !sig.weak_algorithm && !sig.is_test_key && !sig.body_length_tampered) {
            return true;
        }
    }
    return false;
}

bool PrivacyMunger::hasValidDkimOrArc(const core::AuthSummary& auth) noexcept {
    if (hasValidDkim(auth) || auth.arc_verdict == core::AuthVerdict::Pass) {
        return true;
    }
    for (const auto& arc : auth.arc_sets) {
        if (arc.verdict == core::AuthVerdict::Pass) {
            return true;
        }
    }
    return false;
}

std::unordered_set<std::string> PrivacyMunger::computeSignedHeaderUnion(
    const core::AuthSummary& auth,
    std::string_view raw_email) {
    std::unordered_set<std::string> out;

    for (const auto& h : auth.union_signed_headers) {
        const std::string lower = core::toLowerAscii(trimAscii(h));
        if (!lower.empty()) {
            out.insert(lower);
        }
    }

    bool any_valid_dkim = (auth.dkim_verdict == core::AuthVerdict::Pass);
    for (const auto& sig : auth.dkim_sigs) {
        if (sig.verdict == core::AuthVerdict::Pass && !sig.weak_algorithm && !sig.is_test_key && !sig.body_length_tampered) {
            any_valid_dkim = true;
            for (const auto& h : sig.signed_headers_h) {
                const std::string lower = core::toLowerAscii(trimAscii(h));
                if (!lower.empty()) {
                    out.insert(lower);
                }
            }
        }
    }

    bool any_valid_arc = (auth.arc_verdict == core::AuthVerdict::Pass);
    for (const auto& arc : auth.arc_sets) {
        if (arc.verdict == core::AuthVerdict::Pass) {
            any_valid_arc = true;
        }
    }

    if (any_valid_dkim) {
        out.insert("dkim-signature");
    }
    if (any_valid_arc) {
        out.insert("arc-message-signature");
        out.insert("arc-seal");
        out.insert("arc-authentication-results");
    }

    // If raw_email is provided, also collect h= from ARC-Message-Signature (when ARC passed)
    // and from DKIM-Signature headers if auth.dkim_sigs did not enumerate signed_headers_h.
    if (!raw_email.empty() && (any_valid_dkim || any_valid_arc)) {
        const SplitMessage split = splitRawHeaders(raw_email);
        for (const auto& h : split.headers) {
            const std::string_view val = (h.colon_offset + 1U <= h.offset + h.length)
                ? raw_email.substr(h.colon_offset + 1U, (h.offset + h.length) - (h.colon_offset + 1U))
                : std::string_view{};
            if (any_valid_arc && h.name_lower == "arc-message-signature") {
                parseHTagIntoSet(val, out);
            } else if (any_valid_dkim && h.name_lower == "dkim-signature" &&
                       auth.dkim_sigs.empty() && auth.union_signed_headers.empty()) {
                parseHTagIntoSet(val, out);
            }
        }
    }

    return out;
}

std::string PrivacyMunger::redactTextIdentities(
    std::string_view text,
    const std::vector<core::UserIdentityRecord>& identities,
    std::size_t* redaction_count) {
    const IdentityNeedles needles = buildStrictIdentityNeedles(identities);
    return redactWithNeedles(text, needles, kRedactedToken, true, redaction_count);
}

namespace {

MungeResult mungeWithNeedles(
    std::string_view raw_email,
    const core::AuthSummary& auth,
    const IdentityNeedles& needles,
    std::optional<core::MungeMode> requested_mode) {
    MungeResult result;
    // ARC alone does not authorize sending a potentially identifying raw body.
    if (!hasValidDkim(auth)) {
        result.effective_mode = core::MungeMode::StrictPrivacy;
        result.auto_selected_strict = requested_mode != core::MungeMode::StrictPrivacy;
    } else {
        result.effective_mode = requested_mode.value_or(core::MungeMode::DkimSafe);
    }

    if (result.effective_mode == core::MungeMode::DkimSafe) {
        result.protected_signed_headers = PrivacyMunger::computeSignedHeaderUnion(auth, raw_email);
        const SplitMessage split = splitRawHeaders(raw_email);

        std::string new_headers;
        new_headers.reserve(split.header_block.size());

        for (const auto& h : split.headers) {
            const std::string_view raw_hdr = raw_email.substr(h.offset, h.length);
            const bool is_protected =
                result.protected_signed_headers.find(h.name_lower) !=
                result.protected_signed_headers.end();

            if (is_protected) {
                // Keep signed header bytes strictly untouched so DKIM/ARC verifies byte-exact.
                if (containsAnyIdentity(raw_hdr, needles)) {
                    result.pii_in_signed_region = true;
                }
                new_headers.append(raw_hdr);
                continue;
            }

            if (isPreservedEspHeader(h.name_lower)) {
                // Keep ESP tenant/queue correlation headers intact.
                new_headers.append(raw_hdr);
                continue;
            }

            if (h.name_lower == "received") {
                new_headers.append(redactReceivedForClause(
                    raw_hdr, needles, &result.redactions_applied));
            } else if (isDirectRecipientHeader(h.name_lower)) {
                const std::string_view hdr_name =
                    raw_email.substr(h.offset, h.colon_offset - h.offset);
                const bool ends_crlf = raw_hdr.size() >= 2U &&
                    raw_hdr[raw_hdr.size() - 2U] == '\r' && raw_hdr.back() == '\n';
                new_headers.append(hdr_name);
                new_headers.append(": ");
                new_headers.append(kRedactedEmail);
                new_headers.append(ends_crlf ? "\r\n" : "\n");
                ++result.redactions_applied;
            } else {
                // Scrub user identities from ALL unsigned non-ESP headers (including
                // unsigned Return-Path, Reply-To, Sender, From, Subject, custom headers)
                // while leaving clean unsigned headers untouched byte-for-byte.
                std::size_t hdr_redactions = 0;
                std::string scrubbed = redactWithNeedles(
                    raw_hdr, needles, kRedactedEmail, false, &hdr_redactions);
                if (scrubbed.find("=?") != std::string::npos) {
                    const std::size_t colon = scrubbed.find(':');
                    if (colon != std::string::npos) {
                        const std::string decoded = parser::decodeRfc2047(
                            unfoldValue(std::string_view(scrubbed).substr(colon + 1U)));
                        std::size_t rfc2047_redactions = 0;
                        const std::string clean_decoded = redactWithNeedles(
                            decoded, needles, kRedactedEmail, false, &rfc2047_redactions);
                        if (rfc2047_redactions > 0U) {
                            const bool ends_crlf = scrubbed.size() >= 2U &&
                                scrubbed[scrubbed.size() - 2U] == '\r' && scrubbed.back() == '\n';
                            scrubbed.resize(colon + 1U);
                            scrubbed.append(" ").append(encodeRfc2047HeaderValue(clean_decoded));
                            scrubbed.append(ends_crlf ? "\r\n" : "\n");
                            hdr_redactions += rfc2047_redactions;
                        }
                    }
                }
                result.redactions_applied += hdr_redactions;
                new_headers.append(scrubbed);
            }
        }

        if (containsAnyIdentity(split.body, needles)) {
            result.pii_in_signed_region = true;
        }

        result.munged_headers_only = new_headers;
        result.munged_message = std::move(new_headers);
        result.munged_message.append(split.separator);
        result.munged_message.append(split.body);
    } else {
        result.munged_message = mungeStrictMimeEntity(
            raw_email, needles, true, 0U, &result.redactions_applied);
        const SplitMessage munged_split = splitRawHeaders(result.munged_message);
        result.munged_headers_only = std::string(munged_split.header_block);
    }

    const WireInspectResult wire = inspectWireSafety(result.munged_message);
    if (result.effective_mode == core::MungeMode::DkimSafe) {
        const WireInspectResult original = inspectWireSafety(raw_email);
        result.has_overlong_lines = original.has_overlong_lines || wire.has_overlong_lines;
        result.has_nul_bytes = original.has_nul_bytes || wire.has_nul_bytes;
        result.has_8bit_octets = wire.has_8bit_octets;
        result.has_bare_lf_or_cr = original.has_bare_lf_or_cr || wire.has_bare_lf_or_cr;
    } else {
        // StrictPrivacy re-encodes text parts cleanly to 7-bit <=76-char quoted-printable
        // with CRLF and no NULs; inspect the final munged entity rather than raw input.
        result.has_overlong_lines = wire.has_overlong_lines;
        result.has_nul_bytes = wire.has_nul_bytes;
        result.has_8bit_octets = wire.has_8bit_octets;
        result.has_bare_lf_or_cr = wire.has_bare_lf_or_cr;
    }
    return result;
}

bool isMailRole(core::TargetRole role) {
    using enum core::TargetRole;
    return role == OriginNetwork || role == OriginAsn || role == EspOperator || role == CompromisedHost;
}

std::string decodedHeader(const SplitMessage& split, std::string_view name) {
    for (const auto& h : split.headers) {
        if (h.name_lower != name) continue;
        const auto value = split.header_block.substr(h.colon_offset + 1, h.offset + h.length - h.colon_offset - 1);
        return core::stripCrLf(parser::decodeRfc2047(unfoldValue(value)));
    }
    return {};
}

// A mail-system reference is a lead for that operator, never attribution
// evidence. Accept GUIDs only, and only in a Microsoft delivery report.
std::string networkMessageId(const ArfRequest& req, const SplitMessage& split) {
    if (!isMailRole(req.target_role) || !req.chain.trusted_ingress ||
        !(equalsIgnoreCase(req.abuse_to, "abuse@microsoft.com") ||
          equalsIgnoreCase(req.abuse_to, "abuse@outlook.com") ||
          equalsIgnoreCase(req.abuse_to, "junk@office365.microsoft.com") ||
          equalsIgnoreCase(req.abuse_to, "cert@microsoft.com"))) return {};
    const auto id = decodedHeader(split, "x-ms-exchange-crosstenant-network-message-id");
    if (id.size() != 36) return {};
    for (std::size_t i = 0; i < id.size(); ++i) {
        const bool dash = i == 8 || i == 13 || i == 18 || i == 23;
        if (dash ? id[i] != '-' : !std::isxdigit(static_cast<unsigned char>(id[i]))) return {};
    }
    return id;
}

std::string_view roleDescription(core::TargetRole role) {
    using enum core::TargetRole;
    switch (role) {
        case OriginNetwork: return "Sending network";
        case OriginAsn: return "Sending network operator";
        case EspOperator: return "Email service";
        case CompromisedHost: return "Sending host";
        case UrlShortener: return "URL shortener";
        case SaasBackend: return "Platform or account provider";
        case CdnOperator: return "Content delivery network";
        case HostingProvider: return "Website host";
        case AuthoritativeDns: return "Authoritative DNS provider";
        case Registrar: return "Domain registrar";
    }
    return "Operator";
}

// Mail transport, website delivery and DNS are different relationships.
// Do not imply a redirect was followed, a page was visited or a desk was notified.
std::string chainSummary(const ArfRequest& req, const IdentityNeedles& needles) {
    using enum core::TargetRole;
    if (!req.chain.enabled) return {};
    std::ostringstream out;
    out << "Report chain\n";
    const auto here = req.target_role;
    const auto has = [&](core::TargetRole role) {
        return here == role || std::ranges::find(req.chain.roles, role) != req.chain.roles.end();
    };
    const auto stage = [&](std::string_view label, bool selected, std::string_view detail) {
        out << "  " << label;
        if (selected) out << " [your role: " << roleDescription(here) << "]";
        out << " - " << detail << "\n";
    };
    const auto clean = [&](std::string_view value) {
        return redactWithNeedles(core::sanitizeUtf8(core::stripCrLf(trimAscii(value))),
                                 needles, kRedactedToken, true, nullptr);
    };
    const bool mail = isMailRole(here);
    if (req.chain.delivery_notice) {
        stage("Mail", false, "Delivery notice with an embedded message. Original sender unconfirmed.");
    } else if (mail && req.chain.trusted_ingress && !req.source_ip.empty()) {
        std::string peer = "SMTP peer " + clean(req.source_ip);
        if (req.source_asn > 0) peer += " (AS" + std::to_string(req.source_asn) + ")";
        if (!req.queue_id.empty()) peer += ", receiving queue " + clean(req.queue_id);
        stage("Mail", true, peer);
    } else if (mail) {
        stage("Mail", true, "Sending hop unconfirmed. Review the supplied headers.");
    } else {
        stage("Mail", false, req.arrival_time_utc > 0
            ? "Message time " + formatRfc5322UtcDate(req.arrival_time_utc)
            : "Unwanted message referencing the resource below.");
    }
    if (req.chain.link_hosts) {
        out << "  Links - " << req.chain.link_hosts
            << (req.chain.link_hosts == 1 ? " distinct host" : " distinct hosts") << " in the message.\n";
    }
    // Show only the selected desk's evidence. Other stages may concern
    // different links and do not establish a path between those links.
    const auto resource = [&](core::TargetRole role, std::string_view label, std::string_view context) {
        if (!has(role)) return;
        std::string scope;
        if (here == role) {
            scope = clean(req.reported_domain);
            if ((role == HostingProvider || role == CdnOperator) && !req.target_host_ip.empty()) {
                if (!scope.empty()) scope += " at ";
                scope += clean(req.target_host_ip);
            }
        }
        stage(label, here == role, scope.empty() ? context : std::string_view(scope));
    };
    resource(UrlShortener, "Redirect", "Short link in the message.");
    resource(SaasBackend, "Platform", "Service account or hosted content.");
    resource(CdnOperator, "Web delivery", "CDN for a linked site.");
    resource(HostingProvider, "Website", "Hosting for a linked site.");
    resource(AuthoritativeDns, "DNS", "Name service for a reported domain.");
    resource(Registrar, "Registration", "Registration of a reported domain.");
    auto result = out.str();
    result.pop_back();
    return result;
}

std::string_view investigationRequest(const ArfRequest& req) {
    if (!req.action_requested.empty()) return req.action_requested;
    using enum core::TargetRole;
    switch (req.target_role) {
        case HostingProvider:
            return "Please check the listed website on your network and review its use in unwanted email.";
        case CdnOperator:
            return "Please review the URLs served through your network and forward the evidence to the site operator.";
        case Registrar:
        case AuthoritativeDns:
            return "Please review the registered domain for evidence of DNS abuse under your policy.";
        case SaasBackend:
        case UrlShortener:
            return "Please investigate the use of the identified resource in unwanted email.";
        case CompromisedHost:
            return "Please check the sending system for a compromised account or application.";
        default:
            return "Please use the delivery time and headers to identify and review the sending account.";
    }
}

} // namespace

MungeResult PrivacyMunger::munge(
    std::string_view raw_email,
    const core::AuthSummary& auth,
    const std::vector<core::UserIdentityRecord>& identities,
    std::optional<core::MungeMode> requested_mode) {
    return mungeWithNeedles(raw_email, auth, buildStrictIdentityNeedles(identities, raw_email), requested_mode);
}

// --- ArfBuilder ---

ArfBuildResult ArfBuilder::build(const ArfRequest& req) {
    ArfBuildResult res;

    const std::string from_clean = core::stripCrLf(trimAscii(req.reporter_from));
    const std::string to_clean = core::stripCrLf(trimAscii(req.abuse_to));
    if (from_clean.empty() || to_clean.empty()) {
        res.error = "reporter_from and abuse_to are required";
        return res;
    }

    // Chain-of-custody SHA-256 over immutable original raw message bytes.
    res.original_sha256 = core::sha256Hex(req.raw_original_email);

    // Dual-mode privacy munging.
    const auto needles = buildStrictIdentityNeedles(req.user_identities, req.raw_original_email, req.original_rcpt_to);
    const auto munge_res = mungeWithNeedles(req.raw_original_email, req.auth, needles, req.requested_munge_mode);
    res.effective_munge_mode = munge_res.effective_mode;
    res.pii_in_signed_region = munge_res.pii_in_signed_region;

    // Decide Part 3 MIME type: NEVER silently fold message/rfc822!
    // Auto-fallback to text/rfc822-headers on >998-char lines, NUL bytes,
    // 8-bit octets on a 7-bit-only relay, or explicit force_headers_only (550 fallback).
    if (req.force_headers_only) {
        res.used_headers_only_fallback = true;
        res.fallback_reason = "headers_only_requested";
    } else if (munge_res.has_overlong_lines) {
        res.used_headers_only_fallback = true;
        res.fallback_reason = "overlong_lines_exceed_998";
    } else if (munge_res.has_nul_bytes) {
        res.used_headers_only_fallback = true;
        res.fallback_reason = "nul_bytes_present";
    } else if (res.effective_munge_mode == core::MungeMode::DkimSafe && munge_res.has_bare_lf_or_cr) {
        // Never silently rewrite bare LF/CR inside DKIM-Safe message/rfc822, as that would
        // invalidate DKIM/ARC byte-exactness; fall back transparently to text/rfc822-headers.
        res.used_headers_only_fallback = true;
        res.fallback_reason = "bare_lf_or_cr_in_dkim_safe";
    } else if (munge_res.has_8bit_octets && !req.relay_supports_8bitmime) {
        res.used_headers_only_fallback = true;
        res.fallback_reason = "8bit_content_on_7bit_relay";
    }

    if (res.used_headers_only_fallback) {
        res.part3_content_type = "text/rfc822-headers";
        res.part3_payload = sanitizeHeadersOnlyFallback(
            munge_res.munged_headers_only, false);
    } else {
        res.part3_content_type = "message/rfc822";
        const WireInspectResult wire = inspectWireSafety(munge_res.munged_message);
        if (res.effective_munge_mode != core::MungeMode::DkimSafe && wire.has_bare_lf_or_cr) {
            res.part3_payload = normalizeToCrlfNoNul(munge_res.munged_message);
        } else {
            res.part3_payload = munge_res.munged_message;
        }
        res.requires_8bitmime = wire.has_8bit_octets;
    }

    // Generate ARF Message-ID if not supplied.
    std::string msg_id = core::stripCrLf(trimAscii(req.message_id));
    if (msg_id.empty()) {
        std::string domain = "spamsheriff.local";
        const std::size_t at = from_clean.find('@');
        if (at != std::string::npos && at + 1U < from_clean.size()) {
            domain = from_clean.substr(at + 1U);
            const std::size_t gt = domain.find('>');
            if (gt != std::string::npos) {
                domain.resize(gt);
            }
        }
        msg_id = "<arf-" + randomHexBytes(12U) + "@" + domain + ">";
    }
    res.arf_message_id = msg_id;

    // Normalize per-target scope for the brief and feedback report.
    const std::string clean_source_ip = core::stripCrLf(trimAscii(req.source_ip));
    const std::string clean_host_ip = core::stripCrLf(trimAscii(req.target_host_ip));
    const std::string clean_resource = core::stripCrLf(trimAscii(req.reported_resource));

    std::vector<std::string> all_reported_domains;
    auto pushDomainUnique = [&](std::string_view dom_raw) {
        std::string d = core::stripCrLf(trimAscii(dom_raw));
        while (!d.empty() && d.back() == '.') {
            d.pop_back();
        }
        if (d.empty()) {
            return;
        }
        const std::string d_low = core::toLowerAscii(d);
        for (const auto& existing : all_reported_domains) {
            if (core::toLowerAscii(existing) == d_low) {
                return;
            }
        }
        all_reported_domains.push_back(std::move(d));
    };
    pushDomainUnique(req.reported_domain);
    for (const auto& d : req.reported_domains) {
        pushDomainUnique(d);
    }
    const auto enclosed = splitRawHeaders(res.part3_payload);
    const bool is_hosting_role =
        req.target_role == core::TargetRole::HostingProvider ||
        req.target_role == core::TargetRole::CdnOperator;
    const bool is_domain_or_saas_role =
        req.target_role == core::TargetRole::Registrar ||
        req.target_role == core::TargetRole::AuthoritativeDns ||
        req.target_role == core::TargetRole::SaasBackend ||
        req.target_role == core::TargetRole::UrlShortener;
    const bool resource_is_http_url =
        startsWithIgnoreCase(clean_resource, "http://") ||
        startsWithIgnoreCase(clean_resource, "https://");

    std::string case_id_display = res.arf_message_id;
    if (case_id_display.size() >= 2U &&
        case_id_display.front() == '<' && case_id_display.back() == '>') {
        case_id_display = case_id_display.substr(1U, case_id_display.size() - 2U);
    }

    // --- Part 1: Crisp 1-screen operator brief (text/plain; charset=utf-8) ---
    {
        std::ostringstream p1;
        p1 << "Abuse Report Summary (RFC 5965 ARF)\r\n";
        p1 << "===================================\r\n";
        if (!req.target_operator.empty()) {
            p1 << "Operator: " << core::stripCrLf(core::sanitizeUtf8(req.target_operator)) << "\r\n";
        }
        p1 << "Responsibility Role: " << roleDescription(req.target_role) << "\r\n";
        if (req.chain.enabled) p1 << "\r\n" << chainSummary(req, needles) << "\r\n\r\n";
        p1 << "Feedback-Type: " << core::stripCrLf(req.feedback_type) << "\r\n";
        p1 << "Case-ID: " << case_id_display << "\r\n";
        p1 << "Incidents: " << std::max<uint32_t>(1U, req.incident_count) << "\r\n";
        if (req.arrival_time_utc > 0) {
            p1 << "Arrival-Time (UTC): " << formatRfc5322UtcDate(req.arrival_time_utc) << "\r\n";
        }
        if (req.chain.delivery_notice) {
            p1 << "Concern: A delivery notice returned a message referencing this resource. "
                  "Please review the embedded content.\r\n";
        }
        if (is_hosting_role) {
            if (!clean_host_ip.empty()) {
                p1 << "Reported-Host-IP: " << clean_host_ip << "\r\n";
            }
            for (const auto& ip : req.target_host_ips) {
                if (!ip.empty() && ip != clean_host_ip)
                    p1 << "Reported-Host-IP: " << core::stripCrLf(ip) << "\r\n";
            }
            for (const auto& d : all_reported_domains) {
                p1 << "Reported-Domain: " << d << "\r\n";
            }
            if (!req.chain.delivery_notice) p1 << "Concern: Unwanted email references this website. Please investigate the web resource.\r\n";
        } else if (is_domain_or_saas_role) {
            for (const auto& d : all_reported_domains) {
                p1 << "Reported-Domain: " << d << "\r\n";
            }
            if (!clean_resource.empty()) {
                const std::string scrubbed_res =
                    redactWithNeedles(clean_resource, needles, kRedactedToken, resource_is_http_url, nullptr);
                p1 << "Reported-Resource: "
                   << (resource_is_http_url ? defangUrl(scrubbed_res) : scrubbed_res)
                   << "\r\n";
            }
            if (!req.chain.delivery_notice) p1 << "Concern: This resource was identified in an email reported as unwanted.\r\n";
        } else if (!req.chain.delivery_notice) {
            p1 << "Concern: I am reporting this message as unwanted email.\r\n";
            if (!clean_source_ip.empty()) {
                p1 << "Injection-IP: " << clean_source_ip;
                if (req.source_asn > 0) {
                    p1 << " (AS" << req.source_asn << ")";
                }
                p1 << "\r\n";
            }
            for (const auto& d : all_reported_domains) {
                p1 << "Reported-Domain: " << d << "\r\n";
            }
        }
        if (const auto id = networkMessageId(req, enclosed); !id.empty()) {
            p1 << "Network Message ID: " << id << "\r\n";
        }
        if (isMailRole(req.target_role) && !req.queue_id.empty()) {
            p1 << "Queue-ID: " << core::stripCrLf(req.queue_id) << "\r\n";
        }
        if (isMailRole(req.target_role) && !req.esp_account_ref.empty()) {
            p1 << "ESP-Account-Ref: " << core::stripCrLf(req.esp_account_ref) << "\r\n";
        }
        p1 << "Auth Summary: SPF=" << core::toString(req.auth.spf_verdict)
           << " DKIM=" << core::toString(req.auth.dkim_verdict)
           << " ARC=" << core::toString(req.auth.arc_verdict)
           << " DMARC=" << core::toString(req.auth.dmarc_verdict) << "\r\n";
        p1 << "Original-SHA256: " << res.original_sha256 << "\r\n";
        p1 << "Munge-Mode: "
           << (res.effective_munge_mode == core::MungeMode::DkimSafe ? "dkim-safe" : "strict-privacy")
           << "\r\n";
        if (res.used_headers_only_fallback) {
            p1 << "Part3-Attachment: text/rfc822-headers (fallback: " << res.fallback_reason << ")\r\n";
        }

        if (!req.reported_uris.empty()) {
            p1 << "\r\nDefanged URLs:\r\n";
            for (const auto& u : req.reported_uris) {
                const std::string scrubbed_u = redactWithNeedles(u, needles, kRedactedToken, true, nullptr);
                p1 << "  - " << defangUrl(scrubbed_u) << "\r\n";
            }
        }

        if (req.digest_samples.size() > 1U) {
            p1 << "\r\nCampaign Digest Samples (" << req.digest_samples.size() << "):\r\n";
            for (std::size_t idx = 0; idx < req.digest_samples.size(); ++idx) {
                const auto& s = req.digest_samples[idx];
                p1 << "  " << (idx + 1U) << ". sha256=" << core::stripCrLf(s.message_sha256.substr(0, 16));
                if (isMailRole(req.target_role)) {
                    p1 << " ip=" << core::stripCrLf(s.source_ip)
                       << " queue=" << core::stripCrLf(s.queue_id);
                }
                if (s.arrival_time_utc > 0) {
                    p1 << " time=" << formatRfc5322UtcDate(s.arrival_time_utc);
                }
                p1 << "\r\n";
            }
        }

        p1 << "\r\nAction Requested: "
           << core::stripCrLf(core::sanitizeUtf8(investigationRequest(req))) << "\r\n";

        p1 << "To correct this report or stop future reports, please reply to the sender of this report.\r\n";
        // Some ticket systems only expose the first text/plain part to the agent.
        // Never expand a headers-only transport retry back into a full message.
        const bool sendgrid = equalsIgnoreCase(to_clean, "abuse@sendgrid.com");
        if (isMailRole(req.target_role) && (sendgrid || equalsIgnoreCase(to_clean, "email-abuse@amazon.com"))) {
            std::optional<MungeResult> strict_copy;
            if (munge_res.effective_mode != core::MungeMode::StrictPrivacy) {
                strict_copy = mungeWithNeedles(req.raw_original_email, req.auth, needles, core::MungeMode::StrictPrivacy);
            }
            const auto& safe = strict_copy ? *strict_copy : munge_res;
            const bool include_body = sendgrid && !res.used_headers_only_fallback &&
                                      safe.munged_message.size() <= 256U * 1024U;
            p1 << (include_body ? "\r\n--- Redacted email source ---\r\n" : "\r\n--- Redacted email headers ---\r\n")
               << (include_body ? safe.munged_message : safe.munged_headers_only) << "\r\n";
            if (sendgrid && !include_body) p1 << "Message body omitted from the inline copy.\r\n";
        }

        res.part1_brief = normalizeToCrlfNoNul(
            redactWithNeedles(p1.str(), needles, kRedactedToken, false, nullptr));
    }

    // --- Part 2: Strict RFC 5965 / 6650 message/feedback-report (never fabricates absent fields) ---
    {
        std::ostringstream p2;
        const std::string fb_type = req.feedback_type.empty()
            ? std::string("abuse")
            : core::stripCrLf(req.feedback_type);
        p2 << "Feedback-Type: " << fb_type << "\r\n";
        p2 << "User-Agent: SpamSheriff/" << SPAMSHERIFF_VERSION << "\r\n";
        p2 << "Version: 1\r\n";

        if (!req.original_mail_from.empty()) {
            p2 << "Original-Mail-From: " << core::stripCrLf(req.original_mail_from) << "\r\n";
        }
        // Omit the optional envelope recipient rather than sharing a recipient identifier.
        if (req.arrival_time_utc > 0) {
            p2 << "Arrival-Date: " << formatRfc5322UtcDate(req.arrival_time_utc) << "\r\n";
        }
        if (!req.reporting_mta.empty()) {
            p2 << "Reporting-MTA: dns; " << core::stripCrLf(req.reporting_mta) << "\r\n";
        }
        // RFC 5965 section 3.2 reserves Source-IP for the SMTP peer.
        // Web addresses and tenant identifiers belong in the human-readable brief.
        if (isMailRole(req.target_role) && !req.chain.delivery_notice && !clean_source_ip.empty()) {
            p2 << "Source-IP: " << clean_source_ip << "\r\n";
        }
        if (!req.authentication_results.empty()) {
            const std::string clean_ar = redactWithNeedles(
                core::stripCrLf(req.authentication_results), needles, kRedactedEmail, false, nullptr);
            p2 << "Authentication-Results: " << clean_ar << "\r\n";
        }
        for (const auto& dom : all_reported_domains) {
            p2 << "Reported-Domain: " << dom << "\r\n";
        }
        bool emitted_any_uri = false;
        for (const auto& uri : req.reported_uris) {
            const std::string clean_uri = redactWithNeedles(
                core::stripCrLf(uri), needles, kRedactedToken, true, nullptr);
            if (!clean_uri.empty()) {
                p2 << "Reported-Uri: " << clean_uri << "\r\n";
                emitted_any_uri = true;
            }
        }
        if (!emitted_any_uri && is_domain_or_saas_role && resource_is_http_url) {
            const std::string clean_uri = redactWithNeedles(
                clean_resource, needles, kRedactedToken, true, nullptr);
            if (!clean_uri.empty()) {
                p2 << "Reported-Uri: " << clean_uri << "\r\n";
            }
        }
        if (req.incident_count > 1U) {
            p2 << "Incidents: " << req.incident_count << "\r\n";
        }
        res.part2_feedback_report = normalizeToCrlfNoNul(
            redactWithNeedles(p2.str(), needles, kRedactedEmail, false, nullptr));
        const auto fields = inspectWireSafety(res.part2_feedback_report);
        if (fields.has_8bit_octets || fields.has_overlong_lines) {
            res.error = "Feedback fields must be ASCII and at most 998 octets per line";
            return res;
        }
    }

    // Generate verified non-colliding boundary across all 3 parts.
    std::string combined_parts;
    combined_parts.reserve(res.part1_brief.size() + res.part2_feedback_report.size() + res.part3_payload.size());
    combined_parts.append(res.part1_brief);
    combined_parts.append(res.part2_feedback_report);
    combined_parts.append(res.part3_payload);
    res.boundary = generateRandomBoundary(combined_parts);

    // RFC 5965 section 2(f) permits a forwarding prefix. Use the enclosed
    // subject after privacy processing, including for a headers-only retry.
    const auto subject = redactWithNeedles(decodedHeader(enclosed, "subject"), needles, kRedactedToken, true, nullptr);
    const auto forwarded = encodeRfc2047HeaderValue("FW: " + subject);

    const WireInspectResult p1_wire = inspectWireSafety(res.part1_brief);
    const WireInspectResult p3_wire = inspectWireSafety(res.part3_payload);
    const bool encode_brief = p1_wire.has_overlong_lines ||
                              (p1_wire.has_8bit_octets && !req.relay_supports_8bitmime);
    res.requires_8bitmime = (!encode_brief && p1_wire.has_8bit_octets) || p3_wire.has_8bit_octets;

    // Assemble complete RFC 5965 3-part multipart/report message.
    std::string msg;
    msg.reserve(combined_parts.size() + 1024U);

    msg.append("From: ").append(encodeRfc2047HeaderValue(from_clean)).append("\r\n");
    msg.append("To: ").append(encodeRfc2047HeaderValue(to_clean)).append("\r\n");
    msg.append("Date: ").append(formatRfc5322UtcDate(req.report_time_utc)).append("\r\n");
    if (!subject.empty() && forwarded.size() <= 989) {
        msg.append("Subject: ").append(forwarded).append("\r\n");
    }
    msg.append("Message-ID: ").append(res.arf_message_id).append("\r\n");
    msg.append("Auto-Submitted: auto-generated\r\n");
    msg.append("MIME-Version: 1.0\r\n");
    if (res.requires_8bitmime) msg.append("Content-Transfer-Encoding: 8bit\r\n");
    msg.append("Content-Type: multipart/report; report-type=feedback-report; boundary=\"")
       .append(res.boundary).append("\"\r\n");
    msg.append("\r\n");

    // Part 1
    msg.append("--").append(res.boundary).append("\r\n");
    msg.append("Content-Type: text/plain; charset=utf-8\r\n");
    if (encode_brief) {
        msg.append("Content-Transfer-Encoding: quoted-printable\r\n\r\n");
        msg.append(encodeQuotedPrintable7Bit(res.part1_brief));
    } else {
        msg.append("Content-Transfer-Encoding: ")
           .append(p1_wire.has_8bit_octets ? "8bit\r\n\r\n" : "7bit\r\n\r\n");
        msg.append(res.part1_brief);
    }
    if (msg.size() < 2U || msg[msg.size() - 2U] != '\r' || msg.back() != '\n') {
        msg.append("\r\n");
    }

    // Part 2
    msg.append("--").append(res.boundary).append("\r\n");
    msg.append("Content-Type: message/feedback-report\r\n");
    msg.append("Content-Transfer-Encoding: 7bit\r\n\r\n");
    msg.append(res.part2_feedback_report);
    if (msg.size() < 2U || msg[msg.size() - 2U] != '\r' || msg.back() != '\n') {
        msg.append("\r\n");
    }

    // Part 3
    msg.append("--").append(res.boundary).append("\r\n");
    msg.append("Content-Type: ").append(res.part3_content_type).append("\r\n");
    if (equalsIgnoreCase(to_clean, "junk@office365.microsoft.com") &&
        res.part3_content_type == "message/rfc822") {
        msg.append("Content-Disposition: attachment; filename=\"reported-message.eml\"\r\n");
    } else {
        msg.append("Content-Disposition: inline\r\n");
    }
    if (res.part3_content_type == "message/rfc822") {
        msg.append("Content-Transfer-Encoding: ")
           .append(p3_wire.has_8bit_octets ? "8bit\r\n\r\n" : "7bit\r\n\r\n");
    } else {
        msg.append("Content-Transfer-Encoding: 7bit\r\n\r\n");
    }
    msg.append(res.part3_payload);
    // The CRLF before a MIME delimiter belongs to the delimiter. Keep the
    // encapsulated message's own final CRLF intact for DKIM verification.
    msg.append("\r\n--").append(res.boundary).append("--\r\n");

    res.rfc5322_message = std::move(msg);
    res.ok = true;
    return res;
}

// --- CooldownCoalescer ---

void CooldownCoalescer::pruneOld(std::vector<int64_t>& ts, int64_t cutoff) {
    ts.erase(
        std::remove_if(ts.begin(), ts.end(), [cutoff](int64_t t) { return t <= cutoff; }),
        ts.end());
}

uint32_t CooldownCoalescer::globalCountLast24h(
    std::string_view abuse_contact,
    int64_t now_utc) const {
    const std::string contact = core::toLowerAscii(trimAscii(abuse_contact));
    const auto it = contact_global_ts_.find(contact);
    if (it == contact_global_ts_.end()) {
        return 0U;
    }
    const int64_t cutoff = now_utc - kCampaignWindowSec;
    uint32_t count = 0U;
    for (int64_t t : it->second) {
        if (t > cutoff) {
            ++count;
        }
    }
    return count;
}

CooldownCoalescer::Decision CooldownCoalescer::evaluateAndRecord(
    std::string_view abuse_contact,
    std::string_view campaign_id,
    std::string_view resource_key,
    std::string_view evidence_hash,
    int64_t now_utc,
    std::optional<DigestSample> sample) {
    Decision dec;
    const std::string contact = core::toLowerAscii(trimAscii(abuse_contact));
    const std::string campaign = core::toLowerAscii(trimAscii(campaign_id));
    const std::string resource = core::toLowerAscii(trimAscii(resource_key));

    // Tier 2: 72h unchanged (contact, resource) deduplication
    const std::string res_composite = contact + "\x1F" + resource;
    if (!resource.empty()) {
        auto rit = resource_states_.find(res_composite);
        if (rit != resource_states_.end()) {
            const bool within_72h = (now_utc - rit->second.last_reported_utc) < kResourceDedupWindowSec;
            const bool unchanged = (rit->second.evidence_hash == evidence_hash);
            if (within_72h && unchanged) {
                dec.action = Action::Suppress;
                dec.reason = Reason::ResourceDedup72h;
                return dec;
            }
        }
    }

    // Tier 3: Global per-contact <= 5 / 24h hard cap
    auto& global_ts = contact_global_ts_[contact];
    pruneOld(global_ts, now_utc - kCampaignWindowSec);
    if (global_ts.size() >= kGlobalContactCap24h) {
        dec.action = Action::Suppress;
        dec.reason = Reason::GlobalContactCap24h;
        return dec;
    }

    // Tier 1: Per-(contact, campaign) 24h: up to K=3 individual ARFs + 1 single-Part-3 Digest
    const std::string camp_composite = contact + "\x1F" + campaign;
    auto& cs = campaign_states_[camp_composite];
    pruneOld(cs.individual_timestamps, now_utc - kCampaignWindowSec);
    pruneOld(cs.digest_timestamps, now_utc - kCampaignWindowSec);

    if (cs.individual_timestamps.size() < kMaxIndividualPerCampaign24h) {
        cs.individual_timestamps.push_back(now_utc);
        global_ts.push_back(now_utc);
        if (!resource.empty()) {
            resource_states_[res_composite] = ResourceRecord{std::string(evidence_hash), now_utc};
        }
        dec.action = Action::SendIndividual;
        dec.reason = Reason::None;
        return dec;
    }

    if (cs.digest_timestamps.size() >= kMaxDigestPerCampaign24h) {
        dec.action = Action::Suppress;
        dec.reason = Reason::CampaignDigestAlreadySent;
        return dec;
    }

    if (sample.has_value()) {
        cs.pending_samples.push_back(std::move(*sample));
    } else {
        DigestSample placeholder;
        placeholder.message_sha256 = std::string(evidence_hash);
        placeholder.arrival_time_utc = now_utc;
        cs.pending_samples.push_back(std::move(placeholder));
    }
    if (!resource.empty()) {
        resource_states_[res_composite] = ResourceRecord{std::string(evidence_hash), now_utc};
    }

    dec.action = Action::CoalesceIntoDigest;
    dec.reason = Reason::CampaignDigestPending;
    dec.queued_digest_count = static_cast<uint32_t>(cs.pending_samples.size());
    return dec;
}

std::optional<CooldownCoalescer::PendingDigest> CooldownCoalescer::takeDigestToSend(
    std::string_view abuse_contact,
    std::string_view campaign_id,
    int64_t now_utc) {
    const std::string contact = core::toLowerAscii(trimAscii(abuse_contact));
    const std::string campaign = core::toLowerAscii(trimAscii(campaign_id));
    const std::string camp_composite = contact + "\x1F" + campaign;

    auto cit = campaign_states_.find(camp_composite);
    if (cit == campaign_states_.end() || cit->second.pending_samples.empty()) {
        return std::nullopt;
    }

    auto& cs = cit->second;
    pruneOld(cs.digest_timestamps, now_utc - kCampaignWindowSec);
    if (cs.digest_timestamps.size() >= kMaxDigestPerCampaign24h) {
        return std::nullopt;
    }

    auto& global_ts = contact_global_ts_[contact];
    pruneOld(global_ts, now_utc - kCampaignWindowSec);
    if (global_ts.size() >= kGlobalContactCap24h) {
        return std::nullopt;
    }

    PendingDigest out;
    out.abuse_contact = contact;
    out.campaign_id = campaign;
    out.samples = std::move(cs.pending_samples);
    cs.pending_samples.clear();
    cs.digest_timestamps.push_back(now_utc);
    global_ts.push_back(now_utc);
    return out;
}

void CooldownCoalescer::seedDispatched(
    std::string_view abuse_contact,
    std::string_view campaign_id,
    std::string_view resource_key,
    std::string_view evidence_hash,
    int64_t dispatched_utc,
    bool is_digest,
    int64_t now_utc) {
    if (abuse_contact.empty() || dispatched_utc <= 0) {
        return;
    }
    const std::string contact = core::toLowerAscii(trimAscii(abuse_contact));
    if (contact.empty()) {
        return;
    }
    const std::string campaign = core::toLowerAscii(trimAscii(campaign_id));
    const std::string resource = core::toLowerAscii(trimAscii(resource_key));

    if (!resource.empty() && (now_utc - dispatched_utc) < kResourceDedupWindowSec) {
        const std::string res_composite = contact + "\x1F" + resource;
        auto it = resource_states_.find(res_composite);
        if (it == resource_states_.end() || dispatched_utc >= it->second.last_reported_utc) {
            resource_states_[res_composite] = ResourceRecord{std::string(evidence_hash), dispatched_utc};
        }
    }

    if ((now_utc - dispatched_utc) < kCampaignWindowSec) {
        contact_global_ts_[contact].push_back(dispatched_utc);
        if (!campaign.empty()) {
            const std::string camp_composite = contact + "\x1F" + campaign;
            auto& cs = campaign_states_[camp_composite];
            if (is_digest) {
                cs.digest_timestamps.push_back(dispatched_utc);
            } else {
                cs.individual_timestamps.push_back(dispatched_utc);
            }
        }
    }
}

// --- WebformDossierExporter ---

std::vector<std::string> WebformDossierExporter::loadCuratedPortalUrls(
    const std::filesystem::path& abuse_routing_json_path,
    const std::filesystem::path& saas_patterns_json_path) {
    std::vector<std::string> out;

    const auto routing_path = abuse_routing_json_path.empty()
        ? core::resolveAssetPath("abuse_routing.json").value_or(std::filesystem::path{})
        : abuse_routing_json_path;
    const auto saas_path = saas_patterns_json_path.empty()
        ? core::resolveAssetPath("saas_patterns.json").value_or(std::filesystem::path{})
        : saas_patterns_json_path;

    collectWebformUrlsFromJsonFile(routing_path, out);
    collectWebformUrlsFromJsonFile(saas_path, out);
    return out;
}

bool WebformDossierExporter::isAllowedCuratedPortalUrl(
    std::string_view url,
    const std::vector<std::string>& curated_urls) {
    if (url.empty() || url.size() > 2048U) {
        return false;
    }
    // Strictly require https:// scheme and reject leading '-', control chars, and whitespace.
    if (!startsWithIgnoreCase(url, "https://") || url.front() == '-') {
        return false;
    }
    for (unsigned char c : url) {
        if (c <= 0x20U || c == 0x7FU || c == '\'' || c == '"' || c == '`' || c == '\\') {
            return false;
        }
    }
    for (const auto& allowed : curated_urls) {
        if (allowed == url) {
            return true;
        }
    }
    return false;
}

AbuseForm WebformDossierExporter::buildForm(const ArfRequest& req) {
    AbuseForm form;
    if (req.raw_original_email.empty()) return form;
    const auto needles = buildStrictIdentityNeedles(req.user_identities, req.raw_original_email, req.original_rcpt_to);
    auto clean = [&](std::string_view value) {
        return redactWithNeedles(core::sanitizeUtf8(core::stripCrLf(trimAscii(value))),
                                 needles, kRedactedToken, true, nullptr);
    };
    auto safe = mungeWithNeedles(req.raw_original_email, req.auth, needles, core::MungeMode::StrictPrivacy);
    form.redacted_email = std::move(safe.munged_message);

    std::ostringstream description;
    description << (req.chain.delivery_notice ? "I am reporting content in a message returned by a delivery notice."
                    : isMailRole(req.target_role) ? "I am reporting an unwanted email."
                    : "I received an unwanted email referencing the resource below.")
                << " " << clean(investigationRequest(req)) << "\n";
    auto add = [&](std::string key, std::string label, std::string value, bool describe = true) {
        if (value.empty()) return;
        if (describe) description << "\n" << label << ": " << value;
        form.fields.push_back({std::move(key), std::move(label), std::move(value)});
    };
    auto addList = [&](const char* key, const char* label, const std::string& primary,
                       const std::vector<std::string>& rest) {
        std::vector<std::string> values;
        pushUniqueNonEmpty(values, clean(primary));
        for (const auto& value : rest) pushUniqueNonEmpty(values, clean(value));
        for (std::size_t i = 0; i < values.size(); ++i) {
            auto id = std::string(key) + "_" + std::to_string(i);
            std::string name(label);
            if (values.size() > 1) name += " " + std::to_string(i + 1);
            if (values[i].find(kRedactedToken) != std::string::npos) name += " (redacted)";
            add(std::move(id), std::move(name), std::move(values[i]));
        }
    };
    if (req.chain.enabled) {
        auto chain = chainSummary(req, needles);
        description << "\n" << chain << "\n";
        add("chain", "Report chain", std::move(chain), false);
    }
    addList("domain", "Domain", req.reported_domain, req.reported_domains);
    const bool url_resource = startsWithIgnoreCase(req.reported_resource, "https://") ||
                              startsWithIgnoreCase(req.reported_resource, "http://");
    if (!url_resource && !isMailRole(req.target_role)) add("resource", "Resource", clean(req.reported_resource));
    if (req.target_role == core::TargetRole::HostingProvider || req.target_role == core::TargetRole::CdnOperator) {
        addList("host_ip", "Website IP", req.target_host_ip, req.target_host_ips);
    }
    if (isMailRole(req.target_role)) {
        add("mail_ip", "Sending IP", clean(req.source_ip));
        add("account", "Account reference", clean(req.esp_account_ref));
    }
    if (req.arrival_time_utc > 0) {
        const auto time = static_cast<std::time_t>(req.arrival_time_utc);
        std::tm tm{};
        char timestamp[32]{};
#ifdef _WIN32
        const bool valid = ::gmtime_s(&tm, &time) == 0;
#else
        const bool valid = ::gmtime_r(&time, &tm) != nullptr;
#endif
        if (valid && std::strftime(timestamp, sizeof(timestamp), "%Y-%m-%dT%H:%M:%SZ", &tm)) {
            add("time", "Email time (UTC)", timestamp);
        }
    }
    addList("url", "URL", url_resource ? req.reported_resource : "", req.reported_uris);
    if (isMailRole(req.target_role)) add("queue", "Queue ID", clean(req.queue_id));

    const auto split = splitRawHeaders(form.redacted_email);
    auto header = [&](std::string_view name) { return clean(decodedHeader(split, name)); };
    add("network_id", "Network Message ID", clean(networkMessageId(req, split)));
    add("message_id", "Message-ID", header("message-id"), isMailRole(req.target_role));
    add("subject", "Email subject", header("subject"), false);
    add("from", "From header", header("from"), false);
    add("headers", "Email headers", redactWithNeedles(split.header_block, needles, kRedactedEmail, true, nullptr), false);
    form.description = description.str();
    return form;
}

std::string WebformDossierExporter::buildDossierText(const ArfRequest& req) {
    const ArfBuildResult arf = ArfBuilder::build(req);
    if (!arf.ok) {
        return {};
    }
    std::ostringstream ss;
    ss << arf.part1_brief << "\r\n";
    ss << "--- Machine-Readable Summary (RFC 5965) ---\r\n";
    ss << arf.part2_feedback_report << "\r\n";
    ss << "--- Sanitized Evidence Headers ---\r\n";
    const SplitMessage sp = splitRawHeaders(arf.part3_payload);
    ss << normalizeToCrlfNoNul(sp.header_block);
    return ss.str();
}

bool WebformDossierExporter::openCuratedPortal(
    std::string_view url,
    const std::vector<std::string>& curated_urls,
    std::string* error,
    SpawnFn spawn_override) {
    if (!isAllowedCuratedPortalUrl(url, curated_urls)) {
        if (error != nullptr) {
            *error = "URL rejected: only curated https:// abuse portals are permitted";
        }
        return false;
    }

#ifdef _WIN32
    constexpr auto launcher = "ShellExecuteExW";
#elif defined(__APPLE__)
    constexpr auto launcher = "open";
#else
    constexpr auto launcher = "xdg-open";
#endif
    const std::vector<std::string> argv_str = {launcher, std::string(url)};
    if (spawn_override) {
        const int rc = spawn_override(argv_str);
        if (rc != 0 && error != nullptr) {
            *error = "spawn override returned non-zero status: " + std::to_string(rc);
        }
        return rc == 0;
    }

#ifdef _WIN32
    std::wstring wide_url(url.size(), L'\0');
    const int length = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, url.data(),
                                             static_cast<int>(url.size()), wide_url.data(),
                                             static_cast<int>(wide_url.size()));
    if (length == 0) {
        if (error) {
            *error = "Invalid UTF-8 portal URL";
        }
        return false;
    }
    wide_url.resize(static_cast<std::size_t>(length));
    SHELLEXECUTEINFOW info{};
    info.cbSize = sizeof(info);
    info.fMask = SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    info.lpVerb = L"open";
    info.lpFile = wide_url.c_str();
    info.nShow = SW_SHOWNORMAL;
    if (!::ShellExecuteExW(&info)) {
        if (error) {
            *error = "ShellExecuteExW failed: " + std::to_string(::GetLastError());
        }
        return false;
    }
#else
    std::string prog = argv_str[0];
    std::string arg1 = argv_str[1];
    char* const argv[] = {prog.data(), arg1.data(), nullptr};

    // Reserve the reaper before spawning so a thread failure cannot leave a
    // zombie or force the UI to wait for the portal launcher.
    std::promise<pid_t> launched;
    std::thread reaper;
    try {
        reaper = std::thread([pid = launched.get_future()]() mutable {
            const auto child = pid.get();
            if (child > 0) {
                while (::waitpid(child, nullptr, 0) < 0 && errno == EINTR) {}
            }
        });
        reaper.detach();
    } catch (const std::system_error& ex) {
        if (reaper.joinable()) {
            launched.set_value(-1);
            reaper.join();
        }
        if (error) {
            *error = "Could not start portal launcher reaper: " + std::string(ex.what());
        }
        return false;
    }

    pid_t child = -1;
#ifdef __APPLE__
    posix_spawnattr_t attributes{};
    int rc = ::posix_spawnattr_init(&attributes);
    if (rc == 0) {
        rc = ::posix_spawnattr_setflags(&attributes, POSIX_SPAWN_CLOEXEC_DEFAULT);
        if (rc == 0) {
            rc = ::posix_spawnp(&child, launcher, nullptr, &attributes, argv, *_NSGetEnviron());
        }
        ::posix_spawnattr_destroy(&attributes);
    }
#else
    const int rc = ::posix_spawnp(&child, launcher, nullptr, nullptr, argv, environ);
#endif
    launched.set_value(rc == 0 ? child : -1);
    if (rc != 0) {
        if (error) {
            *error = prog + " failed: " + std::strerror(rc);
        }
        return false;
    }
#endif
    return true;
}

} // namespace spamsheriff::dispatch
