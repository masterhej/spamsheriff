#include "core/sanitize.h"

#include <idn2.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace spamsheriff::core {

namespace {

constexpr std::string_view kReplacementChar = "\xEF\xBF\xBD";

bool isContinuationByte(uint8_t b) noexcept {
    return (b & 0xC0U) == 0x80U;
}

// Decodes one valid UTF-8 codepoint starting at data[pos].
// On success returns true, writes codepoint to cp, and advances pos.
// On failure returns false and advances pos over the maximal ill-formed subpart (RFC 3629 / Unicode §3.9).
bool decodeUtf8Step(std::string_view data, std::size_t& pos, uint32_t& cp) noexcept {
    const std::size_t n = data.size();
    const uint8_t b0 = static_cast<uint8_t>(data[pos]);

    if (b0 < 0x80U) {
        cp = b0;
        pos += 1;
        return true;
    }

    // 2-byte sequence: C2..DF 80..BF
    if (b0 >= 0xC2U && b0 <= 0xDFU) {
        if (pos + 1 < n) {
            const uint8_t b1 = static_cast<uint8_t>(data[pos + 1]);
            if (isContinuationByte(b1)) {
                cp = (static_cast<uint32_t>(b0 & 0x1FU) << 6U) |
                     static_cast<uint32_t>(b1 & 0x3FU);
                pos += 2;
                return true;
            }
        }
        pos += 1;
        return false;
    }

    // 3-byte sequence:
    //   E0 A0..BF 80..BF
    //   E1..EC 80..BF 80..BF
    //   ED 80..9F 80..BF (excludes UTF-16 surrogates U+D800..U+DFFF)
    //   EE..EF 80..BF 80..BF
    if (b0 >= 0xE0U && b0 <= 0xEFU) {
        const uint8_t b1_min = (b0 == 0xE0U) ? 0xA0U : 0x80U;
        const uint8_t b1_max = (b0 == 0xEDU) ? 0x9FU : 0xBFU;
        if (pos + 1 < n) {
            const uint8_t b1 = static_cast<uint8_t>(data[pos + 1]);
            if (b1 >= b1_min && b1 <= b1_max) {
                if (pos + 2 < n) {
                    const uint8_t b2 = static_cast<uint8_t>(data[pos + 2]);
                    if (isContinuationByte(b2)) {
                        cp = (static_cast<uint32_t>(b0 & 0x0FU) << 12U) |
                             (static_cast<uint32_t>(b1 & 0x3FU) << 6U) |
                             static_cast<uint32_t>(b2 & 0x3FU);
                        pos += 3;
                        return true;
                    }
                }
                pos += 2;
                return false;
            }
        }
        pos += 1;
        return false;
    }

    // 4-byte sequence:
    //   F0 90..BF 80..BF 80..BF
    //   F1..F3 80..BF 80..BF 80..BF
    //   F4 80..8F 80..BF 80..BF
    if (b0 >= 0xF0U && b0 <= 0xF4U) {
        const uint8_t b1_min = (b0 == 0xF0U) ? 0x90U : 0x80U;
        const uint8_t b1_max = (b0 == 0xF4U) ? 0x8FU : 0xBFU;
        if (pos + 1 < n) {
            const uint8_t b1 = static_cast<uint8_t>(data[pos + 1]);
            if (b1 >= b1_min && b1 <= b1_max) {
                if (pos + 2 < n) {
                    const uint8_t b2 = static_cast<uint8_t>(data[pos + 2]);
                    if (isContinuationByte(b2)) {
                        if (pos + 3 < n) {
                            const uint8_t b3 = static_cast<uint8_t>(data[pos + 3]);
                            if (isContinuationByte(b3)) {
                                cp = (static_cast<uint32_t>(b0 & 0x07U) << 18U) |
                                     (static_cast<uint32_t>(b1 & 0x3FU) << 12U) |
                                     (static_cast<uint32_t>(b2 & 0x3FU) << 6U) |
                                     static_cast<uint32_t>(b3 & 0x3FU);
                                pos += 4;
                                return true;
                            }
                        }
                        pos += 3;
                        return false;
                    }
                }
                pos += 2;
                return false;
            }
        }
        pos += 1;
        return false;
    }

    pos += 1;
    return false;
}

enum class ScriptClass {
    Common,
    Latin,
    Cyrillic,
    Greek,
    Armenian,
    Hebrew,
    Arabic,
    Devanagari,
    Han,
    Hiragana,
    Katakana,
    Hangul,
    Other,
};

ScriptClass classifyScript(uint32_t cp) noexcept {
    if ((cp >= 'a' && cp <= 'z') || (cp >= 'A' && cp <= 'Z')) {
        return ScriptClass::Latin;
    }
    if ((cp >= '0' && cp <= '9') || cp == '-' || cp == '_' || cp == '.') {
        return ScriptClass::Common;
    }
    if ((cp >= 0x00C0U && cp <= 0x00FFU && cp != 0x00D7U && cp != 0x00F7U) ||
        (cp >= 0x0100U && cp <= 0x024FU) ||
        (cp >= 0x1E00U && cp <= 0x1EFFU)) {
        return ScriptClass::Latin;
    }
    if ((cp >= 0x0400U && cp <= 0x052FU) ||
        (cp >= 0x2DE0U && cp <= 0x2DFFU) ||
        (cp >= 0xA640U && cp <= 0xA69FU)) {
        return ScriptClass::Cyrillic;
    }
    if ((cp >= 0x0370U && cp <= 0x03FFU) || (cp >= 0x1F00U && cp <= 0x1FFFU)) {
        return ScriptClass::Greek;
    }
    if (cp >= 0x0530U && cp <= 0x058FU) {
        return ScriptClass::Armenian;
    }
    if (cp >= 0x0590U && cp <= 0x05FFU) {
        return ScriptClass::Hebrew;
    }
    if (cp >= 0x0600U && cp <= 0x06FFU) {
        return ScriptClass::Arabic;
    }
    if (cp >= 0x0900U && cp <= 0x097FU) {
        return ScriptClass::Devanagari;
    }
    if ((cp >= 0x4E00U && cp <= 0x9FFFU) || (cp >= 0x3400U && cp <= 0x4DBFU)) {
        return ScriptClass::Han;
    }
    if (cp >= 0x3040U && cp <= 0x309FU) {
        return ScriptClass::Hiragana;
    }
    if (cp >= 0x30A0U && cp <= 0x30FFU) {
        return ScriptClass::Katakana;
    }
    if (cp >= 0xAC00U && cp <= 0xD7AFU) {
        return ScriptClass::Hangul;
    }
    return ScriptClass::Other;
}

bool isLatinConfusableCyrillicOrGreek(uint32_t cp) noexcept {
    switch (cp) {
        // Cyrillic letters visually confusable with Latin lowercase/uppercase
        case 0x0430: // а -> a
        case 0x0435: // е -> e
        case 0x043E: // о -> o
        case 0x0440: // р -> p
        case 0x0441: // с -> c
        case 0x0443: // у -> y
        case 0x0445: // х -> x
        case 0x0455: // ѕ -> s
        case 0x0456: // і -> i
        case 0x0458: // ј -> j
        case 0x04BB: // һ -> h
        case 0x04CF: // ӏ -> l
        case 0x0501: // ԁ -> d
        case 0x051B: // ԛ -> q
        case 0x051D: // ԝ -> w
        case 0x043A: // к -> k
        case 0x043C: // м -> m
        case 0x0442: // т -> t
        case 0x043D: // н -> h
        case 0x0432: // в -> b
        // Greek letters visually confusable with Latin
        case 0x03B1: // α -> a
        case 0x03B5: // ε -> e
        case 0x03B9: // ι -> i
        case 0x03BA: // κ -> k
        case 0x03BD: // ν -> v
        case 0x03BF: // ο -> o
        case 0x03C1: // ρ -> p
        case 0x03C5: // υ -> u
        case 0x03C7: // χ -> x
            return true;
        default:
            return false;
    }
}

bool isAllowedScriptPair(ScriptClass a, ScriptClass b) noexcept {
    if (a == b) {
        return true;
    }
    // Benign Japanese (Han + Hiragana/Katakana) and Korean (Han + Hangul) combinations
    const bool a_jp = (a == ScriptClass::Han || a == ScriptClass::Hiragana || a == ScriptClass::Katakana);
    const bool b_jp = (b == ScriptClass::Han || b == ScriptClass::Hiragana || b == ScriptClass::Katakana);
    if (a_jp && b_jp) {
        return true;
    }
    const bool a_kr = (a == ScriptClass::Han || a == ScriptClass::Hangul);
    const bool b_kr = (b == ScriptClass::Han || b == ScriptClass::Hangul);
    if (a_kr && b_kr) {
        return true;
    }
    return false;
}

bool detectHomoglyphInUnicodeDomain(std::string_view unicode_domain) noexcept {
    std::vector<std::string_view> labels;
    std::size_t start = 0;
    while (start <= unicode_domain.size()) {
        const std::size_t dot = unicode_domain.find('.', start);
        if (dot == std::string_view::npos) {
            labels.push_back(unicode_domain.substr(start));
            break;
        }
        labels.push_back(unicode_domain.substr(start, dot - start));
        start = dot + 1;
    }

    bool any_latin_label = false;
    std::vector<bool> label_all_confusable_non_latin(labels.size(), false);

    for (std::size_t li = 0; li < labels.size(); ++li) {
        const std::string_view label = labels[li];
        std::vector<ScriptClass> scripts;
        bool has_non_common = false;
        bool all_confusable = true;
        bool has_cyr_or_grk = false;

        std::size_t pos = 0;
        while (pos < label.size()) {
            uint32_t cp = 0;
            if (!decodeUtf8Step(label, pos, cp)) {
                return true;
            }
            const ScriptClass sc = classifyScript(cp);
            if (sc == ScriptClass::Common) {
                continue;
            }
            has_non_common = true;
            if (std::find(scripts.begin(), scripts.end(), sc) == scripts.end()) {
                scripts.push_back(sc);
            }
            if (sc == ScriptClass::Cyrillic || sc == ScriptClass::Greek) {
                has_cyr_or_grk = true;
                if (!isLatinConfusableCyrillicOrGreek(cp)) {
                    all_confusable = false;
                }
            } else {
                all_confusable = false;
            }
        }

        if (scripts.size() == 1 && scripts[0] == ScriptClass::Latin) {
            any_latin_label = true;
        }
        if (has_non_common && has_cyr_or_grk && all_confusable && scripts.size() == 1) {
            label_all_confusable_non_latin[li] = true;
        }

        // Mixed scripts within a single label (e.g., Latin + Cyrillic or Latin + Greek)
        for (std::size_t i = 0; i < scripts.size(); ++i) {
            for (std::size_t j = i + 1; j < scripts.size(); ++j) {
                if (!isAllowedScriptPair(scripts[i], scripts[j])) {
                    return true;
                }
            }
        }
    }

    // Whole-script confusable label (e.g., all-Cyrillic "аррӏе" under Latin ".com")
    if (any_latin_label) {
        for (bool confusable : label_all_confusable_non_latin) {
            if (confusable) {
                return true;
            }
        }
    }

    return false;
}

std::string bytesToHex(std::span<const uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4U) & 0x0FU]);
        out.push_back(kHex[b & 0x0FU]);
    }
    return out;
}

std::string digestHex(const EVP_MD* md, std::string_view data) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) {
        throw std::runtime_error("EVP_MD_CTX_new failed");
    }
    std::array<uint8_t, EVP_MAX_MD_SIZE> buf{};
    unsigned int len = 0;
    const bool ok =
        EVP_DigestInit_ex(ctx, md, nullptr) == 1 &&
        (data.empty() || EVP_DigestUpdate(ctx, data.data(), data.size()) == 1) &&
        EVP_DigestFinal_ex(ctx, buf.data(), &len) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok) {
        throw std::runtime_error("EVP digest calculation failed");
    }
    return bytesToHex(std::span<const uint8_t>(buf.data(), len));
}

bool isHexChar(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

bool isBase32Char(char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= '2' && c <= '7');
}

bool isValidYyyymmddDate(std::string_view label) noexcept {
    if (label.size() != 8U) {
        return false;
    }
    for (char c : label) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    const int year = (label[0] - '0') * 1000 +
                     (label[1] - '0') * 100 +
                     (label[2] - '0') * 10 +
                     (label[3] - '0');
    const int month = (label[4] - '0') * 10 + (label[5] - '0');
    const int day = (label[6] - '0') * 10 + (label[7] - '0');
    if (year < 1990 || year > 2099) {
        return false;
    }
    if (month < 1 || month > 12) {
        return false;
    }
    static constexpr std::array<int, 12> kDaysInMonth = {
        31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31
    };
    int max_day = kDaysInMonth[static_cast<std::size_t>(month - 1)];
    if (month == 2) {
        const bool leap = (year % 4 == 0 && (year % 100 != 0 || year % 400 == 0));
        if (leap) {
            max_day = 29;
        }
    }
    return day >= 1 && day <= max_day;
}

bool hasDecimalRunAtLeast(std::string_view s, std::size_t min_len) noexcept {
    std::size_t run = 0;
    for (char c : s) {
        if (c >= '0' && c <= '9') {
            if (++run >= min_len) {
                return true;
            }
        } else {
            run = 0;
        }
    }
    return false;
}

bool hasHexRunAtLeast(std::string_view s, std::size_t min_len) noexcept {
    std::size_t run = 0;
    for (char c : s) {
        if (isHexChar(c)) {
            if (++run >= min_len) {
                return true;
            }
        } else {
            run = 0;
        }
    }
    return false;
}

bool hasBase32RunAtLeast(std::string_view s, std::size_t min_len) noexcept {
    constexpr std::size_t kPureBase32MinLen = 16U;
    std::size_t i = 0;
    while (i < s.size()) {
        if (!isBase32Char(s[i])) {
            ++i;
            continue;
        }
        const std::size_t start = i;
        while (i < s.size() && isBase32Char(s[i])) {
            ++i;
        }
        const std::string_view seg = s.substr(start, i - start);
        if (seg.size() < min_len) {
            continue;
        }
        std::size_t digit_count = 0;
        std::size_t alpha_count = 0;
        for (char c : seg) {
            if (c >= '2' && c <= '7') {
                ++digit_count;
            } else {
                ++alpha_count;
            }
        }
        // RFC 4648 Base32 alphabet [a-z2-7]:
        //  - length >= min_len (8) containing both letters and Base32 digits (2-7), e.g. 'jbswydp2'
        //  - OR pure-alpha/Base32 runs of length >= 16, e.g. 'jbswydpejbswydpe',
        //    while keeping benign words like 'mail', 'www', 'marketing', 'newsletter', 'notifications' clean.
        if ((alpha_count > 0U && digit_count > 0U) ||
            seg.size() >= std::max(min_len, kPureBase32MinLen)) {
            return true;
        }
    }
    return false;
}

bool containsUuidPattern(std::string_view s) noexcept {
    // 8-4-4-4-12 lowercase hex UUID (36 chars)
    constexpr std::size_t kUuidLen = 36;
    if (s.size() < kUuidLen) {
        return false;
    }
    for (std::size_t i = 0; i + kUuidLen <= s.size(); ++i) {
        bool match = true;
        for (std::size_t j = 0; j < kUuidLen; ++j) {
            const char c = s[i + j];
            if (j == 8 || j == 13 || j == 18 || j == 23) {
                if (c != '-') {
                    match = false;
                    break;
                }
            } else if (!isHexChar(c)) {
                match = false;
                break;
            }
        }
        if (match) {
            return true;
        }
    }
    return false;
}

std::string stripNonAlnumLower(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char ch : s) {
        if ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) {
            out.push_back(static_cast<char>(ch));
        } else if (ch >= 'A' && ch <= 'Z') {
            out.push_back(static_cast<char>(ch - 'A' + 'a'));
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

std::vector<std::string> buildIdentityNeedles(const std::vector<std::string>& user_identities) {
    std::vector<std::string> needles;
    for (const auto& raw_id : user_identities) {
        std::string_view trimmed = raw_id;
        while (!trimmed.empty() && (trimmed.front() == ' ' || trimmed.front() == '\t' ||
                                    trimmed.front() == '\r' || trimmed.front() == '\n')) {
            trimmed.remove_prefix(1);
        }
        while (!trimmed.empty() && (trimmed.back() == ' ' || trimmed.back() == '\t' ||
                                    trimmed.back() == '\r' || trimmed.back() == '\n')) {
            trimmed.remove_suffix(1);
        }
        const std::string id_lower = toLowerAscii(trimmed);
        if (id_lower.empty()) {
            continue;
        }
        auto addDerivatives = [&](std::string_view token) {
            const std::string alnum = stripNonAlnumLower(token);
            if (alnum.size() >= 3U) {
                pushUnique(needles, alnum);
            }
            const auto bytes = std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(token.data()), token.size());
            if (token.size() >= 3U) {
                std::string b64 = toLowerAscii(base64Encode(bytes));
                while (!b64.empty() && b64.back() == '=') {
                    b64.pop_back();
                }
                if (b64.size() >= 4U) {
                    pushUnique(needles, std::move(b64));
                }
                std::string b64u = toLowerAscii(base64UrlEncode(bytes));
                if (b64u.size() >= 4U) {
                    pushUnique(needles, std::move(b64u));
                }
            }
            const std::string m5 = md5Hex(token);
            const std::string s1 = sha1Hex(token);
            const std::string s256 = sha256Hex(token);
            pushUnique(needles, m5);
            pushUnique(needles, m5.substr(0, 12));
            pushUnique(needles, s1);
            pushUnique(needles, s1.substr(0, 12));
            pushUnique(needles, s256);
            pushUnique(needles, s256.substr(0, 12));
        };

        addDerivatives(id_lower);
        const std::size_t at = id_lower.find('@');
        if (at != std::string::npos && at >= 3U) {
            addDerivatives(std::string_view(id_lower).substr(0, at));
        }
    }
    return needles;
}

} // namespace

bool isValidUtf8(std::string_view input) noexcept {
    std::size_t pos = 0;
    while (pos < input.size()) {
        uint32_t cp = 0;
        if (!decodeUtf8Step(input, pos, cp)) {
            return false;
        }
    }
    return true;
}

std::string sanitizeUtf8(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    std::size_t pos = 0;
    while (pos < input.size()) {
        const std::size_t start = pos;
        uint32_t cp = 0;
        if (decodeUtf8Step(input, pos, cp)) {
            out.append(input.data() + start, pos - start);
        } else {
            out.append(kReplacementChar);
        }
    }
    return out;
}

std::string stripCrLf(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (char c : input) {
        if (c != '\r' && c != '\n' && c != '\0') {
            out.push_back(c);
        }
    }
    return out;
}

std::string toLowerAscii(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    for (unsigned char c : input) {
        if (c >= 'A' && c <= 'Z') {
            out.push_back(static_cast<char>(c - 'A' + 'a'));
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    return out;
}

DomainCanonicalResult canonicalizeDomain(std::string_view input) {
    DomainCanonicalResult result;

    // Trim ASCII whitespace
    std::size_t begin = 0;
    std::size_t end = input.size();
    while (begin < end && (input[begin] == ' ' || input[begin] == '\t' ||
                           input[begin] == '\r' || input[begin] == '\n')) {
        ++begin;
    }
    while (end > begin && (input[end - 1] == ' ' || input[end - 1] == '\t' ||
                           input[end - 1] == '\r' || input[end - 1] == '\n')) {
        --end;
    }
    std::string_view trimmed = input.substr(begin, end - begin);

    // Strip single trailing root dot
    if (!trimmed.empty() && trimmed.back() == '.') {
        trimmed.remove_suffix(1);
    }
    if (trimmed.empty()) {
        result.error = "empty domain";
        return result;
    }

    // Reject control chars, embedded whitespace, or invalid UTF-8
    if (!isValidUtf8(trimmed)) {
        result.error = "invalid UTF-8 in domain";
        return result;
    }
    bool has_non_ascii = false;
    std::string pre_norm;
    pre_norm.reserve(trimmed.size());
    for (unsigned char c : trimmed) {
        if (c <= 0x20U || c == 0x7FU) {
            result.error = "control or whitespace character in domain";
            return result;
        }
        if (c >= 0x80U) {
            has_non_ascii = true;
            pre_norm.push_back(static_cast<char>(c));
        } else if (c >= 'A' && c <= 'Z') {
            pre_norm.push_back(static_cast<char>(c - 'A' + 'a'));
        } else {
            pre_norm.push_back(static_cast<char>(c));
        }
    }

    char* ascii_out = nullptr;
    const int rc = idn2_to_ascii_8z(
        pre_norm.c_str(), &ascii_out, IDN2_NONTRANSITIONAL | IDN2_NFC_INPUT);
    if (rc != IDN2_OK || ascii_out == nullptr) {
        if (ascii_out != nullptr) {
            idn2_free(ascii_out);
        }
        result.error = std::string("libidn2 conversion failed: ") + idn2_strerror(rc);
        return result;
    }

    std::string ascii = toLowerAscii(ascii_out);
    idn2_free(ascii_out);

    if (!ascii.empty() && ascii.back() == '.') {
        ascii.pop_back();
    }
    if (ascii.empty() || ascii.size() > 253U) {
        result.error = "domain length out of bounds";
        return result;
    }

    // Validate DNS labels
    bool has_punycode_label = false;
    std::size_t pos = 0;
    while (pos <= ascii.size()) {
        const std::size_t dot = ascii.find('.', pos);
        const std::string_view label = (dot == std::string::npos)
            ? std::string_view(ascii).substr(pos)
            : std::string_view(ascii).substr(pos, dot - pos);
        if (label.empty() || label.size() > 63U) {
            result.error = "invalid DNS label length";
            return result;
        }
        if (label.front() == '-' || label.back() == '-') {
            result.error = "DNS label cannot start or end with hyphen";
            return result;
        }
        for (char c : label) {
            const bool ok_char =
                (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
            if (!ok_char) {
                result.error = "invalid character in ASCII DNS label";
                return result;
            }
        }
        if (label.size() >= 4 && label.substr(0, 4) == "xn--") {
            has_punycode_label = true;
        }
        if (dot == std::string::npos) {
            break;
        }
        pos = dot + 1;
    }

    result.valid = true;
    result.ascii_domain = ascii;
    result.was_idn = has_non_ascii || has_punycode_label;

    if (result.was_idn) {
        char* unicode_out = nullptr;
        const int u_rc = idn2_to_unicode_8z8z(ascii.c_str(), &unicode_out, 0);
        if (u_rc == IDN2_OK && unicode_out != nullptr) {
            result.mixed_script_homoglyph = detectHomoglyphInUnicodeDomain(unicode_out);
            idn2_free(unicode_out);
        } else {
            if (unicode_out != nullptr) {
                idn2_free(unicode_out);
            }
            // Fallback to checking the pre-normalized Unicode string directly
            result.mixed_script_homoglyph = detectHomoglyphInUnicodeDomain(pre_norm);
        }
    }

    return result;
}

double shannonEntropy(std::string_view input) noexcept {
    if (input.empty()) {
        return 0.0;
    }
    std::array<std::size_t, 256> freq{};
    for (unsigned char c : input) {
        ++freq[c];
    }
    const double n = static_cast<double>(input.size());
    double entropy = 0.0;
    for (std::size_t count : freq) {
        if (count > 0) {
            const double p = static_cast<double>(count) / n;
            entropy -= p * std::log2(p);
        }
    }
    return entropy;
}

std::array<uint8_t, 32> sha256Bytes(std::span<const uint8_t> data) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) {
        throw std::runtime_error("EVP_MD_CTX_new failed");
    }
    std::array<uint8_t, 32> out{};
    unsigned int len = 0;
    const bool ok =
        EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
        (data.empty() || EVP_DigestUpdate(ctx, data.data(), data.size()) == 1) &&
        EVP_DigestFinal_ex(ctx, out.data(), &len) == 1 &&
        len == out.size();
    EVP_MD_CTX_free(ctx);
    if (!ok) {
        throw std::runtime_error("SHA-256 digest failed");
    }
    return out;
}

std::string sha256Hex(std::string_view data) {
    return digestHex(EVP_sha256(), data);
}

std::string sha1Hex(std::string_view data) {
    return digestHex(EVP_sha1(), data);
}

std::string md5Hex(std::string_view data) {
    return digestHex(EVP_md5(), data);
}

std::string base64Encode(std::span<const uint8_t> data) {
    static constexpr char kTable[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((data.size() + 2U) / 3U) * 4U);
    std::size_t i = 0;
    while (i + 3U <= data.size()) {
        const uint32_t triple =
            (static_cast<uint32_t>(data[i]) << 16U) |
            (static_cast<uint32_t>(data[i + 1]) << 8U) |
            static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTable[(triple >> 18U) & 0x3FU]);
        out.push_back(kTable[(triple >> 12U) & 0x3FU]);
        out.push_back(kTable[(triple >> 6U) & 0x3FU]);
        out.push_back(kTable[triple & 0x3FU]);
        i += 3U;
    }
    const std::size_t rem = data.size() - i;
    if (rem == 1U) {
        const uint32_t triple = static_cast<uint32_t>(data[i]) << 16U;
        out.push_back(kTable[(triple >> 18U) & 0x3FU]);
        out.push_back(kTable[(triple >> 12U) & 0x3FU]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2U) {
        const uint32_t triple =
            (static_cast<uint32_t>(data[i]) << 16U) |
            (static_cast<uint32_t>(data[i + 1]) << 8U);
        out.push_back(kTable[(triple >> 18U) & 0x3FU]);
        out.push_back(kTable[(triple >> 12U) & 0x3FU]);
        out.push_back(kTable[(triple >> 6U) & 0x3FU]);
        out.push_back('=');
    }
    return out;
}

std::string base64UrlEncode(std::span<const uint8_t> data) {
    std::string out = base64Encode(data);
    for (char& c : out) {
        if (c == '+') {
            c = '-';
        } else if (c == '/') {
            c = '_';
        }
    }
    while (!out.empty() && out.back() == '=') {
        out.pop_back();
    }
    return out;
}

std::optional<std::vector<uint8_t>> base64Decode(std::string_view b64) {
    if (b64.empty()) {
        return std::vector<uint8_t>{};
    }
    if ((b64.size() % 4U) != 0U) {
        return std::nullopt;
    }

    auto decodeChar = [](char c) noexcept -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };

    std::vector<uint8_t> out;
    out.reserve((b64.size() / 4U) * 3U);

    for (std::size_t i = 0; i < b64.size(); i += 4U) {
        const char c0 = b64[i];
        const char c1 = b64[i + 1];
        const char c2 = b64[i + 2];
        const char c3 = b64[i + 3];

        const int v0 = decodeChar(c0);
        const int v1 = decodeChar(c1);
        if (v0 < 0 || v1 < 0) {
            return std::nullopt;
        }

        const bool pad2 = (c2 == '=');
        const bool pad3 = (c3 == '=');
        if ((pad2 || pad3) && (i + 4U != b64.size())) {
            return std::nullopt;
        }
        if (pad2 && !pad3) {
            return std::nullopt;
        }

        const int v2 = pad2 ? 0 : decodeChar(c2);
        const int v3 = pad3 ? 0 : decodeChar(c3);
        if (v2 < 0 || v3 < 0) {
            return std::nullopt;
        }

        const uint32_t triple =
            (static_cast<uint32_t>(v0) << 18U) |
            (static_cast<uint32_t>(v1) << 12U) |
            (static_cast<uint32_t>(v2) << 6U) |
            static_cast<uint32_t>(v3);

        out.push_back(static_cast<uint8_t>((triple >> 16U) & 0xFFU));
        if (!pad2) {
            out.push_back(static_cast<uint8_t>((triple >> 8U) & 0xFFU));
        }
        if (!pad3) {
            out.push_back(static_cast<uint8_t>(triple & 0xFFU));
        }
    }

    return out;
}

CanaryCheckResult detectCanarySubdomain(
    std::string_view subdomain_prefix,
    const std::vector<std::string>& user_identities) {
    CanaryCheckResult result;
    if (subdomain_prefix.empty()) {
        return result;
    }

    const std::string lower = toLowerAscii(subdomain_prefix);
    std::vector<std::string> labels;
    std::string concat;
    std::string identity_concat;
    std::size_t concat_label_count = 0;
    concat.reserve(lower.size());
    identity_concat.reserve(lower.size());

    auto isDnsProtocolLabel = [](std::string_view lbl) noexcept {
        return lbl == "_domainkey" || lbl == "_dmarc" || lbl == "_spf" ||
               lbl == "_mta-sts" || lbl == "_smtp" || lbl == "_tls" ||
               lbl == "_bimi" || lbl == "_adsp";
    };

    std::size_t pos = 0;
    while (pos <= lower.size()) {
        const std::size_t dot = lower.find('.', pos);
        const std::string_view lbl = (dot == std::string::npos)
            ? std::string_view(lower).substr(pos)
            : std::string_view(lower).substr(pos, dot - pos);
        if (!lbl.empty() && !isDnsProtocolLabel(lbl)) {
            labels.emplace_back(lbl);
            identity_concat.append(lbl);
            if (!isValidYyyymmddDate(lbl)) {
                concat.append(lbl);
                ++concat_label_count;
            }
        }
        if (dot == std::string::npos) {
            break;
        }
        pos = dot + 1;
    }

    if (labels.empty()) {
        return result;
    }

    auto checkCandidate = [&](std::string_view candidate, std::string_view scope, bool skip_run_checks) {
        if (candidate.size() >= 12U && shannonEntropy(candidate) > 3.3) {
            pushUnique(result.reasons, std::string("high_entropy_") + std::string(scope));
        }
        if (!skip_run_checks) {
            if (hasDecimalRunAtLeast(candidate, 8U)) {
                pushUnique(result.reasons, std::string("decimal_run_") + std::string(scope));
            }
            if (hasHexRunAtLeast(candidate, 8U)) {
                pushUnique(result.reasons, std::string("hex_run_") + std::string(scope));
            }
            if (hasBase32RunAtLeast(candidate, 8U)) {
                pushUnique(result.reasons, std::string("base32_run_") + std::string(scope));
            }
        }
        if (containsUuidPattern(candidate)) {
            pushUnique(result.reasons, std::string("uuid_") + std::string(scope));
        }
    };

    for (const auto& lbl : labels) {
        checkCandidate(lbl, "label", isValidYyyymmddDate(lbl));
    }
    if (concat_label_count >= 2U) {
        checkCandidate(concat, "concat", false);
    }

    // Check against user_identities derivatives across single and concatenated labels
    if (!user_identities.empty()) {
        const auto needles = buildIdentityNeedles(user_identities);
        const std::string concat_alnum = stripNonAlnumLower(identity_concat);
        for (const auto& needle : needles) {
            bool matched = (identity_concat.find(needle) != std::string::npos) ||
                           (concat_alnum.find(needle) != std::string::npos);
            if (!matched) {
                for (const auto& lbl : labels) {
                    if (lbl.find(needle) != std::string::npos) {
                        matched = true;
                        break;
                    }
                }
            }
            if (matched) {
                pushUnique(result.reasons, "user_identity_match");
                break;
            }
        }
    }

    result.is_canary = !result.reasons.empty();
    return result;
}

CanaryCheckResult detectCanaryDomain(
    std::string_view domain_ascii,
    const IPslLookup& psl,
    const std::vector<std::string>& user_identities) {
    const PslResult res = psl.lookup(domain_ascii, true);
    if (res.subdomain_prefix.empty()) {
        return CanaryCheckResult{};
    }
    return detectCanarySubdomain(res.subdomain_prefix, user_identities);
}

} // namespace spamsheriff::core
