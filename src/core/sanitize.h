#pragma once

#include "core/interfaces.h"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace spamsheriff::core {

// Replaces any ill-formed UTF-8 byte sequence (per RFC 3629) with U+FFFD so downstream
// JSON serializers (e.g. nuski::core::JsonValue::serialize) never throw on untrusted input.
[[nodiscard]] std::string sanitizeUtf8(std::string_view input);

// Returns true iff input is strictly valid UTF-8 per RFC 3629.
[[nodiscard]] bool isValidUtf8(std::string_view input) noexcept;

// Strips CR ('\r'), LF ('\n'), and NUL ('\0') to neutralize SMTP/header injection.
[[nodiscard]] std::string stripCrLf(std::string_view input);

// ASCII lowercase helper (locale-independent).
[[nodiscard]] std::string toLowerAscii(std::string_view input);

struct DomainCanonicalResult {
    bool valid = false;
    std::string ascii_domain;
    bool was_idn = false;
    bool mixed_script_homoglyph = false;
    std::string error;
};

// Canonicalizes a Unicode or ASCII/Punycode domain to lowercase ASCII via libidn2
// and flags mixed-script / whole-script Latin-confusable IDN homoglyphs.
[[nodiscard]] DomainCanonicalResult canonicalizeDomain(std::string_view input);

// Base-2 Shannon entropy in bits per byte. Returns 0.0 for empty input.
[[nodiscard]] double shannonEntropy(std::string_view input) noexcept;

// Cryptographic hashes using OpenSSL non-deprecated EVP APIs.
[[nodiscard]] std::array<uint8_t, 32> sha256Bytes(std::span<const uint8_t> data);
[[nodiscard]] std::string sha256Hex(std::string_view data);
[[nodiscard]] std::string sha1Hex(std::string_view data);
[[nodiscard]] std::string md5Hex(std::string_view data);

// RFC 4648 Base64 & Base64URL helpers.
[[nodiscard]] std::string base64Encode(std::span<const uint8_t> data);
[[nodiscard]] std::string base64UrlEncode(std::span<const uint8_t> data);
[[nodiscard]] std::optional<std::vector<uint8_t>> base64Decode(std::string_view b64);

struct CanaryCheckResult {
    bool is_canary = false;
    std::vector<std::string> reasons;
};

// Composite passive-DNS canary detector across single and concatenated subdomain labels:
//   - len >= 12 && shannonEntropy > 3.3
//   - decimal runs >= 8, hex runs >= 8, or interleaved base32 runs >= 8
//   - UUID / cryptographic hash patterns
//   - raw, stripped, base64, base64url, MD5, SHA1, or SHA256 matches against user_identities
[[nodiscard]] CanaryCheckResult detectCanarySubdomain(
    std::string_view subdomain_prefix,
    const std::vector<std::string>& user_identities = {});

// Convenience wrapper: splits domain_ascii via IPslLookup and checks its subdomain_prefix.
[[nodiscard]] CanaryCheckResult detectCanaryDomain(
    std::string_view domain_ascii,
    const IPslLookup& psl,
    const std::vector<std::string>& user_identities = {});

} // namespace spamsheriff::core
