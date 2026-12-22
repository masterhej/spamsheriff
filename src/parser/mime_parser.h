#pragma once

#include "core/interfaces.h"
#include "core/types.h"
#include "parser/esp_rules.h"
#include "parser/pdf_links.h"
#include "parser/url_extract.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace spamsheriff::parser {

struct ParseLimits {
    std::size_t max_raw_bytes = 25U * 1024U * 1024U;        // 25 MiB raw cap
    std::size_t max_header_block_bytes = 256U * 1024U;      // 256 KiB header block cap
    std::size_t max_header_count = 1000U;                   // 1,000 headers cap
    std::size_t max_received_count = 100U;                  // 100 Received headers cap
    uint32_t max_mime_depth = 16U;                          // MIME recursion depth 16
    std::size_t max_mime_parts = 256U;                      // 256 MIME parts cap
    std::size_t max_decoded_bytes = 16U * 1024U * 1024U;    // 16 MiB total decoded cap
    std::size_t max_expansion_ratio = 20U;                  // 20:1 decoded expansion ratio cap
    std::size_t max_urls = kMaxExtractedUrls;               // 1,024 extracted URLs cap
    PdfLimits pdf_limits{};
};

struct ParseOptions {
    ParseLimits limits{};
    const core::IPslLookup* psl = nullptr;
    const UrlExtractor* url_extractor = nullptr;
    const EspRuleEngine* esp_engine = nullptr;
    std::vector<std::string> user_identities;
    bool extract_urls = true;
    bool extract_pdf_links = true;
    bool run_esp_saas_rules = true;
    bool compute_hashes = true;
    bool include_benign_urls = false;
};

// Decodes RFC 2047 encoded-words (=?charset?Q?...?= and =?charset?B?...?=) to valid UTF-8.
[[nodiscard]] std::string decodeRfc2047(std::string_view input);

// Decodes RFC 2045 quoted-printable transfer encoding (bounded by max_output_bytes).
[[nodiscard]] std::vector<uint8_t> decodeQuotedPrintable(
    std::string_view input,
    std::size_t max_output_bytes = 16U * 1024U * 1024U,
    bool* truncated = nullptr);

// Converts UTF-8, US-ASCII, ISO-8859-1 / Latin-1, or Windows-1252 / CP1252 bytes to valid UTF-8.
[[nodiscard]] std::string decodeCharsetToUtf8(
    std::span<const uint8_t> bytes,
    std::string_view charset);

// Parses an RFC 5322 Date header value into UTC Unix epoch seconds.
[[nodiscard]] std::optional<int64_t> parseRfc5322Date(std::string_view date_str);

// Attribution for display only. Never use a visible To or From as routing proof.
struct Mailboxes {
    std::string recipient;
    std::string delivered_to;
    std::string sender;
    bool inferred_recipient = false;
};
[[nodiscard]] Mailboxes statisticsMailboxes(
    const core::ParsedMessage& message, const std::vector<std::string>& identities = {});

// Zero-copy ByteSpan RFC 5322 + recursive MIME/HTML/ICS/SVG/PDF parser
// using a per-message std::pmr::monotonic_buffer_resource arena.
class MimeParser {
public:
    MimeParser() = default;

    [[nodiscard]] core::ParsedMessage parse(
        std::string_view raw_bytes,
        const ParseOptions& options = {}) const;
};

} // namespace spamsheriff::parser
