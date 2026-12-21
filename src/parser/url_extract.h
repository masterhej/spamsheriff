#pragma once

#include "core/interfaces.h"
#include "core/types.h"

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace spamsheriff::parser {

inline constexpr std::size_t kMaxExtractedUrls = 1024U;
inline constexpr std::size_t kMaxPercentDecodeRounds = 3U;
inline constexpr std::size_t kMaxHtmlSmugglingDepth = 3U;
inline constexpr std::size_t kMaxHtmlSmugglingBytes = 256U * 1024U;

struct UrlExtractOptions {
    const core::IPslLookup* psl = nullptr;
    const std::vector<std::string>* user_identities = nullptr;
    std::size_t max_urls = kMaxExtractedUrls;
    bool include_benign = false;
};

struct UrlExtractOutput {
    std::vector<core::ExtractedUrl> urls;
    std::vector<std::string> warnings;
    bool has_inline_image = false;
    bool html_smuggling_detected = false;
    bool hit_url_cap = false;
    // Shared by all parts of the same message, including nested documents.
    std::size_t smuggling_bytes_used = 0;
};

// Decodes HTML numeric decimal (&#104;), numeric hex (&#x68;), and common named entities.
[[nodiscard]] std::string decodeHtmlEntities(std::string_view input);

// Strips ASCII control characters (0x00-0x1F, 0x7F) and Unicode zero-width / bidi characters.
[[nodiscard]] std::string stripZeroWidthAndControl(std::string_view input);

// Performs up to max_rounds (default 3) of RFC 3986 percent-decoding, stopping early on stability.
[[nodiscard]] std::string percentDecodeBounded(
    std::string_view input,
    std::size_t max_rounds = kMaxPercentDecodeRounds);

// Normalizes integer (dword), hex, octal, and shorthand IPv4 host literals to dotted-quad.
[[nodiscard]] std::optional<std::string> normalizeObfuscatedIpv4(std::string_view host);

// Normalizes a URL path into a clustering path template (e.g. /verify/{id}/{token}).
[[nodiscard]] std::string buildUrlPathTemplate(std::string_view path);

// Linear-time handwritten HTML/CSS/ICS/SVG/text URL extractor & de-obfuscator.
class UrlExtractor {
public:
    UrlExtractor() = default;

    [[nodiscard]] bool loadDefaultBenignDomains(std::string* error = nullptr);
    [[nodiscard]] bool loadBenignDomainsFromFile(
        const std::filesystem::path& path,
        std::string* error = nullptr);
    void loadBenignDomainsFromString(std::string_view content);

    [[nodiscard]] std::size_t benignDomainCount() const noexcept { return benign_domains_.size(); }

    // True iff host_ascii matches an entry in data/benign_domains.txt (exact or subdomain).
    [[nodiscard]] bool isBenignDomain(std::string_view host_ascii) const;

    // De-obfuscates and normalizes a single raw URL candidate.
    [[nodiscard]] std::optional<core::ExtractedUrl> normalizeUrl(
        std::string_view raw_url,
        std::string_view source_context,
        std::string_view base_url = {},
        const core::IPslLookup* psl = nullptr,
        const std::vector<std::string>& user_identities = {}) const;

    // Linear-time handwritten HTML/CSS tokenizer with <base href>, <meta refresh>,
    // CSS url(), inline image detection, and recursive static data:text/html HTML smuggling.
    void extractFromHtml(
        std::string_view html,
        std::string_view source_context,
        const UrlExtractOptions& opts,
        UrlExtractOutput& out) const;

    // Linear-time scanner for plain-text URLs.
    void extractFromPlainText(
        std::string_view text,
        std::string_view source_context,
        const UrlExtractOptions& opts,
        UrlExtractOutput& out) const;

    // Unfolds RFC 5545 .ics calendar data and extracts URLs from URL/LOCATION/DESCRIPTION/ATTACH.
    void extractFromIcs(
        std::string_view ics_text,
        const UrlExtractOptions& opts,
        UrlExtractOutput& out) const;

    // Extracts links from image/svg+xml (href, xlink:href, CSS url(), script URLs).
    void extractFromSvg(
        std::string_view svg_text,
        const UrlExtractOptions& opts,
        UrlExtractOutput& out) const;

    // Extracts http(s) URIs from RFC 2369 List-Unsubscribe header values.
    void extractFromListUnsubscribe(
        std::string_view header_value,
        const UrlExtractOptions& opts,
        UrlExtractOutput& out) const;

    // Normalizes and appends an explicit raw URI (e.g. from PDF /URI extraction).
    void addRawUri(
        std::string_view raw_uri,
        std::string_view source_context,
        const UrlExtractOptions& opts,
        UrlExtractOutput& out,
        std::string_view base_url = {}) const;

private:
    struct InternalState;

    void extractFromHtmlRecursive(
        std::string_view html,
        std::string_view source_context,
        const UrlExtractOptions& opts,
        std::size_t smuggling_depth,
        InternalState& state,
        UrlExtractOutput& out) const;

    void extractFromCssText(
        std::string_view css,
        std::string_view source_context,
        std::string_view base_url,
        const UrlExtractOptions& opts,
        std::size_t smuggling_depth,
        InternalState& state,
        UrlExtractOutput& out) const;

    void handleCandidateValue(
        std::string_view raw_value,
        std::string_view source_context,
        std::string_view base_url,
        const UrlExtractOptions& opts,
        std::size_t smuggling_depth,
        InternalState& state,
        UrlExtractOutput& out) const;

    std::unordered_set<std::string> benign_domains_;
};

} // namespace spamsheriff::parser
