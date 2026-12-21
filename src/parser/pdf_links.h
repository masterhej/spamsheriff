#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace spamsheriff::parser {

struct PdfLimits {
    // Strictly reject total inflated size >= 1 MiB
    std::size_t max_inflated_bytes = 1024U * 1024U;
    // Strictly reject compression ratio > 100:1
    std::size_t max_compression_ratio = 100U;
    std::size_t max_streams = 512U;
    std::size_t max_links = 1024U;
};

struct PdfExtractResult {
    std::vector<std::string> raw_uris;
    std::vector<std::string> warnings;
    bool bomb_detected = false;
    std::size_t total_inflated_bytes = 0;
    std::size_t streams_decompressed = 0;
};

// Extracts /URI (...), /URI <hex>, and bounded zlib FlateDecode (including /ObjStm)
// links from raw PDF bytes while enforcing 1 MiB inflated and 100:1 bomb ceilings.
[[nodiscard]] PdfExtractResult extractPdfLinks(
    std::span<const uint8_t> pdf_bytes,
    const PdfLimits& limits = {});

} // namespace spamsheriff::parser
