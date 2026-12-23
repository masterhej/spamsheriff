#pragma once

#include <cstddef>
#include <filesystem>
#include <functional>
#include <istream>
#include <string>
#include <string_view>
#include <vector>

namespace spamsheriff::parser {

inline constexpr std::size_t kMaxRawMessageBytes = 25U * 1024U * 1024U;

struct SplitMessage {
    std::string raw_bytes;
    std::string envelope_from_line;
    std::size_t source_index = 0;
    bool truncated_oversize = false;
};

struct SplitStats {
    std::size_t messages_emitted = 0;
    std::size_t oversized_skipped = 0;
    std::string error;
};

// Strictly validates an RFC 4155 mbox separator line: "^From <addr> <ctime>".
// Never matches ">From " quoted lines or ordinary prose lines starting with "From ".
[[nodiscard]] bool isRfc4155FromLine(std::string_view line) noexcept;

// Streams an RFC 4155 .mbox stream one message at a time without loading the full
// file into RAM and without unescaping ">From " lines prior to DKIM verification.
// Returning false from on_message stops streaming early.
[[nodiscard]] SplitStats streamMbox(
    std::istream& in,
    const std::function<bool(SplitMessage&&)>& on_message,
    std::size_t max_message_bytes = kMaxRawMessageBytes);

// Convenience file-backed wrapper around streamMbox().
[[nodiscard]] SplitStats streamMboxFile(
    const std::filesystem::path& path,
    const std::function<bool(SplitMessage&&)>& on_message,
    std::size_t max_message_bytes = kMaxRawMessageBytes);

// Conservative one-click import check. Ambiguous clipboard text should be reviewed first.
[[nodiscard]] bool looksLikeEmailSource(std::string_view text);

// Splits a pasted text buffer containing either one raw RFC 5322 message,
// an mbox excerpt, explicitly delimited messages, or concatenated raw messages.
[[nodiscard]] std::vector<SplitMessage> splitMultiPaste(
    std::string_view raw_paste,
    std::size_t max_message_bytes = kMaxRawMessageBytes);

} // namespace spamsheriff::parser
