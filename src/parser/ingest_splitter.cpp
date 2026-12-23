#include "parser/ingest_splitter.h"

#include "core/sanitize.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace spamsheriff::parser {

namespace {

bool isAsciiDigit(char c) noexcept {
    return c >= '0' && c <= '9';
}

bool isWeekday(std::string_view tok) noexcept {
    static constexpr std::array<std::string_view, 7> kDays = {
        "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun",
    };
    for (const auto d : kDays) {
        if (tok == d) {
            return true;
        }
    }
    return false;
}

bool isMonth(std::string_view tok) noexcept {
    static constexpr std::array<std::string_view, 12> kMonths = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    };
    for (const auto m : kMonths) {
        if (tok == m) {
            return true;
        }
    }
    return false;
}

bool parseTwoDigits(std::string_view s, int& out) noexcept {
    if (s.size() != 2U || !isAsciiDigit(s[0]) || !isAsciiDigit(s[1])) {
        return false;
    }
    out = (s[0] - '0') * 10 + (s[1] - '0');
    return true;
}

bool isValidTimeHms(std::string_view tok) noexcept {
    if (tok.size() != 8U || tok[2] != ':' || tok[5] != ':') {
        return false;
    }
    int hh = 0;
    int mm = 0;
    int ss = 0;
    if (!parseTwoDigits(tok.substr(0, 2), hh) ||
        !parseTwoDigits(tok.substr(3, 2), mm) ||
        !parseTwoDigits(tok.substr(6, 2), ss)) {
        return false;
    }
    return hh >= 0 && hh <= 23 && mm >= 0 && mm <= 59 && ss >= 0 && ss <= 60;
}

bool isValidYear(std::string_view tok) noexcept {
    if (tok.size() != 4U) {
        return false;
    }
    int y = 0;
    const auto res = std::from_chars(tok.data(), tok.data() + tok.size(), y);
    return res.ec == std::errc{} && res.ptr == tok.data() + tok.size() && y >= 1970 && y <= 2999;
}

bool isOptionalTimezoneToken(std::string_view tok) noexcept {
    if (tok.empty() || tok.size() > 6U) {
        return false;
    }
    if ((tok[0] == '+' || tok[0] == '-') && tok.size() == 5U) {
        for (std::size_t i = 1; i < 5U; ++i) {
            if (!isAsciiDigit(tok[i])) {
                return false;
            }
        }
        return true;
    }
    for (char c : tok) {
        if (c < 'A' || c > 'Z') {
            return false;
        }
    }
    return tok.size() >= 2U && tok.size() <= 5U;
}

std::string_view stripTrailingLineEnding(std::string_view line) noexcept {
    if (!line.empty() && line.back() == '\n') {
        line.remove_suffix(1);
    }
    if (!line.empty() && line.back() == '\r') {
        line.remove_suffix(1);
    }
    return line;
}

// Removes a single RFC 4155 trailing blank separator line (one extra \r\n or \n)
// immediately before the next "From " envelope separator without touching message content.
void trimSingleMboxTrailingBlankLine(std::string& buf) noexcept {
    if (buf.size() >= 4U &&
        buf[buf.size() - 4U] == '\r' && buf[buf.size() - 3U] == '\n' &&
        buf[buf.size() - 2U] == '\r' && buf[buf.size() - 1U] == '\n') {
        buf.resize(buf.size() - 2U);
    } else if (buf.size() >= 2U &&
               buf[buf.size() - 2U] == '\n' && buf[buf.size() - 1U] == '\n') {
        buf.resize(buf.size() - 1U);
    } else if (buf.size() >= 3U &&
               buf[buf.size() - 3U] == '\n' &&
               buf[buf.size() - 2U] == '\r' && buf[buf.size() - 1U] == '\n') {
        buf.resize(buf.size() - 2U);
    }
}

struct LineSlice {
    std::size_t offset = 0;
    std::size_t closing_line = 0; // next closing delimiter for a boundary declaration
    std::string_view text;  // excludes trailing \r\n or \n
};

std::vector<LineSlice> splitLineSlices(std::string_view data) {
    std::vector<LineSlice> lines;
    std::size_t pos = 0;
    while (pos < data.size()) {
        const std::size_t nl = data.find('\n', pos);
        const std::size_t end = (nl == std::string_view::npos) ? data.size() : (nl + 1U);
        const std::string_view full = data.substr(pos, end - pos);
        lines.push_back(LineSlice{
            pos,
            0,
            stripTrailingLineEnding(full),
        });
        pos = end;
    }
    return lines;
}

bool parseHeaderName(std::string_view line, std::string& name_lower_out) {
    const std::size_t colon = line.find(':');
    if (colon == std::string_view::npos || colon == 0U || colon > 76U) {
        return false;
    }
    for (std::size_t i = 0; i < colon; ++i) {
        const unsigned char ch = static_cast<unsigned char>(line[i]);
        if (ch < 33U || ch > 126U || ch == ':') {
            return false;
        }
    }
    name_lower_out = core::toLowerAscii(line.substr(0, colon));
    return true;
}

bool isStrongMessageStartHeader(std::string_view name_lower) noexcept {
    return name_lower == "return-path" ||
           name_lower == "delivered-to" ||
           name_lower == "x-original-to" ||
           name_lower == "received";
}

bool isCommonTopLevelHeader(std::string_view name_lower) noexcept {
    return name_lower == "from" ||
           name_lower == "to" ||
           name_lower == "subject" ||
           name_lower == "date" ||
           name_lower == "message-id" ||
           name_lower == "received" ||
           name_lower == "return-path" ||
           name_lower == "delivered-to" ||
           name_lower == "mime-version" ||
           name_lower == "dkim-signature" ||
           name_lower == "authentication-results";
}

bool isExplicitPasteDelimiterLine(std::string_view line) noexcept {
    if (line.empty()) {
        return false;
    }
    if (line == "\f") {
        return true;
    }
    // Check lines like "==========", "----------", "--- NEXT MESSAGE ---"
    std::size_t eq_count = 0;
    std::size_t dash_count = 0;
    bool only_eq_space = true;
    bool only_dash_space = true;
    for (char c : line) {
        if (c == '=') {
            ++eq_count;
            only_dash_space = false;
        } else if (c == '-') {
            ++dash_count;
            only_eq_space = false;
        } else if (c != ' ' && c != '\t') {
            only_eq_space = false;
            only_dash_space = false;
        }
    }
    if ((only_eq_space && eq_count >= 5U) || (only_dash_space && dash_count >= 5U)) {
        return true;
    }
    if (line.size() >= 10U && line.substr(0, 3) == "---" &&
        line.substr(line.size() - 3U) == "---") {
        const std::string lower = core::toLowerAscii(line);
        if (lower.find("message") != std::string::npos ||
            lower.find("email") != std::string::npos ||
            lower.find("next") != std::string::npos) {
            return true;
        }
    }
    return false;
}

// Verifies that lines starting at idx form a plausible top-level RFC 5322 header block.
bool looksLikeRfc5322HeaderBlock(
    const std::vector<LineSlice>& lines,
    std::size_t start_idx,
    bool require_strong_first) {
    if (start_idx >= lines.size()) {
        return false;
    }
    std::string first_name;
    if (!parseHeaderName(lines[start_idx].text, first_name)) {
        return false;
    }
    if (require_strong_first && !isStrongMessageStartHeader(first_name)) {
        return false;
    }
    if (!require_strong_first && !isCommonTopLevelHeader(first_name)) {
        return false;
    }

    std::size_t common_count = isCommonTopLevelHeader(first_name) ? 1U : 0U;
    bool saw_from_or_date_or_subj =
        (first_name == "from" || first_name == "date" || first_name == "subject");

    const std::size_t max_scan = std::min(lines.size(), start_idx + 40U);
    for (std::size_t i = start_idx + 1U; i < max_scan; ++i) {
        const std::string_view txt = lines[i].text;
        if (txt.empty()) {
            break;
        }
        if (txt[0] == ' ' || txt[0] == '\t') {
            continue; // folded header continuation
        }
        std::string hname;
        if (!parseHeaderName(txt, hname)) {
            return false; // malformed non-header line before header-body separator
        }
        if (isCommonTopLevelHeader(hname)) {
            ++common_count;
        }
        if (hname == "from" || hname == "date" || hname == "subject" || hname == "message-id") {
            saw_from_or_date_or_subj = true;
        }
    }

    return common_count >= 2U && saw_from_or_date_or_subj;
}

std::string_view boundaryName(std::string_view line, std::string_view lower) noexcept {
    const auto pos = lower.find("boundary=");
    if (pos == std::string_view::npos) {
        return {};
    }
    auto value = line.substr(pos + 9U);
    if (value.starts_with('"')) {
        value.remove_prefix(1);
        const auto end = value.find('"');
        return end == std::string_view::npos ? std::string_view{} : value.substr(0, end);
    }
    return value.substr(0, value.find_first_of("; \t"));
}

std::string_view delimiterName(std::string_view line) noexcept {
    if (!line.starts_with("--")) {
        return {};
    }
    line.remove_prefix(2);
    while (!line.empty() && (line.back() == ' ' || line.back() == '\t')) {
        line.remove_suffix(1);
    }
    return line;
}

// A compressed byte trie keeps lookup linear in the name length even for
// hostile keys. Siblings have distinct first bytes, and labels borrow the paste.
class BoundaryIndex {
public:
    struct Entry {
        std::size_t next_close = 0;
        std::size_t message = 0;
    };

    Entry& operator[](std::string_view name) {
        std::size_t parent = 0;
        while (!name.empty()) {
            auto child = nodes_[parent].first_child;
            while (child && nodes_[child].label.front() != name.front()) {
                child = nodes_[child].sibling;
            }
            if (!child) {
                const auto sibling = nodes_[parent].first_child;
                nodes_[parent].first_child = nodes_.size();
                nodes_.push_back({name, 0, sibling, {}});
                return nodes_.back().entry;
            }
            const auto label = nodes_[child].label;
            std::size_t common = 1;
            while (common < name.size() && common < label.size() && name[common] == label[common]) {
                ++common;
            }
            if (common < label.size()) {
                // Split this edge, keeping its old value and children on the suffix.
                const auto old = nodes_[child];
                nodes_[child] = {label.substr(0, common), nodes_.size(), old.sibling, {}};
                nodes_.push_back({label.substr(common), old.first_child, 0, old.entry});
            }
            name.remove_prefix(common);
            parent = child;
        }
        return nodes_[parent].entry;
    }

private:
    struct Node {
        std::string_view label;
        std::size_t first_child;
        std::size_t sibling;
        Entry entry;
    };
    std::vector<Node> nodes_{1};
};

} // namespace

bool isRfc4155FromLine(std::string_view line) noexcept {
    line = stripTrailingLineEnding(line);
    // Must start strictly at column 0 with "From " (never ">From ")
    if (line.size() < 29U || line.substr(0, 5) != "From ") {
        return false;
    }

    std::size_t pos = 5U;
    // A separator has a single space after "From", followed by the address.
    if (pos >= line.size() || line[pos] == ' ' || line[pos] == '\t') {
        return false;
    }

    if (line.find_first_of("\t\r\n") != std::string_view::npos) {
        return false;
    }
    // Parse <addr> (non-whitespace printable ASCII)
    const std::size_t addr_start = pos;
    while (pos < line.size() && line[pos] != ' ' && line[pos] != '\t') {
        const unsigned char ch = static_cast<unsigned char>(line[pos]);
        if (ch < 0x21U || ch > 0x7EU) {
            return false;
        }
        ++pos;
    }
    if (pos == addr_start || pos >= line.size()) {
        return false;
    }

    auto nextToken = [&](std::string_view& tok) -> bool {
        while (pos < line.size() && line[pos] == ' ') {
            ++pos;
        }
        if (pos >= line.size()) {
            return false;
        }
        const std::size_t start = pos;
        while (pos < line.size() && line[pos] != ' ' && line[pos] != '\t') {
            ++pos;
        }
        tok = line.substr(start, pos - start);
        return !tok.empty();
    };

    std::string_view dow;
    std::string_view mon;
    std::string_view day_str;
    std::string_view hms;
    std::string_view tok5;
    if (!nextToken(dow) || !isWeekday(dow)) {
        return false;
    }
    if (!nextToken(mon) || !isMonth(mon)) {
        return false;
    }
    if (!nextToken(day_str) || day_str.empty() || day_str.size() > 2U) {
        return false;
    }
    int day = 0;
    const auto day_res = std::from_chars(day_str.data(), day_str.data() + day_str.size(), day);
    if (day_res.ec != std::errc{} || day_res.ptr != day_str.data() + day_str.size() ||
        day < 1 || day > 31) {
        return false;
    }
    if (!nextToken(hms) || !isValidTimeHms(hms)) {
        return false;
    }
    if (!nextToken(tok5)) {
        return false;
    }

    // Accept either "<year> [tz]" or "<tz> <year>"
    if (isValidYear(tok5)) {
        std::string_view trailing;
        if (nextToken(trailing)) {
            if (!isOptionalTimezoneToken(trailing)) {
                return false;
            }
            std::string_view extra;
            if (nextToken(extra)) {
                return false;
            }
        }
        return true;
    }

    if (isOptionalTimezoneToken(tok5)) {
        std::string_view year_tok;
        if (!nextToken(year_tok) || !isValidYear(year_tok)) {
            return false;
        }
        std::string_view extra;
        if (nextToken(extra)) {
            return false;
        }
        return true;
    }

    return false;
}

SplitStats streamMbox(
    std::istream& in,
    const std::function<bool(SplitMessage&&)>& on_message,
    std::size_t max_message_bytes) {
    SplitStats stats;
    if (!on_message) {
        stats.error = "null message callback";
        return stats;
    }
    if (max_message_bytes == 0U || max_message_bytes > kMaxRawMessageBytes) {
        max_message_bytes = kMaxRawMessageBytes;
    }

    constexpr std::size_t kReadChunkSize = 64U * 1024U;
    std::vector<char> io_buf(kReadChunkSize);

    bool in_message = false;
    bool current_oversize = false;
    std::string current_envelope;
    std::string current_raw;
    std::size_t next_index = 0;

    // Bounded line accumulator used strictly to inspect line starts for RFC 4155 "From "
    // without risking unbounded RAM on hostile multi-megabyte lines lacking '\n'.
    constexpr std::size_t kLineInspectCap = 1024U;
    std::string line_prefix;
    bool at_line_start = true;
    bool line_prefix_overflowed = false;
    bool stopped = false;

    auto flushCurrent = [&](bool preceded_by_next_from) -> bool {
        if (!in_message) {
            return true;
        }
        bool keep_going = true;
        if (current_oversize) {
            ++stats.oversized_skipped;
            SplitMessage msg;
            msg.envelope_from_line = std::move(current_envelope);
            msg.source_index = next_index++;
            msg.truncated_oversize = true;
            keep_going = on_message(std::move(msg));
        } else if (!current_raw.empty()) {
            if (preceded_by_next_from) {
                trimSingleMboxTrailingBlankLine(current_raw);
            }
            SplitMessage msg;
            msg.raw_bytes = std::move(current_raw);
            msg.envelope_from_line = std::move(current_envelope);
            msg.source_index = next_index++;
            msg.truncated_oversize = false;
            ++stats.messages_emitted;
            keep_going = on_message(std::move(msg));
        }
        current_raw.clear();
        current_raw.shrink_to_fit();
        current_envelope.clear();
        current_oversize = false;
        in_message = false;
        return keep_going;
    };

    auto appendBytesToCurrent = [&](std::string_view bytes) {
        if (!in_message) {
            // Raw .eml passed into streamMbox without a leading "From " line
            in_message = true;
            current_envelope.clear();
            current_oversize = false;
        }
        if (current_oversize) {
            return;
        }
        if (current_raw.size() + bytes.size() > max_message_bytes) {
            current_oversize = true;
            current_raw.clear();
            current_raw.shrink_to_fit();
            return;
        }
        current_raw.append(bytes.data(), bytes.size());
    };

    while (!stopped && in.good()) {
        in.read(io_buf.data(), static_cast<std::streamsize>(io_buf.size()));
        const std::streamsize got = in.gcount();
        if (got <= 0) {
            break;
        }
        const std::string_view chunk(io_buf.data(), static_cast<std::size_t>(got));
        std::size_t pos = 0;

        while (!stopped && pos < chunk.size()) {
            const std::size_t nl = chunk.find('\n', pos);
            const bool has_nl = (nl != std::string_view::npos);
            const std::size_t seg_end = has_nl ? (nl + 1U) : chunk.size();
            const std::string_view seg = chunk.substr(pos, seg_end - pos);

            if (at_line_start && !line_prefix_overflowed) {
                if (line_prefix.size() + seg.size() <= kLineInspectCap) {
                    line_prefix.append(seg.data(), seg.size());
                    if (has_nl) {
                        if (isRfc4155FromLine(line_prefix)) {
                            if (!flushCurrent(true)) {
                                stopped = true;
                                break;
                            }
                            in_message = true;
                            current_oversize = false;
                            current_envelope = std::string(stripTrailingLineEnding(line_prefix));
                        } else {
                            // Never unescape ">From " — preserve verbatim bytes for DKIM!
                            appendBytesToCurrent(line_prefix);
                        }
                        line_prefix.clear();
                        at_line_start = true;
                        line_prefix_overflowed = false;
                    }
                    // else: still accumulating line prefix across chunk boundary
                } else {
                    // Line exceeds kLineInspectCap so it cannot be an RFC 4155 From line
                    if (!line_prefix.empty()) {
                        appendBytesToCurrent(line_prefix);
                        line_prefix.clear();
                    }
                    appendBytesToCurrent(seg);
                    if (has_nl) {
                        at_line_start = true;
                        line_prefix_overflowed = false;
                    } else {
                        at_line_start = false;
                        line_prefix_overflowed = true;
                    }
                }
            } else {
                appendBytesToCurrent(seg);
                if (has_nl) {
                    at_line_start = true;
                    line_prefix_overflowed = false;
                }
            }

            pos = seg_end;
        }
    }

    if (!stopped && !line_prefix.empty()) {
        if (!isRfc4155FromLine(line_prefix)) {
            appendBytesToCurrent(line_prefix);
        }
        line_prefix.clear();
    }

    if (!stopped) {
        (void)flushCurrent(false);
    }

    return stats;
}

SplitStats streamMboxFile(
    const std::filesystem::path& path,
    const std::function<bool(SplitMessage&&)>& on_message,
    std::size_t max_message_bytes) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs.is_open()) {
        SplitStats stats;
        stats.error = "failed to open mbox file";
        return stats;
    }
    return streamMbox(ifs, on_message, max_message_bytes);
}

bool looksLikeEmailSource(std::string_view text) {
    bool known = false;
    std::size_t headers = 0;
    // Check just the leading headers, never search the message body for matches.
    for (const auto& line : splitLineSlices(text.substr(0, 16384))) {
        if (!headers && (line.text.empty() || isRfc4155FromLine(line.text) ||
                         isExplicitPasteDelimiterLine(line.text))) continue;
        if (line.text.empty()) break;
        if (headers && (line.text.front() == ' ' || line.text.front() == '\t')) continue;
        std::string name;
        if (!parseHeaderName(line.text, name)) break;
        known |= isCommonTopLevelHeader(name) || isStrongMessageStartHeader(name);
        if (++headers >= 2 && known) return true;
    }
    return false;
}

std::vector<SplitMessage> splitMultiPaste(
    std::string_view raw_paste,
    std::size_t max_message_bytes) {
    std::vector<SplitMessage> out;
    if (raw_paste.empty()) {
        return out;
    }
    if (max_message_bytes == 0U || max_message_bytes > kMaxRawMessageBytes) {
        max_message_bytes = kMaxRawMessageBytes;
    }

    auto lines = splitLineSlices(raw_paste);
    if (lines.empty()) {
        return out;
    }

    // 1. Check whether the paste uses RFC 4155 "From " separators anywhere at line start.
    bool has_rfc4155 = false;
    for (const auto& ln : lines) {
        if (isRfc4155FromLine(ln.text)) {
            has_rfc4155 = true;
            break;
        }
    }
    if (has_rfc4155) {
        std::istringstream iss{std::string(raw_paste)};
        (void)streamMbox(
            iss,
            [&](SplitMessage&& msg) {
                out.push_back(std::move(msg));
                return true;
            },
            max_message_bytes);
        return out;
    }

    // 2. Scan for explicit separator lines or concatenated top-level RFC 5322 header blocks
    //    while tracking MIME boundaries so embedded message/rfc822 parts are NOT split.
    std::vector<std::pair<std::size_t, std::size_t>> ranges; // [byte_start, byte_end)
    std::size_t cur_start_line = 0;
    while (cur_start_line < lines.size() &&
           (lines[cur_start_line].text.empty() ||
            isExplicitPasteDelimiterLine(lines[cur_start_line].text))) {
        ++cur_start_line;
    }
    if (cur_start_line >= lines.size()) {
        return out;
    }

    std::size_t msg_byte_start = lines[cur_start_line].offset;
    bool in_header_section = true;
    bool prev_was_blank = false;
    bool saw_rfc822_part_header = false;
    // In reverse order each declaration sees its nearest close, even if
    // successive messages reuse a name. Zero means no later close.
    BoundaryIndex boundaries;
    for (std::size_t i = lines.size(); i-- > cur_start_line;) {
        const auto txt = lines[i].text;
        const auto delim = delimiterName(txt);
        if (delim.size() > 2U && delim.ends_with("--")) {
            boundaries[delim.substr(0, delim.size() - 2U)].next_close = i;
        } else if (txt.find('=') != std::string_view::npos) {
            const auto name = boundaryName(txt, core::toLowerAscii(txt));
            if (!name.empty()) {
                lines[i].closing_line = boundaries[name].next_close;
            }
        }
    }

    std::size_t multipart_end = 0;
    auto activate = [&](std::size_t i, std::string_view lower) {
        const auto name = boundaryName(lines[i].text, lower);
        if (!name.empty()) {
            boundaries[name].message = ranges.size() + 1U;
            multipart_end = std::max(multipart_end, lines[i].closing_line);
        }
    };

    auto emitRange = [&](std::size_t end_byte) {
        while (end_byte > msg_byte_start &&
               (raw_paste[end_byte - 1U] == '\n' || raw_paste[end_byte - 1U] == '\r')) {
            // Preserve a single trailing CRLF/LF on the message
            if (end_byte >= msg_byte_start + 2U &&
                raw_paste[end_byte - 2U] == '\r' && raw_paste[end_byte - 1U] == '\n') {
                if (end_byte >= msg_byte_start + 4U &&
                    raw_paste[end_byte - 4U] == '\r' && raw_paste[end_byte - 3U] == '\n') {
                    end_byte -= 2U;
                    continue;
                }
                break;
            }
            if (end_byte >= msg_byte_start + 2U &&
                raw_paste[end_byte - 2U] == '\n' && raw_paste[end_byte - 1U] == '\n') {
                --end_byte;
                continue;
            }
            break;
        }
        if (end_byte > msg_byte_start) {
            ranges.emplace_back(msg_byte_start, end_byte);
        }
    };

    bool in_part_header = false;
    for (std::size_t i = cur_start_line; i < lines.size(); ++i) {
        const std::string_view txt = lines[i].text;

        if (in_header_section) {
            if (txt.empty()) {
                in_header_section = false;
                prev_was_blank = true;
            } else {
                activate(i, core::toLowerAscii(txt));
            }
            continue;
        }

        // Track embedded MIME part boundaries and message/rfc822 parts
        const auto delim = delimiterName(txt);
        const auto message = ranges.size() + 1U;
        if (!delim.empty()) {
            const bool is_close = delim.size() > 2U && delim.ends_with("--");
            const std::string_view base = is_close ? delim.substr(0, delim.size() - 2U) : delim;
            if (boundaries[base].message == message) {
                saw_rfc822_part_header = false;
                in_part_header = !is_close;
                prev_was_blank = false;
                continue;
            }
        }
        if (in_part_header) {
            if (txt.empty()) {
                in_part_header = false;
                prev_was_blank = true;
                continue;
            }
            const std::string lower = core::toLowerAscii(txt);
            if (lower.find("content-type:") != std::string::npos &&
                lower.find("message/rfc822") != std::string::npos) {
                saw_rfc822_part_header = true;
            }
            activate(i, lower);
            prev_was_blank = false;
            continue;
        }

        // Case A: Explicit separator line outside an active MIME multipart region
        if (i > multipart_end && isExplicitPasteDelimiterLine(txt)) {
            std::size_t next_idx = i + 1U;
            while (next_idx < lines.size() && lines[next_idx].text.empty()) {
                ++next_idx;
            }
            if (next_idx < lines.size() &&
                looksLikeRfc5322HeaderBlock(lines, next_idx, false)) {
                emitRange(lines[i].offset);
                msg_byte_start = lines[next_idx].offset;
                in_header_section = true;
                in_part_header = false;
                prev_was_blank = false;
                saw_rfc822_part_header = false;
                multipart_end = 0;
                i = next_idx - 1U;
                continue;
            }
        }

        // Case B: Blank line followed by a strong top-level header block outside embedded rfc822
        if (prev_was_blank && !txt.empty() && !saw_rfc822_part_header &&
            i > multipart_end && looksLikeRfc5322HeaderBlock(lines, i, true)) {
            emitRange(lines[i].offset);
            msg_byte_start = lines[i].offset;
            in_header_section = true;
            in_part_header = false;
            prev_was_blank = false;
            saw_rfc822_part_header = false;
            multipart_end = 0;
            activate(i, core::toLowerAscii(txt));
            continue;
        }

        prev_was_blank = txt.empty();
    }

    emitRange(raw_paste.size());

    // If only a single message was found, return the exact unmodified bytes (preserving DKIM)
    if (ranges.size() == 1U && ranges[0].first == 0U && ranges[0].second == raw_paste.size()) {
        SplitMessage msg;
        msg.source_index = 0;
        if (raw_paste.size() > max_message_bytes) {
            msg.truncated_oversize = true;
        } else {
            msg.raw_bytes = std::string(raw_paste);
        }
        out.push_back(std::move(msg));
        return out;
    }

    out.reserve(ranges.size());
    for (std::size_t idx = 0; idx < ranges.size(); ++idx) {
        const auto [start, end] = ranges[idx];
        const std::size_t len = end - start;
        SplitMessage msg;
        msg.source_index = idx;
        if (len > max_message_bytes) {
            msg.truncated_oversize = true;
        } else {
            msg.raw_bytes = std::string(raw_paste.substr(start, len));
        }
        out.push_back(std::move(msg));
    }

    return out;
}

} // namespace spamsheriff::parser
