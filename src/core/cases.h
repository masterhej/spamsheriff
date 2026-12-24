#pragma once

#include "core/types.h"
#include <string>
#include <string_view>
#include <vector>
#include <unordered_map>
#include <optional>

namespace spamsheriff::cases {

enum class Action { Note, Acknowledged, Investigating, EvidenceRequested, Resolved, Closed, Submitted, Reopened };
inline constexpr const char* labels[] = {"Note",     "Acknowledged", "Investigating",  "Needs evidence",
                                         "Resolved", "Closed",       "Form submitted", "Form reopened"};
struct Event {
    int64_t at = 0;
    Action action = Action::Note;
    std::string ticket;
    std::string note;
    std::string reply;
};
struct Record {
    int64_t target = 0, message = 0, arrived = 0, sent = 0;
    std::string provider, address, subject, campaign, ip, delivery, ticket, domains;
    bool archived = false, submitted = false;
    std::vector<std::string> references;
    std::vector<Event> history;
    [[nodiscard]] std::string status() const;
    [[nodiscard]] bool matches(std::string_view query) const;
};
struct Reply {
    int64_t id = 0;
    std::string fingerprint, subject, sender, references, excerpt;
    bool bounce = false;
    [[nodiscard]] std::vector<int64_t> candidates(const std::vector<Record>& records) const;
};
struct Provider {
    std::string name;
    size_t reports = 0, accepted = 0, rejected = 0, forms = 0, acknowledged = 0, resolved = 0, pending = 0,
           open = 0;
    int64_t response_seconds = 0;
    size_t timed = 0;
};
struct Impact {
    std::vector<Provider> providers;
    size_t campaigns = 0, recurring = 0, repeated = 0;
};
[[nodiscard]] Impact summarize(const std::vector<Record>& records, const std::vector<core::RowSummary>& mail,
                               int64_t since = 0);
[[nodiscard]] std::optional<Reply> parseReply(std::string_view raw);
[[nodiscard]] std::string safeText(std::string_view value, size_t limit, bool multiline = false);
[[nodiscard]] std::string timestamp(int64_t at);
} // namespace spamsheriff::cases
