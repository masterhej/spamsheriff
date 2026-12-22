#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace spamsheriff::stats {

// One observation per saved message. No raw headers, URL paths or message
// bodies leave the worker. The snapshot lives only as long as the dialog.
struct Mail {
    int64_t timestamp = 0;
    std::string recipient;
    std::string delivered_to;
    std::string sender;
    std::string sending_ip;
    std::vector<std::string> linked_hosts;
    bool inferred_recipient = false;
    bool reported = false;
};

struct Snapshot {
    int64_t now = 0;
    std::vector<Mail> messages;
    std::size_t ignored = 0;
    std::size_t bounces = 0;
    std::size_t unreadable = 0;
    bool failed = false;
};

enum class Group { Recipients, Senders, Mailboxes, Domains, SendingIps, Sites, Count };
inline constexpr std::array<std::string_view, static_cast<std::size_t>(Group::Count)> kLabels{
    "Recipients", "Senders", "Mailboxes", "From domains", "Sending IPs", "Linked sites"
};
inline constexpr std::array<int, 4> kPeriods{0, 7, 30, 90};

struct Rank {
    std::string label;
    std::size_t count = 0;
    int64_t last_seen = 0;
};

struct Interval {
    int64_t first_day = 0;
    int64_t last_day = 0;
    std::size_t count = 0;
};

struct Filter {
    Group group = Group::Recipients;
    std::string label;
    [[nodiscard]] bool matches(const Mail& message) const;
};

struct Report {
    Filter filter;
    int days = 0; // Zero means all history, including undated messages.
    int64_t now = 0;
    std::size_t total = 0;
    std::size_t reported = 0;
    std::size_t inferred = 0;
    std::size_t different_mailbox = 0;
    std::size_t no_recipient = 0;
    std::size_t no_sender = 0;
    std::size_t undated = 0;
    std::size_t ignored = 0;
    std::size_t bounces = 0;
    std::size_t unreadable = 0;
    std::array<std::vector<Rank>, kLabels.size()> rankings;
    std::vector<Interval> timeline;
    std::array<std::size_t, 24> hourly{};

    [[nodiscard]] const std::vector<Rank>& rows(Group group) const {
        return rankings[static_cast<std::size_t>(group)];
    }
    [[nodiscard]] std::string period() const;
};

[[nodiscard]] Report summarize(const Snapshot& source, int days, const Filter& filter = {});
[[nodiscard]] std::string date(int64_t timestamp, bool year = true);
[[nodiscard]] std::string percentage(std::size_t value, std::size_t total);

} // namespace spamsheriff::stats
