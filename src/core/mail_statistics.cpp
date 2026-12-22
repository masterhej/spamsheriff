#include "core/mail_statistics.h"

#include <algorithm>
#include <chrono>
#include <unordered_map>
#include <unordered_set>

namespace spamsheriff::stats {
namespace {
constexpr int64_t kDay = 86400;
}

std::string date(int64_t timestamp, bool year) {
    using namespace std::chrono;
    if (timestamp < 0) return "Unknown";
    const year_month_day d{floor<days>(sys_seconds{seconds{timestamp}})};
    static constexpr const char* months_short[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                                  "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    auto label = std::to_string(unsigned(d.day())) + " " + months_short[unsigned(d.month()) - 1];
    if (year) label += " " + std::to_string(int(d.year()));
    return label;
}

std::string Report::period() const {
    if (timeline.empty()) return days ? "Last " + std::to_string(days) + " days" : "All time";
    const auto start = timeline.front().first_day;
    const auto end = timeline.back().last_day;
    return start == end ? date(start) : date(start) + " - " + date(end);
}

std::string percentage(std::size_t value, std::size_t total) {
    if (!total || !value) return "0%";
    const auto tenth = (1000ULL * value + total / 2) / total;
    if (!tenth) return "<0.1%";
    return std::to_string(tenth / 10) + (tenth % 10 ? "." + std::to_string(tenth % 10) : "") + "%";
}

bool Filter::matches(const Mail& message) const {
    if (label.empty()) return true;
    switch (group) {
        case Group::Recipients: return message.recipient == label;
        case Group::Senders: return message.sender == label;
        case Group::Mailboxes: return message.delivered_to == label;
        case Group::Domains: {
            const auto at = message.sender.rfind('@');
            return at != std::string::npos && std::string_view(message.sender).substr(at + 1) == label;
        }
        case Group::SendingIps: return message.sending_ip == label;
        case Group::Sites: return std::ranges::find(message.linked_hosts, label) != message.linked_hosts.end();
        case Group::Count: break;
    }
    return false;
}

Report summarize(const Snapshot& source, int days, const Filter& filter) {
    Report out;
    out.filter = filter;
    out.days = std::max(days, 0);
    out.now = source.now;
    out.ignored = source.ignored;
    out.bounces = source.bounces;
    out.unreadable = source.unreadable;
    std::array<std::unordered_map<std::string, std::size_t>, kLabels.size()> indices;
    auto add = [&](Group group, const std::string& key, int64_t when) {
        if (key.empty()) return;
        const auto i = static_cast<std::size_t>(group);
        auto& ranks = out.rankings[i];
        auto [pos, inserted] = indices[i].try_emplace(key, ranks.size());
        if (inserted) ranks.push_back({key});
        auto& rank = ranks[pos->second];
        ++rank.count;
        rank.last_seen = std::max(rank.last_seen, when);
    };

    const auto today = source.now / kDay * kDay;
    const auto lower = out.days ? today - (out.days - 1LL) * kDay : 0LL;
    int64_t start = out.days ? lower : today;
    int64_t end = out.days ? today : -1;
    std::unordered_map<int64_t, std::size_t> daily;
    for (const auto& msg : source.messages) {
        // Some imports only carry a sender-provided Date. Do not expand the
        // calendar to a future date or manufacture a timestamp when missing.
        const int64_t when = msg.timestamp > 0 && msg.timestamp < today + kDay ? msg.timestamp : 0;
        if (out.days && (!when || when < lower)) continue;
        if (!filter.matches(msg)) continue;
        ++out.total;
        if (msg.reported) ++out.reported;
        if (msg.recipient.empty()) ++out.no_recipient;
        else if (msg.inferred_recipient) ++out.inferred;
        if (msg.sender.empty()) ++out.no_sender;
        if (!msg.delivered_to.empty() && msg.delivered_to != msg.recipient) ++out.different_mailbox;
        add(Group::Recipients, msg.recipient, when);
        add(Group::Mailboxes, msg.delivered_to, when);
        add(Group::Senders, msg.sender, when);
        const auto at = msg.sender.rfind('@');
        if (at != std::string::npos) add(Group::Domains, msg.sender.substr(at + 1), when);
        add(Group::SendingIps, msg.sending_ip, when);
        std::unordered_set<std::string_view> seen;
        for (const auto& host : msg.linked_hosts) {
            if (seen.insert(host).second) add(Group::Sites, host, when);
        }
        if (when) {
            const auto day = when / kDay * kDay;
            ++daily[day];
            ++out.hourly[static_cast<std::size_t>((when - day) / 3600)];
            start = std::min(start, day);
            end = std::max(end, day);
        } else {
            ++out.undated;
        }
    }
    for (auto& ranks : out.rankings) {
        std::ranges::sort(ranks, [](const Rank& a, const Rank& b) {
            return a.count != b.count ? a.count > b.count : a.label < b.label;
        });
    }
    if (!daily.empty()) {
        // Keep zero-volume intervals and bound the number of plotted columns.
        const auto interval = ((end - start) / kDay / 31 + 1) * kDay;
        for (auto day = start; day <= end; day += interval) {
            out.timeline.push_back({day, std::min(end, day + interval - kDay), 0});
        }
        for (const auto& [day, count] : daily) {
            out.timeline[static_cast<std::size_t>((day - start) / interval)].count += count;
        }
    }
    return out;
}

} // namespace spamsheriff::stats
