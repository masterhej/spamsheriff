#include "ui/statistics_graphics.h"

#include <algorithm>
#include <cmath>

namespace spamsheriff::ui::statistics {

Color seriesColor(std::size_t index, Color surface) {
    static constexpr std::array<Color, stats::kLabels.size()> dark{{
        {72, 213, 191}, {168, 152, 255}, {255, 172, 112}, {99, 183, 255}, {244, 140, 184}, {142, 212, 103}}};
    static constexpr std::array<Color, stats::kLabels.size()> light{{
        {0, 129, 116}, {107, 77, 207}, {184, 82, 15}, {28, 103, 188}, {177, 56, 105}, {80, 122, 25}}};
    return (nuski::relativeLuminance(surface) < 0.27 ? dark : light).at(index);
}

std::string groupHint(stats::Group group, const stats::Report& report) {
    using enum stats::Group;
    switch (group) {
        case Recipients:
            return "Original or envelope address, then Delivered-To. " + std::to_string(report.inferred) +
                " inferred from To, " + std::to_string(report.no_recipient) + " unknown.";
        case Mailboxes:
            return "Final Delivered-To addresses. " + std::to_string(report.different_mailbox) +
                (report.different_mailbox == 1 ? " message had" : " messages had") + " a different recipient.";
        case Senders:
            return "From addresses may be forged. " + std::to_string(report.no_sender) + " unknown or ambiguous.";
        case Domains: return "Domains in the From header. Sender identity may be forged.";
        case SendingIps: return "Mail servers identified at the receiving boundary.";
        case Sites: return "Each linked host counts once per message. A link alone does not establish abuse.";
        case Count: break;
    }
    return {};
}

namespace {

std::string hourLabel(std::size_t hour) {
    return (hour < 10 ? "0" : "") + std::to_string(hour) + ":00";
}

std::string binLabel(const stats::Interval& bin) {
    auto label = stats::date(bin.first_day, false);
    if (bin.last_day != bin.first_day) label += " - " + stats::date(bin.last_day, false);
    return label;
}

void chart(Canvas& c, const nuski::ThemeTokens& theme, RectF r, const stats::Report& report,
           bool hourly, nuski::gfx::Vec2 pointer) {
    const auto color = seriesColor(hourly ? 1 : 0, theme.surface);
    c.box(r, theme.surface, 10);
    const auto size = hourly ? report.hourly.size() : report.timeline.size();
    const auto value = [&](std::size_t i) {
        return hourly ? report.hourly[i] : report.timeline[i].count;
    };
    const RectF plot{r.x + 41, r.y + 41, r.width - 56, r.height - 68};
    if (plot.width <= 0 || plot.height <= 0) return;
    std::size_t peak = 0;
    for (std::size_t i = 1; i < size; ++i) if (value(i) > value(peak)) peak = i;
    std::string heading = hourly ? "Hour of day" : "Message volume";
    if (!hourly && size > 1 && report.timeline.front().first_day != report.timeline.front().last_day) {
        auto days = (report.timeline[1].first_day - report.timeline[0].first_day) / 86400;
        heading += "  /  " + std::to_string(days) + " days";
    }
    c.text({r.x + 14, r.y + 7, r.width - 24, 21}, heading, theme.text, 14);
    if (!size || value(peak) == 0) {
        c.text({r.x, plot.y, r.width, plot.height}, "No dated messages", theme.textSecondary, 14, AlignText::Middle);
        return;
    }

    const auto step = plot.width / static_cast<float>(size);
    const bool hover = pointer.x >= plot.x && pointer.x < plot.right() &&
                       pointer.y >= plot.y && pointer.y < plot.bottom();
    const auto selected = hover
        ? std::min(size - 1, static_cast<std::size_t>((pointer.x - plot.x) / step)) : peak;
    auto detail = hourly ? hourLabel(selected) + " UTC" : binLabel(report.timeline[selected]);
    detail += "  /  " + std::to_string(value(selected));
    const float labelWidth = hourly ? 108.f : (heading.size() > 17 ? 191.f : 150.f);
    c.text({r.x + labelWidth, r.y + 7, r.width - labelWidth - 13, 21},
           hover ? detail : "Peak   " + detail, nuski::ensureContrast(color, theme.surface), 12, AlignText::Right);

    const auto max = value(peak);
    const auto grid = [&](std::size_t tick) {
        const auto y = plot.bottom() - plot.height * (static_cast<float>(tick) / static_cast<float>(max));
        c.box({plot.x, y, plot.width, 1}, theme.divider);
        c.text({r.x + 2, y - 9, 32, 18}, std::to_string(tick), theme.textSecondary, 11, AlignText::Right);
    };
    grid(0);
    if (max >= 2) grid(max / 2);
    grid(max);

    const auto w = std::min(46.f, step * .72f);
    auto dim = color;
    dim.a = hover ? 100 : 178;
    for (std::size_t i = 0; i < size; ++i) {
        const auto center = plot.x + (static_cast<float>(i) + .5f) * step;
        const auto h = value(i) ? std::max(2.f, plot.height * static_cast<float>(value(i)) / static_cast<float>(max)) : 0;
        if (h > 0) c.box({center - w / 2, plot.bottom() - h, w, h},
                         i == selected ? color : nuski::blend(dim, theme.surface), std::min(w * .28f, 3.f));
        if (hourly) {
            if (i % 6 == 0 || i == 23) {
                c.text({center - 18, plot.bottom() + 3, 36, 19},
                       hourLabel(i).substr(0, 2), theme.textSecondary, 11, AlignText::Middle);
            }
        } else if (i == 0 || i + 1 == size || (size >= 5 && i == size / 2)) {
            const auto day = i + 1 == size ? report.timeline[i].last_day : report.timeline[i].first_day;
            const auto x = std::clamp(center - 33, plot.x - 17, plot.right() - 54);
            c.text({x, plot.bottom() + 3, 66, 19}, stats::date(day, false), theme.textSecondary, 11, AlignText::Middle);
        }
    }
}

} // namespace

void drawOverview(Canvas& c, const nuski::ThemeTokens& theme, RectF area,
                  const stats::Report& report, nuski::gfx::Vec2 pointer) {
    if (area.width < 400 || area.height < 176) return;
    constexpr float gap = 10;
    constexpr std::array<std::string_view, 4> names{"Messages", "Recipients", "Senders", "Reported"};
    const std::array numbers{report.total, report.rows(stats::Group::Recipients).size(),
                             report.rows(stats::Group::Senders).size(), report.reported};
    const float tile = (area.width - 3 * gap) / 4;
    const float height = std::min(74.f, area.height * .31f);
    for (std::size_t i = 0; i < names.size(); ++i) {
        const auto x = area.x + static_cast<float>(i) * (tile + gap);
        c.box({x, area.y, tile, height}, theme.surface, 9);
        c.box({x + 14, area.y + 14, 8, 8}, seriesColor(i, theme.surface), 4);
        c.text({x + 29, area.y + 7, tile - 36, 22}, names[i], theme.textSecondary, 13);
        c.text({x + 13, area.y + 26, tile - 18, height - 28}, std::to_string(numbers[i]), theme.text,
               height < 60 ? 22 : 28);
        if (i == 3 && report.total && report.reported < 100000) {
            c.text({x + tile - 79, area.y + 28, 65, height - 30}, stats::percentage(report.reported, report.total),
                   theme.textSecondary, 13, AlignText::Right);
        }
    }
    const float y = area.y + height + gap;
    const float first = std::floor((area.width - gap) * .59f);
    chart(c, theme, {area.x, y, first, area.bottom() - y}, report, false, pointer);
    chart(c, theme, {area.x + first + gap, y, area.width - first - gap, area.bottom() - y}, report, true, pointer);
}

} // namespace spamsheriff::ui::statistics
