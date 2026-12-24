#pragma once
#include "core/cases.h"

#include "core/mail_statistics.h"

#include <nuski/core/theme.h>
#include <nuski/gfx/types.h>

#include <filesystem>

namespace spamsheriff::ui::statistics {

using nuski::Color;
using nuski::gfx::RectF;

enum class AlignText { Left, Middle, Right };

// The screen and printed overview share the same scales, labels and geometry.
struct Canvas {
    virtual ~Canvas() = default;
    virtual void box(RectF area, Color color, float radius = 0) = 0;
    virtual void text(RectF area, std::string_view value, Color color, float size = 14,
                      AlignText align = AlignText::Left) = 0;
};

void drawOverview(Canvas& canvas, const nuski::ThemeTokens& theme, RectF area,
                  const stats::Report& report, nuski::gfx::Vec2 pointer = {-1, -1});
Color seriesColor(std::size_t index, Color surface);
std::string groupHint(stats::Group group, const stats::Report& report);
[[nodiscard]] bool saveOutcomes(const cases::Impact& impact, int64_t since, const std::filesystem::path& path);
[[nodiscard]] bool savePdf(const stats::Report& report, const std::filesystem::path& path,
                           bool anonymize, std::string* error = nullptr);

} // namespace spamsheriff::ui::statistics
