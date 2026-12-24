#include "ui/statistics_graphics.h"

#include "core/platform_file.h"

#include <nuski/gfx/font.h>
#include <nuski/gfx/text_layout.h>
#include <nuski/pdf/pdf_writer.h>

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <stdexcept>

namespace spamsheriff::ui::statistics {
namespace {

namespace gfx = nuski::gfx;
constexpr float kScale = 595.f / 800.f; // A4 in points
constexpr float kLeft = 42;
constexpr float kWidth = 716;
constexpr float kBottom = 1064;
constexpr Color kInk{24, 45, 63};
constexpr Color kMuted{65, 87, 108};
constexpr Color kPale{239, 244, 249};
constexpr Color kRule{212, 224, 233};
constexpr Color kTeal{0, 115, 104};

class PdfCanvas final : public Canvas {
public:
    PdfCanvas(nuski::pdf::PdfDocument& document, const stats::Report& report, bool anonymize, int64_t since = 0)
        : doc(document), data(report), hide(anonymize), since_(since) {
        // Use a real system face for selectable Unicode text. If the platform
        // only has a font collection or a CFF face the writer has Helvetica.
        if (auto font = gfx::defaultSystemFont(); font && font->face_index == 0) {
            face = gfx::FontFace::loadFile(font->path);
            if (face && !doc.registerTrueTypeFontFile("Body", font->path)) face.reset();
        }
        page.width = 595;
        page.height = 842;
        page.background = {255, 255, 255, 255};
        startPage();
    }

    void box(RectF r, Color color, float radius = 0) override {
        auto& op = page.commands.emplace_back();
        op.kind = gfx::VectorCmdKind::FillRect;
        op.rect = {r.x * kScale, r.y * kScale, r.width * kScale, r.height * kScale};
        op.radii = gfx::CornerRadii::uniform(radius * kScale);
        op.paint.color = gfx::Rgba8::unpack(color.rgba8());
    }

    float width(char32_t cp, float size) const {
        if (face) {
            return size * face->glyphMetrics(face->glyphId(cp)).advance / face->metrics().units_per_em;
        }
        if (cp == ' ' || cp == '.' || cp == ':' || cp == 'i' || cp == 'l') return .28f * size;
        if (cp == 'M' || cp == 'm' || cp == '@' || cp == 'W' || cp == 'w') return size;
        return size * (cp >= 'A' && cp <= 'Z' ? .76f : .57f);
    }

    void text(RectF r, std::string_view value, Color color = kInk, float size = 14,
              AlignText alignment = AlignText::Left) override {
        if (value.empty()) return;
        float extent = 0;
        for (std::size_t i = 0; i < value.size();) {
            auto cp = gfx::decodeUtf8(value, i);
            extent += width(cp.codepoint, size);
            i = cp.next_byte;
        }
        if (extent > r.width && extent > 0) {
            size *= r.width / extent;
            extent = r.width;
        }
        float x = r.x;
        if (alignment == AlignText::Middle) x += (r.width - extent) / 2;
        if (alignment == AlignText::Right) x += r.width - extent;
        auto& op = page.commands.emplace_back();
        op.kind = gfx::VectorCmdKind::DrawTextRun;
        op.paint.color = gfx::Rgba8::unpack(color.rgba8());
        op.fontName = face ? "Body" : "Helvetica";
        op.fontSize = size * kScale;
        op.rect.x = x * kScale;
        op.rect.y = (r.y + r.height * .5f + size * .345f) * kScale;
        op.utf8Text = value;
    }

    void renderOutcomes(const cases::Impact& report) {
        auto heading = [&] {
            text({kLeft, y, kWidth, 24},
                 std::to_string(report.recurring) + " of " + std::to_string(report.campaigns) +
                     " reported campaigns seen again. " + std::to_string(report.repeated) + " later messages.",
                 kMuted, 15);
            y += 32;
            text({kLeft, y, 200, 22}, "Provider", kTeal, 14);
            text({250, y, 200, 22}, "Response rate", kTeal, 14);
            text({464, y, 294, 22}, "SMTP    Rejected    Forms    Replied    Resolved", kTeal, 13);
            y += 30;
        };
        heading();
        size_t n = 0;
        for (const auto& p : report.providers) {
            if (y + 60 > kBottom) {
                finishPage();
                startPage();
                heading();
            }
            ++n;
            const auto fraction =
                p.reports ? static_cast<float>(p.acknowledged) / static_cast<float>(p.reports) : 0.f;
            auto name = p.name.find_first_of("@/") == p.name.npos ? p.name : "Contact " + std::to_string(n);
            text({kLeft, y, 200, 26}, name, kInk, 15);
            box({250, y + 9, 132, 9}, kPale, 4);
            if (fraction > 0) box({250, y + 9, 132 * fraction, 9}, kTeal, 4);
            text({394, y, 55, 26}, p.reports ? std::to_string(static_cast<int>(fraction * 100 + .5f)) + "%" : "-",
                 kInk, 14);
            float x = 455;
            for (auto value : {p.accepted, p.rejected, p.forms, p.acknowledged, p.resolved}) {
                text({x, y, 60, 26}, std::to_string(value), kInk, 14, AlignText::Middle);
                x += 60;
            }
            y += 31;
        }
        text({kLeft, y + 5, kWidth, 22},
             "SMTP counts accepted recipients. A reply does not imply resolution. Recurrence does not prove "
             "causation.",
             kMuted, 12);
        finishPage();
    }
    void render() {
        auto palette = nuski::themeTokens(nuski::Theme::Daylight);
        palette.surface = kPale;
        palette.text = kInk;
        palette.textSecondary = kMuted;
        palette.divider = kRule;
        drawOverview(*this, palette, {kLeft, 108, kWidth, 244}, data);
        text({kLeft, 360, kWidth, 21}, "Reported counts messages with an accepted email report. Charts exclude " +
             std::to_string(data.undated) + (data.undated == 1 ? " undated message." : " undated messages."), kMuted, 13);
        y = 398;
        // Leave room on the first page for both mailbox rankings. Additional
        // rows continue on detail pages, without repeating the top entries.
        std::array<std::size_t, stats::kLabels.size()> next{};
        for (std::size_t i = 0; i < 2; ++i) {
            section(i, false);
            const auto& rows = data.rankings[i];
            const auto limit = i == 0 ? 686.f : 988.f;
            while (next[i] < rows.size() && next[i] < 6 && row(i, next[i], limit)) ++next[i];
            if (next[i] < rows.size()) {
                text({kLeft, y, kWidth, 20}, "More entries on the following pages.", kMuted, 12);
                y += 20;
            }
            y += 22;
        }
        box({kLeft, 1009, kWidth, 1}, kRule);
        text({kLeft, 1017, kWidth, 20}, "History excludes " + std::to_string(data.ignored) +
             " ignored, " + std::to_string(data.bounces) + " returned and " +
             std::to_string(data.unreadable) + " unavailable messages.", kMuted, 13);
        text({kLeft, 1038, kWidth, 20}, "Shares use all messages in this period. A message may reference several sites.", kMuted, 13);
        finishPage();

        for (std::size_t i = 0; i < next.size(); ++i) {
            const auto& rows = data.rankings[i];
            if (next[i] == rows.size()) continue;
            if (page.commands.empty()) startPage();
            // Reserve space for a header and at least one row, even for a
            // long internationalized address wrapping across several lines.
            if (y + 180 > kBottom) { finishPage(); startPage(); }
            section(i, next[i] > 0);
            while (next[i] < rows.size()) {
                if (!row(i, next[i], kBottom)) {
                    finishPage();
                    startPage();
                    section(i, true);
                } else {
                    ++next[i];
                }
            }
            y += 24;
        }
        if (!page.commands.empty()) finishPage();
    }

private:
    void startPage() {
        box({kLeft, 36, 6, 18}, kTeal, 2);
        box({kLeft + 9, 29, 6, 25}, kTeal, 2);
        box({kLeft + 18, 39, 6, 15}, kTeal, 2);
        text({kLeft + 35, 30, 142, 24}, "SPAMSHERIFF", kTeal, 15);
        if (!data.filter.label.empty()) {
            const std::string group(stats::kLabels[static_cast<std::size_t>(data.filter.group)]);
            text({216, 30, 230, 24}, "Filtered by " + group, kMuted, 14);
        }
        text({kLeft, 56, 400, 39},
             data.total == 0   ? "Reporting outcomes"
             : doc.pageCount() ? "Message rankings"
                               : "Spam statistics",
             kInk, 30);
        text({436, 35, 322, 20},
             data.total == 0 ? "Provider summary"
             : hide          ? "Anonymized"
                             : "Private  /  Includes identifiers",
             kMuted, 13, AlignText::Right);
        text({418, 63, 340, 26},
             (data.total ? data.period() : (since_ ? "Since " + stats::date(since_) : "All dates")) + "   UTC",
             kInk, 17, AlignText::Right);
        y = 112;
    }

    void finishPage() {
        box({kLeft, 1078, kWidth, 1}, kRule);
        text({kLeft, 1087, 510, 22}, "SpamSheriff   /   Local mail history   /   " + stats::date(data.now), kMuted, 12);
        text({600, 1087, 158, 22}, "Page " + std::to_string(doc.pageCount() + 1), kMuted, 12, AlignText::Right);
        doc.addPage(page);
        page.clear();
    }

    void section(std::size_t index, bool continued) {
        const auto color = seriesColor(index, kPale);
        box({kLeft, y + 4, 5, 19}, color, 2);
        const auto& rows = data.rankings[index];
        const std::string label(stats::kLabels[index]);
        text({kLeft + 14, y, 550, 26}, label + (continued ? " (continued)" : ""), kInk, 20);
        text({610, y, 148, 26}, std::to_string(rows.size()) + " distinct", kMuted, 13, AlignText::Right);
        text({kLeft, y + 28, kWidth, 22}, groupHint(static_cast<stats::Group>(index), data), kMuted, 13);
        y += 56;
        if (rows.empty()) {
            text({kLeft, y, kWidth, 30}, "No addresses identified.", kMuted);
            y += 30;
            return;
        }
        box({kLeft, y, kWidth, 26}, kPale, 4);
        text({50, y, 43, 26}, "#", kMuted, 12);
        text({99, y, 335, 26}, hide ? "Anonymous label" : "Address or host", kMuted, 12);
        text({500, y, 72, 26}, "Messages", kMuted, 12, AlignText::Right);
        text({579, y, 56, 26}, "Share", kMuted, 12, AlignText::Right);
        text({648, y, 101, 26}, "Last seen", kMuted, 12, AlignText::Right);
        y += 26;
    }

    std::vector<std::string> wrapLabel(std::string_view label) const {
        std::vector<std::string> lines(1);
        float length = 0;
        for (std::size_t i = 0; i < label.size();) {
            const auto scalar = gfx::decodeUtf8(label, i);
            auto part = std::string(label.substr(i, scalar.next_byte - i));
            float advance = width(scalar.codepoint, 13);
            if (scalar.codepoint > 127 && (!face || !face->glyphId(scalar.codepoint))) {
                char escape[24]{};
                std::snprintf(escape, sizeof(escape), "[U+%04X]", static_cast<unsigned>(scalar.codepoint));
                part = escape;
                advance = 0;
                for (char ch : part) advance += width(ch, 13);
            }
            if (length + advance > 308) {
                lines.emplace_back();
                length = 0;
            }
            lines.back() += part;
            length += advance;
            i = scalar.next_byte;
        }
        return lines;
    }

    bool row(std::size_t index, std::size_t position, float limit) {
        static constexpr const char* aliases[]{"Recipient", "Sender", "Mailbox", "Domain", "Server", "Site"};
        const auto& rows = data.rankings[index];
        const auto& item = rows[position];
        const auto number = std::to_string(position + 1);
        const auto lines = wrapLabel(hide ? std::string(aliases[index]) + " " + number : item.label);
        const float height = 13 + 16 * static_cast<float>(lines.size());
        if (y + height > limit) {
            if (height > kBottom - 194) throw std::length_error("Invalid statistics label length");
            return false;
        }
        const float mid = y + height / 2;
        text({50, y, 43, height}, number, kMuted, 12);
        float baseline = y + 6;
        for (const auto& line : lines) {
            text({99, baseline, 310, 16}, line, kInk, 13);
            baseline += 16;
        }
        box({425, mid - 4, 86, 8}, kPale, 4);
        box({425, mid - 4, std::max(2.f, 86 * static_cast<float>(item.count) /
                                      static_cast<float>(rows.front().count)), 8}, seriesColor(index, kPale), 4);
        text({516, y, 56, height}, std::to_string(item.count), kInk, 13, AlignText::Right);
        text({579, y, 56, height}, stats::percentage(item.count, data.total), kMuted, 13, AlignText::Right);
        text({644, y, 105, height}, item.last_seen ? stats::date(item.last_seen) : "Unknown", kMuted, 12, AlignText::Right);
        y += height;
        box({kLeft, y - 1, kWidth, 1}, kRule);
        return true;
    }

    nuski::pdf::PdfDocument& doc;
    const stats::Report& data;
    bool hide;
    int64_t since_;
    float y = 0;
    std::optional<gfx::FontFace> face;
    gfx::VectorRecording page;
};

} // namespace

bool saveOutcomes(const cases::Impact& impact, int64_t since, const std::filesystem::path& path) {
    if (impact.providers.empty()) return false;
    nuski::pdf::PdfOptions options;
    options.metadata.title = "Reporting outcomes";
    options.metadata.creator = "SpamSheriff";
    nuski::pdf::PdfDocument document(options);
    stats::Report report;
    report.now = std::time(nullptr);
    PdfCanvas canvas(document, report, true, since);
    canvas.renderOutcomes(impact);
    auto bytes = document.finalize();
    return !bytes.empty() && core::writeFileAtomicallySecure(path, bytes, false);
}

bool savePdf(const stats::Report& report, const std::filesystem::path& path, bool anonymize, std::string* error) {
    if (!report.total) {
        if (error) *error = "No messages in this period.";
        return false;
    }
    nuski::pdf::PdfOptions options;
    options.metadata.title = "Spam statistics";
    options.metadata.creator = "SpamSheriff";
    nuski::pdf::PdfDocument document(options);
    PdfCanvas canvas(document, report, anonymize);
    canvas.render();
    const auto bytes = document.finalize();
    return !bytes.empty() && core::writeFileAtomicallySecure(path, bytes, false, error);
}

} // namespace spamsheriff::ui::statistics
