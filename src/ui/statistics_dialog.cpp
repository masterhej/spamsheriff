#include "ui/app_shell.h"
#include "ui/statistics_graphics.h"

#include "core/paths.h"
#include "core/sanitize.h"

#include <nuski/window/window.h>

#include <algorithm>
#include <thread>

namespace spamsheriff::ui {
namespace {

using namespace nuski::ui;
using namespace statistics;

class ScreenCanvas final : public Canvas {
public:
    ScreenCanvas(Painter& painter, UiContext& context) : p(painter), ctx(context) {}
    void box(RectF area, Color color, float radius) override {
        ctx.fill(p, area, color, radius);
    }
    void text(RectF area, std::string_view label, Color color, float size, AlignText align) override {
        if (align == AlignText::Right) {
            const float offset = std::max(0.f, area.width - ctx.width(label, size) - 1);
            area.x += offset;
            area.width -= offset;
        }
        ctx.text(p, area, label, color, size, align == AlignText::Middle);
    }
private:
    Painter& p;
    UiContext& ctx;
};

class Overview final : public Widget {
public:
    Overview() : Widget(SemanticRole::Image, "Message activity") {
        semanticId = "statistics/overview";
        preferred.height = 231;
        minSize.height = 178;
        flexShrink = 1;
    }
    void setReport(const stats::Report* report) {
        data = report;
        if (!report) return;
        value = std::to_string(report->total) + " messages, " +
            std::to_string(report->rows(stats::Group::Recipients).size()) + " recipients, " +
            std::to_string(report->rows(stats::Group::Senders).size()) + " senders, " +
            std::to_string(report->reported) + " reported.";
        tooltip = "Reported counts messages with at least one accepted email report. All times are UTC.";
    }
    bool onMove(const PointerMoveEvent& e, UiContext&) override {
        pointer = {e.x, e.y};
        return true;
    }
    void paint(Painter& p, UiContext& ctx) override {
        if (!data) {
            ctx.text(p, bounds, accessibleName, ctx.theme.textSecondary, 16, true);
            return;
        }
        ScreenCanvas canvas(p, ctx);
        auto palette = ctx.theme;
        if (palette.surface == palette.surfaceRaised) {
            auto tint = palette.text;
            tint.a = 12;
            palette.surface = nuski::blend(tint, palette.surface);
        }
        drawOverview(canvas, palette, bounds, *data, hovered ? pointer : nuski::gfx::Vec2{-1, -1});
    }
private:
    const stats::Report* data = nullptr;
    nuski::gfx::Vec2 pointer{-1, -1};
};

// Keep Nuski's virtual rows, keyboard navigation and scrollbars. Only the
// relative volume column is drawn here, using the full ranking's maximum.
class RankingTable final : public TableView {
public:
    RankingTable() {
        semanticId = "statistics/table";
        sensitiveData = true;
        flexGrow = 1;
        minSize.height = 86;
        preferred.height = 164;
    }

    void display(const stats::Report& data, stats::Group group, std::string_view filter) {
        category = group;
        const auto& rows = data.rows(group);
        const auto search = core::toLowerAscii(filter);
        clearSelection();
        indices.clear();
        for (std::size_t i = 0; i < rows.size(); ++i) {
            if (search.empty() || rows[i].label.find(search) != std::string::npos) indices.push_back(i);
        }
        source = &rows;
        maximum = rows.empty() ? 0 : rows.front().count;
        empty = !data.total ? "No messages in this period" :
                rows.empty() ? "No matching evidence in these messages" : "No matches for this search";
        accessibleName = std::string(stats::kLabels[static_cast<std::size_t>(category)]) +
                         " (" + std::to_string(indices.size()) + ")";
        columnsFor(bounds.width);
        setVirtualModel(indices.size(), [this, total = data.total](std::size_t row, std::size_t col) -> std::string {
            if (row >= indices.size()) return {};
            const auto& item = source->at(indices[row]);
            switch (col) {
                case 0: return std::to_string(indices[row] + 1);
                case 1: return item.label;
                case 3: return std::to_string(item.count);
                case 4: return stats::percentage(item.count, total);
                case 5: return item.last_seen ? stats::date(item.last_seen) : "Unknown";
                default: return {};
            }
        });
        scrollTo(0, 0);
    }

    std::string entry(std::size_t row) const {
        return row < indices.size() ? source->at(indices[row]).label : std::string{};
    }
    void arrange(RectF area) override {
        if (area.width != bounds.width) columnsFor(area.width);
        TableView::arrange(area);
    }
    void paint(Painter& p, UiContext& ctx) override {
        TableView::paint(p, ctx);
        const RectF body{bounds.x, bounds.y + kHeaderHeight, bounds.width - 10, bounds.height - kHeaderHeight};
        if (body.empty()) return;
        if (indices.empty()) {
            ctx.text(p, body, empty, ctx.theme.textSecondary, 14, true);
            return;
        }
        const auto [first, last] = visibleRowRange();
        const auto column = headerCellBounds(2);
        const auto color = seriesColor(static_cast<std::size_t>(category), ctx.theme.surface);
        p.pushClip(ctx.physical(body));
        for (auto row = first; row < last; ++row) {
            const auto bar = RectF{column.x + 10, rowBounds(row).y + 12, column.width - 20, 8};
            const float fraction = static_cast<float>(source->at(indices[row]).count) / static_cast<float>(maximum);
            ctx.fill(p, bar, ctx.theme.surfaceSunken, 4);
            ctx.fill(p, {bar.x, bar.y, std::max(3.f, fraction * bar.width), bar.height}, color, 4);
        }
        p.popClip();
    }
private:
    void columnsFor(float width) {
        const float available = std::max(338.f, width - 383.f);
        setColumns({{"rank", "#", 54, 52, false, false}, {"label", accessibleName, available * .64f, 206, false, false},
                    {"volume", "Volume", available * .36f, 102, false, false},
                    {"messages", "Messages", 99, 90, false, false}, {"share", "Share", 85, 80, false, false},
                    {"last", "Last seen", 127, 110, false, false}});
    }
    stats::Group category{};
    const std::vector<stats::Rank>* source = nullptr;
    std::vector<std::size_t> indices;
    std::size_t maximum = 0;
    std::string empty;
};

class StatisticsDialog final : public ModalDialog {
public:
    StatisticsDialog(cli::EngineFacade& engine, nuski::EventLoop& loop)
        : ModalDialog("Spam statistics"), engine_(engine), poster_(loop.poster()) {
        semanticId = "statistics";
        preferred = {956, 663};
        body.gap = 10;
        body.insets = {18, 10, 18, 10};
        buttonBar.align = Align::Center;
        const auto weak = nuski::WeakRef<StatisticsDialog>(*this);
        auto& top = body.emplace<FlexBox>(Direction::Row, 12.f);
        top.flexShrink = 0;
        top.align = Align::Center;
        period_ = &top.emplace<SegmentedControl>(std::vector<std::string>{"All time", "7 days", "30 days", "90 days"}, 0);
        period_->semanticId = "statistics/period";
        period_->accessibleName = "Date range";
        period_->flexShrink = 0;
        dates_ = &top.emplace<Label>("", 14.f, true);
        dates_->semanticId = "statistics/dates";
        dates_->flexGrow = 1;
        dates_->allowElide = true;
        clear_ = &top.emplace<Button>("Clear filter", ButtonVariant::Tonal);
        clear_->semanticId = "statistics/clear";
        clear_->visible = false;
        keep(clear_->clicked.connect(weak, [](StatisticsDialog& d) {
            d.filter_ = {};
            d.search_->setText("");
            d.summarize();
        }));
        refresh_ = &top.emplace<Button>("Refresh", ButtonVariant::Outline);
        refresh_->semanticId = "statistics/refresh";
        keep(refresh_->clicked.connect(weak, &StatisticsDialog::load));
        keep(period_->changed.connect(weak, [](StatisticsDialog& d, std::size_t) { d.summarize(); }));

        overview_ = &body.emplace<Overview>();
        auto& tools = body.emplace<FlexBox>(Direction::Row, 12.f);
        tools.flexShrink = 0;
        groups_ = &tools.emplace<SegmentedControl>(
            std::vector<std::string>(stats::kLabels.begin(), stats::kLabels.end()), 0);
        groups_->semanticId = "statistics/groups";
        groups_->accessibleName = "Rank messages by";
        groups_->flexShrink = 0;
        search_ = &tools.emplace<LineEdit>();
        search_->semanticId = "statistics/search";
        search_->accessibleName = "Search this ranking";
        search_->placeholder = "Search this list";
        search_->flexGrow = 1;
        search_->minSize.width = 120;
        search_->sensitiveData = true;
        keep(groups_->changed.connect(weak, [](StatisticsDialog& d, std::size_t) {
            d.search_->setText("");
            d.showRows();
        }));
        keep(search_->changed.connect(weak, [](StatisticsDialog& d, const std::string&) { d.showRows(); }));
        table_ = &body.emplace<RankingTable>();
        keep(table_->selectionChanged.connect(weak, [](StatisticsDialog& d, std::size_t row) {
            const auto item = d.table_->entry(row);
            d.filter_button_->states.enabled = d.copy_->states.enabled = !item.empty();
            if (!item.empty()) d.note(item);
        }));
        auto& hints = body.emplace<FlexBox>(Direction::Row, 8.f);
        hints.flexShrink = 0;
        hints.align = Align::Center;
        hint_ = &hints.emplace<Label>("", 13.f, true);
        hint_->semanticId = "statistics/hint";
        hint_->allowElide = true;
        hint_->flexGrow = 1;
        hint_->sensitiveData = true;
        filter_button_ = &hints.emplace<Button>("Filter by selected", ButtonVariant::Tonal);
        filter_button_->semanticId = "statistics/filter";
        filter_button_->tooltip = "Show only messages matching this row across all charts, rankings and the PDF";
        filter_button_->buttonSize = ButtonSize::Compact;
        filter_button_->states.enabled = false;
        keep(filter_button_->clicked.connect(weak, [](StatisticsDialog& d) {
            d.applyFilter(d.table_->selectedRow());
        }));
        keep(table_->rowActivated.connect(weak, &StatisticsDialog::applyFilter));
        copy_ = &hints.emplace<Button>("Copy selected", ButtonVariant::Outline);
        copy_->semanticId = "statistics/copy";
        copy_->buttonSize = ButtonSize::Compact;
        copy_->states.enabled = false;
        keep(copy_->clicked.connect(weak, [](StatisticsDialog& d) {
            const auto selected = d.table_->entry(d.table_->selectedRow());
            if (selected.empty() || !d.contextPtr()) return;
            d.contextPtr()->copy(selected);
            d.note("Copied " + selected);
        }));

        anonymize_ = &buttonBar.emplace<CheckBox>("Anonymize PDF", true);
        anonymize_->semanticId = "statistics/private";
        anonymize_->tooltip = "Replace email addresses, domains, IPs and sites with numbered labels in the PDF.";
        anonymize_->flexShrink = 0;
        status_ = &buttonBar.emplace<Label>("", 13.f, true);
        status_->semanticId = "statistics/status";
        status_->allowElide = true;
        status_->flexGrow = 1;
        export_ = &buttonBar.emplace<Button>("Export PDF...", ButtonVariant::Primary);
        export_->semanticId = "statistics/export";
        export_->tooltip = "Export all rankings for this period. Search only filters the current list.";
        keep(export_->clicked.connect(weak, &StatisticsDialog::save));
        keep(anonymize_->toggled.connect(weak, [](StatisticsDialog& d, bool) { d.explain(); }));
        auto& done = buttonBar.emplace<Button>("Done", ButtonVariant::Tonal);
        done.semanticId = "statistics/done";
        keep(done.clicked.connect(nuski::WeakRef<ModalDialog>(*this), &ModalDialog::accept));
        initialFocus = nuski::WeakRef<Widget>(*period_);
        load();
    }

    ~StatisticsDialog() override { stop_.request_stop(); }

private:
    void note(std::string text) {
        hint_->accessibleName = std::move(text);
        hint_->tooltip = hint_->accessibleName;
    }
    void status(std::string text) {
        status_->accessibleName = std::move(text);
        status_->tooltip = status_->accessibleName;
    }
    void load() {
        refresh_->states.enabled = false;
        export_->states.enabled = false;
        period_->states.enabled = false;
        status("Reading saved messages...");
        overview_->accessibleName = "Reading saved messages...";
        const auto weak = nuski::WeakRef<StatisticsDialog>(*this);
        if (!engine_.requestStatistics(stop_.get_token(), [weak, poster = poster_](stats::Snapshot data) {
            poster.post(weak, [data = std::move(data)](StatisticsDialog& d) mutable {
                if (data.failed) { d.failed(); return; }
                d.snapshot_ = std::move(data);
                d.refresh_->states.enabled = true;
                d.period_->states.enabled = true;
                d.summarize();
            });
        })) failed();
    }
    void failed() {
        refresh_->states.enabled = true;
        status("Could not read saved messages. Try Refresh.");
        overview_->accessibleName = "Statistics unavailable";
    }
    void applyFilter(std::size_t row) {
        auto label = table_->entry(row);
        if (label.empty()) return;
        filter_ = {static_cast<stats::Group>(groups_->currentIndex()), std::move(label)};
        // Expose the opposite side of the correspondence immediately.
        const bool by_recipient = filter_.group == stats::Group::Recipients || filter_.group == stats::Group::Mailboxes;
        groups_->select(static_cast<std::size_t>(by_recipient ? stats::Group::Senders : stats::Group::Recipients));
        search_->setText("");
        summarize();
    }
    void summarize() {
        report_ = std::make_shared<stats::Report>(stats::summarize(snapshot_, stats::kPeriods.at(period_->currentIndex()), filter_));
        clear_->visible = !filter_.label.empty();
        heading.accessibleName = "Spam statistics";
        if (clear_->visible) {
            heading.accessibleName += "   /   " + std::string(stats::kLabels[static_cast<std::size_t>(filter_.group)]) +
                                      "   /   " + filter_.label;
        }
        heading.tooltip = heading.accessibleName;
        heading.sensitiveData = clear_->visible;
        dates_->accessibleName = report_->period() + "   UTC";
        dates_->tooltip = "Last 7, 30 or 90 days includes today. Undated mail appears only in All time.";
        overview_->accessibleName = "Message volume and hourly activity in UTC";
        overview_->setReport(report_.get());
        export_->states.enabled = report_->total > 0 && !saving_ && refresh_->states.enabled;
        showRows();
        explain();
    }
    void showRows() {
        if (!report_) return;
        const auto group = static_cast<stats::Group>(groups_->currentIndex());
        table_->display(*report_, group, search_->text());
        filter_button_->states.enabled = copy_->states.enabled = false;
        note(groupHint(group, *report_));
    }
    void explain() {
        if (!report_ || !refresh_->states.enabled || saving_) return;
        if (!anonymize_->states.checked) {
            status("PDF includes full email addresses, domains and IPs.");
        } else if (!report_->total && snapshot_.messages.empty() && !snapshot_.unreadable) {
            status("Import spam to see statistics. Ignored mail and bounces are excluded.");
        } else {
            std::string msg = "Excludes " + std::to_string(snapshot_.ignored) + " ignored and " +
                              std::to_string(snapshot_.bounces) + " returned messages.";
            if (snapshot_.unreadable) msg += " " + std::to_string(snapshot_.unreadable) + " unavailable.";
            if (report_->undated) msg += " " + std::to_string(report_->undated) + " undated.";
            status(std::move(msg));
        }
    }
    void save() {
        auto* ctx = contextPtr();
        if (!ctx || !ctx->window || !report_ || !report_->total || saving_) return;
        nuski::window::FileDialogOptions options;
        options.title = "Export spam statistics";
        options.defaultName = "spamsheriff-statistics.pdf";
        options.filters = {{"PDF document", {"pdf"}}};
        const auto filename = nuski::window::saveFileDialog(ctx->window, options);
        if (!filename || filename->empty()) return;
        auto path = core::utf8ToPath(*filename);
        if (core::toLowerAscii(core::pathToUtf8(path.extension())) != ".pdf") path += ".pdf";
        status("Writing PDF...");
        export_->states.enabled = refresh_->states.enabled = false;
        saving_ = true;
        const auto weak = nuski::WeakRef<StatisticsDialog>(*this);
        writer_ = std::jthread([weak, path, poster = poster_, report = report_, hide = anonymize_->states.checked] {
            std::string message;
            try {
                std::string error;
                message = savePdf(*report, path, hide, &error)
                    ? "Saved " + core::pathToUtf8(path.filename())
                    : "Could not save. Choose a new filename. " + error;
            } catch (const std::exception&) {
                message = "PDF export failed. Check available storage and try again.";
            }
            poster.post(weak, [message = std::move(message)](StatisticsDialog& d) {
                d.saving_ = false;
                d.refresh_->states.enabled = true;
                d.export_->states.enabled = d.report_->total > 0;
                d.status(message);
            });
        });
    }

    cli::EngineFacade& engine_;
    nuski::EventLoop::Poster poster_;
    std::stop_source stop_;
    stats::Snapshot snapshot_;
    stats::Filter filter_;
    std::shared_ptr<const stats::Report> report_;
    Overview* overview_ = nullptr;
    SegmentedControl *groups_ = nullptr, *period_ = nullptr;
    Label *dates_ = nullptr, *hint_ = nullptr, *status_ = nullptr;
    RankingTable* table_ = nullptr;
    LineEdit* search_ = nullptr;
    Button *refresh_ = nullptr, *export_ = nullptr, *copy_ = nullptr;
    Button *clear_ = nullptr, *filter_button_ = nullptr;
    CheckBox* anonymize_ = nullptr;
    bool saving_ = false;
    std::jthread writer_;
};

} // namespace

void AppShell::openStatistics() {
    push(std::make_unique<StatisticsDialog>(engine_, loop_), ctx_);
}

} // namespace spamsheriff::ui
