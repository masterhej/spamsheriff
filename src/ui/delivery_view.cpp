#include "ui/app_shell.h"
#include "ui/statistics_graphics.h"

#include <nuski/ui/animation.h>
#include <nuski/window/window.h>

#include <algorithm>
#include <array>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace spamsheriff::ui {
namespace {

using namespace nuski::ui;
using Stage = core::ReportStage;

enum Group : std::size_t { Waiting, Sending, Accepted, Review, Skipped, GroupCount };
constexpr std::array<std::string_view, GroupCount> labels{"Waiting", "Sending", "Accepted", "Check delivery", "Skipped"};
constexpr std::array<std::size_t, GroupCount> palette{1, 3, 0, 2, 4};

Group group(Stage stage) {
    switch (stage) {
        case Stage::Preparing:
        case Stage::Queued: return Waiting;
        case Stage::Accepted: return Accepted;
        case Stage::Rejected:
        case Stage::Unconfirmed:
        case Stage::Deferred: return Review;
        case Stage::Skipped:
        case Stage::Stopped: return Skipped;
        default: return Sending;
    }
}

std::string stageLabel(Stage stage) {
    switch (stage) {
        case Stage::Preparing: return "Preparing";
        case Stage::Queued: return "Queued";
        case Stage::Connecting: return "Connecting";
        case Stage::Envelope: return "Checking sender";
        case Stage::Recipient: return "Checking recipient";
        case Stage::Transmitting: return "Sending data";
        case Stage::AwaitingReply: return "Awaiting reply";
        case Stage::Accepted: return "Accepted";
        case Stage::Deferred: return "Deferred";
        case Stage::Rejected: return "Rejected";
        case Stage::Unconfirmed: return "Unconfirmed";
        case Stage::Skipped: return "Skipped";
        case Stage::Stopped: return "Stopped";
    }
    return {};
}

using Counts = std::array<std::size_t, GroupCount>;

void drawDistribution(Painter& p, UiContext& ctx, RectF track, const Counts& counts) {
    std::size_t total = 0;
    for (const auto n : counts) total += n;
    ctx.fill(p, track, ctx.theme.surfaceSunken, track.height * .5f);
    if (!total) return;
    float x = track.x;
    for (auto i : {Accepted, Review, Skipped, Sending}) {
        if (!counts[i]) continue;
        const auto w = track.width * static_cast<float>(counts[i]) / static_cast<float>(total);
        ctx.fill(p, {x, track.y, w, track.height}, statistics::seriesColor(palette[i], ctx.theme.surface), 2);
        x += w;
    }
}

class ProgressButton final : public Button {
public:
    ProgressButton() : Button("Progress", ButtonVariant::Outline) {
        semanticId = "toolbar/progress";
        buttonSize = ButtonSize::Compact;
        flexShrink = 0;
        visible = false;
    }
    Counts counts{};
    void paint(Painter& p, UiContext& ctx) override {
        Button::paint(p, ctx);
        drawDistribution(p, ctx, {bounds.x + 8, bounds.bottom() - 4, bounds.width - 16, 3}, counts);
    }
};

class DeliveryOverview final : public Widget {
public:
    DeliveryOverview() : Widget(SemanticRole::Image, "Report delivery totals") {
        semanticId = "delivery/overview";
        preferred.height = 100;
        flexShrink = 0;
    }
    Counts counts{};
    void summarize() {
        value.clear();
        for (std::size_t i = 0; i < GroupCount; ++i) {
            if (i) value += ", ";
            value += std::to_string(counts[i]) + " " + std::string(labels[i]);
        }
    }
    void paint(Painter& p, UiContext& ctx) override {
        constexpr float gap = 10;
        const auto width = (bounds.width - (GroupCount - 1) * gap) / static_cast<float>(GroupCount);
        for (std::size_t i = 0; i < GroupCount; ++i) {
            const auto color = statistics::seriesColor(palette[i], ctx.theme.surface);
            const auto x = bounds.x + static_cast<float>(i) * (width + gap);
            auto tint = color;
            tint.a = 22;
            ctx.fill(p, {x, bounds.y, width, 76}, nuski::blend(tint, ctx.theme.surface), 9);
            ctx.fill(p, {x + 14, bounds.y + 14, 8, 8}, color, 4);
            ctx.text(p, {x + 29, bounds.y + 5, width - 34, 26}, labels[i], ctx.theme.text, 14);
            ctx.text(p, {x + 13, bounds.y + 29, width - 23, 40},
                     std::to_string(counts[i]), ctx.theme.text, 28);
        }
        drawDistribution(p, ctx, {bounds.x, bounds.y + 88, bounds.width, 8}, counts);
    }
};

// A lane represents a reporting target. All members of a digest follow the
// same SMTP transaction. No elapsed-time estimate is used for delivery.
class DeliveryTable final : public TableView {
public:
    explicit DeliveryTable(nuski::EventLoop& loop) : loop_(loop) {
        semanticId = "delivery/recipients";
        accessibleName = "Report recipients";
        sensitiveData = true;
        flexGrow = 1;
        minSize.height = 96;
        columnsFor(900);
    }
    struct Lane {
        cli::ReportProgress report;
        std::optional<nuski::Clock::Time> acceptedAt;
    };
    std::vector<Lane> reports;
    void markAccepted(std::size_t row) {
        reports[row].acceptedAt = loop_.now();
        flash_ = true;
    }
    std::string empty;
    void refresh() {
        if (modelSize_ == reports.size()) return;
        modelSize_ = reports.size();
        setVirtualModel(modelSize_, [this](std::size_t row, std::size_t col) -> std::string {
            if (row >= reports.size()) return {};
            const auto& report = reports[row].report;
            switch (col) {
                case 0: return "#" + std::to_string(report.msg_id);
                case 1: return toSafeAsciiLine(report.recipient);
                case 2:
                    switch (report.role) {
                        using enum core::TargetRole;
                        case OriginNetwork: return "Origin network";
                        case OriginAsn: return "Origin ASN";
                        case EspOperator: return "Email service";
                        case CompromisedHost: return "Sending host";
                        case Registrar: return "Registrar";
                        case AuthoritativeDns: return "Authoritative DNS";
                        case HostingProvider: return "Hosting provider";
                        case CdnOperator: return "CDN operator";
                        case UrlShortener: return "URL shortener";
                        case SaasBackend: return "Online platform";
                    }
                    return {};
                case 4: return stageLabel(report.stage) + (report.digest ? " (digest)" : "");
                default: return {};
            }
        });
    }
    void arrange(RectF area) override {
        if (area.width != bounds.width) columnsFor(area.width);
        TableView::arrange(area);
    }
    void paint(Painter& p, UiContext& ctx) override {
        TableView::paint(p, ctx);
        const RectF body{bounds.x, bounds.y + kHeaderHeight, bounds.width - 10, bounds.height - kHeaderHeight};
        if (body.empty()) return;
        if (reports.empty()) {
            ctx.text(p, body, empty, ctx.theme.textSecondary, 15, true);
            return;
        }
        const auto [first, last] = visibleRowRange();
        const auto col = headerCellBounds(3);
        // The workflow indicator drives frames during SMTP. Share one short
        // Nuski tween for the last acceptance flash, even on instant replies.
        constexpr int flashMs = 460;
        if (std::exchange(flash_, false) && !ctx.reducedMotion && ctx.animator()) {
            ctx.animator()->tween(nuski::WeakRef<Widget>(*this), reinterpret_cast<std::uintptr_t>(this),
                0.f, 1.f, flashMs, Easing::Linear, [this](float) {
                    if (auto* c = contextPtr(); c && c->window) c->window->requestFrame();
                });
        }
        const auto now = loop_.now();
        const float phase = static_cast<float>(now.count() % 900) / 900.f;
        p.pushClip(ctx.physical(body));
        for (auto row = first; row < last; ++row) {
            const auto& lane = reports[row];
            const auto stage = lane.report.stage;
            const auto kind = group(stage);
            const auto color = statistics::seriesColor(palette[kind], ctx.theme.surface);
            const RectF track{col.x + 10, rowBounds(row).y + 11, col.width - 20, 10};
            auto tint = color;
            tint.a = 39;
            ctx.fill(p, track, nuski::blend(tint, ctx.theme.surfaceSunken), 5);
            if (kind == Waiting || kind == Skipped) continue;
            auto bar = track;
            if (kind == Sending) {
                // Only the final SMTP response can fill the sixth segment.
                const auto step = static_cast<int>(stage) - static_cast<int>(Stage::Connecting) + 1;
                bar.width *= static_cast<float>(step) / 6.f;
            }
            ctx.fill(p, bar, color, 5);
            if (ctx.reducedMotion || (kind != Sending && !lane.acceptedAt)) continue;
            const float sweep = kind == Sending ? phase :
                static_cast<float>((now - *lane.acceptedAt).count()) / flashMs;
            if (sweep >= 1) continue;
            const auto head = bar.x + 4 + (bar.width - 8) * sweep;
            for (int dot = 0; dot < 5; ++dot) {
                const float x = head - 6 * dot;
                if (x < bar.x + 3) break;
                const auto alpha = static_cast<uint8_t>(240 - dot * 45);
                ctx.fill(p, {x - 3, bar.y + 2, 6, 6}, nuski::Color{255, 255, 255, alpha}, 3);
            }
        }
        p.popClip();
    }
private:
    void columnsFor(float width) {
        const float space = std::max(360.f, width - 472);
        setColumns({{"message", "Message", 90, 72, false, false},
                    {"recipient", "Recipient", space * .52f, 180, false, false},
                    {"role", "Role", 177, 125, false, false},
                    {"delivery", "SMTP progress", space * .48f, 160, false, false},
                    {"state", "Status", 191, 160, false, false}});
    }
    nuski::EventLoop& loop_;
    std::size_t modelSize_ = 0;
    bool flash_ = false;
};

} // namespace

class DeliveryView final : public nuski::ui::FlexBox {
public:
    explicit DeliveryView(nuski::EventLoop& loop) : FlexBox(Direction::Column, 12.f) {
        semanticId = "delivery";
        visible = false;
        flexGrow = 1;
        insets = {16, 10, 16, 12};
        auto& top = emplace<FlexBox>(Direction::Row, 10.f);
        top.align = Align::Center;
        top.flexShrink = 0;
        title = &top.emplace<Label>("Report delivery", 22.f);
        title->flexGrow = 1;
        title->allowElide = true;
        title->semanticId = "delivery/title";
        collapse = &top.emplace<Button>("Collapse", ButtonVariant::Outline);
        collapse->semanticId = "delivery/collapse";
        summary = &emplace<DeliveryOverview>();
        table = &emplace<DeliveryTable>(loop);
        keep(table->selectionChanged.connect(nuski::WeakRef<DeliveryView>(*this),
            [](DeliveryView& self, std::size_t row) {
                if (row >= self.table->reports.size()) return;
                const auto& report = self.table->reports[row].report;
                if (report.stage == Stage::Rejected) self.rejectedSelected.emit(report.target_id);
            }));
        auto& note = emplace<Label>(
            "Each row tracks one report. Digest rows share an email. Accepted means the SMTP server took the email for delivery.",
            14.f, true);
        note.wordWrap = true;
        note.flexShrink = 0;
    }

    void reset() {
        title->accessibleName = "Report delivery";
        summary->counts.fill(0);
        index.clear();
        messages.clear();
        table->empty = "Preparing reports";
        table->reports.clear();
        table->clearSelection();
        table->refresh();
        table->scrollTo(0, 0);
    }
    void apply(cli::ReportProgress report) {
        const auto [it, inserted] = index.emplace(report.target_id, table->reports.size());
        ++summary->counts[group(report.stage)];
        if (inserted) {
            messages.insert(report.msg_id);
            table->reports.push_back({std::move(report), std::nullopt});
        } else {
            auto& previous = table->reports[it->second].report;
            --summary->counts[group(previous.stage)];
            report.digest |= previous.digest;
            previous = std::move(report);
        }
        const auto kind = group(table->reports[it->second].report.stage);
        if (kind == Sending) activeRow = it->second;
        if (kind == Accepted) table->markAccepted(it->second);
    }
    void refresh(bool running) {
        summary->summarize();
        table->refresh();
        if (running && summary->counts[Sending] && visible && table->bounds.height > 0) {
            const auto [first, last] = table->visibleRowRange();
            if (activeRow < first || activeRow >= last) {
                const float y = static_cast<float>(activeRow) * TableView::kRowHeight;
                table->scrollTo(table->scrollX(), std::max(0.f, y - table->bounds.height * .4f));
            }
        }
    }
    void finish(const cli::BatchDispatchSummary& result) {
        const bool paused = result.profile_paused || result.quota_exceeded;
        const bool failed = result.failure != cli::BatchDispatchSummary::Failure::None;
        for (auto& lane : table->reports) {
            auto& report = lane.report;
            const auto kind = group(report.stage);
            if (kind != Waiting && kind != Sending) continue;
            --summary->counts[kind];
            report.stage = paused ? Stage::Deferred : Stage::Stopped;
            ++summary->counts[group(report.stage)];
        }
        title->accessibleName = failed ? "Sending stopped" : paused ? "Sending paused" :
            summary->counts[Review] ? "Delivery complete with issues" : "Reporting complete";
        table->empty = failed ? "Check your SMTP settings and try again" :
            paused ? "The SMTP profile is paused" : "No reports to send";
    }

    bool covers(const core::ReportFormLink& link) const {
        if (!link.rejected) return messages.contains(link.msg_id);
        const auto it = index.find(link.target_id);
        return it != index.end() && table->reports[it->second].report.stage == Stage::Rejected;
    }
    bool empty() const { return messages.empty(); }
    nuski::Signal<int64_t> rejectedSelected;
    Button* collapse = nullptr;
    DeliveryOverview* summary = nullptr;
private:
    Label* title = nullptr;
    DeliveryTable* table = nullptr;
    std::unordered_map<int64_t, std::size_t> index;
    std::unordered_set<int64_t> messages;
    std::size_t activeRow = 0;
};

void AppShell::buildProgressButton(nuski::ui::FlexBox& toolbar) {
    progress_btn_ = &toolbar.emplace<ProgressButton>();
    keep(progress_btn_->clicked.connect(nuski::WeakRef<AppShell>(*this),
        [](AppShell& self) { self.showProgress(!self.progress_expanded_); }));
}

void AppShell::buildDeliveryView(nuski::ui::FlexBox& parent) {
    delivery_ = &parent.emplace<DeliveryView>(loop_);
    keep(delivery_->rejectedSelected.connect(nuski::WeakRef<AppShell>(*this), &AppShell::selectReportForm));
    keep(delivery_->collapse->clicked.connect(nuski::WeakRef<AppShell>(*this),
        [](AppShell& self) { self.showProgress(false); }));
}

void AppShell::showProgress(bool expanded) {
    progress_expanded_ = expanded;
    delivery_->visible = expanded;
    welcome_->visible = !expanded && triage_->allSummaries().empty();
    main_splitter_->visible = !expanded && !triage_->allSummaries().empty();
    updateWorkflow();
    if (ctx_.window) ctx_.window->requestFrame();
}

void AppShell::startProgress() {
    progress_running_ = true;
    inspector_->setDispatchBusy(true);
    delivery_->reset();
    delivery_forms_.clear();
    progress_btn_->visible = true;
    showProgress(true);
    updateProgress();
}

void AppShell::updateProgress() {
    delivery_->refresh(progress_running_);
    static_cast<ProgressButton*>(progress_btn_)->counts = delivery_->summary->counts;
    progress_btn_->tooltip = delivery_->summary->value;
    if (ctx_.window) ctx_.window->requestFrame();
}

void AppShell::finishProgress(const cli::BatchDispatchSummary& summary) {
    progress_running_ = false;
    delivery_->finish(summary);
    updateProgress();
}

void AppShell::updateDeliveryForms(const std::vector<core::RowSummary>& rows) {
    delivery_forms_.clear();
    if (!delivery_ || delivery_->empty()) return;
    for (const auto& row : rows) {
        if (row.archived || row.state == core::MessageState::Ignored) continue;
        for (const auto& link : row.forms) {
            if (delivery_->covers(link)) delivery_forms_.push_back(link);
        }
    }
}

void AppShell::enqueueDelivery(DeliveryEvent event) {
    {
        std::lock_guard lock(pending_mu_);
        pending_delivery_.push_back(std::move(event));
    }
    scheduleCoalescedFlush();
}

void AppShell::applyDeliveryEvents(std::vector<DeliveryEvent> events) {
    for (auto& event : events) {
        if (auto* progress = std::get_if<cli::ReportProgress>(&event)) {
            if (!progress_running_) {
                dispatch_hint_ = "Sending approved reports. Keep SpamSheriff open.";
                startProgress();
                updateStatusBar();
            }
            delivery_->apply(std::move(*progress));
        } else {
            handleBatchComplete(std::get<cli::BatchDispatchSummary>(event));
        }
    }
    if (progress_running_) updateProgress();
}

} // namespace spamsheriff::ui
