#include "ui/tool_dialog.h"
#include "ui/statistics_graphics.h"
#include <algorithm>
#include "core/paths.h"
#include <ctime>
#include <map>
#include <set>

namespace spamsheriff::ui {
namespace {
using namespace nuski::ui;
using std::to_string;

std::string rate(size_t n, size_t total) {
    return total ? to_string((100 * n + total / 2) / total) + "%" : "-";
}

class ResultsTable final : public TableView {
public:
    std::vector<float> fractions;
    void paint(Painter& p, UiContext& ctx) override {
        TableView::paint(p, ctx);
        if (fractions.empty()) return;
        const auto column = headerCellBounds(3);
        const RectF area{bounds.x, bounds.y + kHeaderHeight, bounds.width - 10, bounds.height - kHeaderHeight};
        if (area.empty()) return;
        p.pushClip(ctx.physical(area));
        const auto color = statistics::seriesColor(1, ctx.theme.surface);
        auto tint = color;
        tint.a = 39;
        const auto track = nuski::blend(tint, ctx.theme.surfaceSunken);
        auto [first, last] = visibleRowRange();
        for (auto i = first; i < std::min(last, fractions.size()); ++i) {
            const RectF bar{column.x + 8, rowBounds(i).y + 11, column.width - 16, 9};
            ctx.fill(p, bar, track, 4);
            if (fractions[i] > 0)
                ctx.fill(p, {bar.x, bar.y, bar.width * fractions[i], 9}, color, 4);
        }
        p.popClip();
    }
};

class Outcomes final : public ToolDialog {
public:
    explicit Outcomes(cli::EngineFacade& engine)
        : ToolDialog("outcomes", "Reporting outcomes"), records_(engine.store().listCases()),
          mail_(engine.listRowSummaries()) {
        auto weak = nuski::WeakRef<Outcomes>(*this);
        auto& head = line(body);
        tabs_ =
            &head.emplace<SegmentedControl>(std::vector<std::string>{"Providers", "Campaigns", "Networks"}, 0);
        tabs_->semanticId = "outcomes/tabs";
        tabs_->accessibleName = "Breakdown";
        range_ =
            choice(head, "period", "Reporting period", {"All dates", "Last 30 days", "Last 90 days"}, 0, 156);
        headline_ = &label(body, "", 16);
        table_ = &body.emplace<ResultsTable>();
        table_->semanticId = "outcomes/list";
        table_->accessibleName = "Reporting activity";
        table_->sensitiveData = true;
        table_->flexGrow = 2;
        table_->minSize.height = 140;
        detail_ = reader(body, "detail", "Selected activity and timeline");
        detail_->preferred.height = 110;
        keep(range_->changed.connect(weak, [](Outcomes& d, size_t) { d.refresh(); }));
        keep(tabs_->changed.connect(weak, [](Outcomes& d, size_t) { d.refresh(); }));
        keep(table_->selectionChanged.connect(weak, [](Outcomes& d, size_t i) {
            if (i < d.details_.size()) d.detail_->setText(toSafeAsciiMultiline(d.details_[i]));
        }));
        std::ranges::sort(mail_, {}, &core::RowSummary::arrived_at);
        export_ = button(buttonBar, "export", "Provider PDF", [this] {
            if (!contextPtr()->window) return;
            nuski::window::FileDialogOptions opts;
            opts.defaultName = "provider-outcomes.pdf";
            opts.title = "Export provider summary";
            opts.filters = {{"PDF", {"pdf"}}};
            auto filename = nuski::window::saveFileDialog(contextPtr()->window, opts);
            if (!filename || filename->empty()) return;
            auto path = core::utf8ToPath(*filename);
            if (path.extension() != ".pdf") path += ".pdf";
            feedback(statistics::saveOutcomes(impact_, since_, path) ? "Saved provider summary."
                                                                     : "Choose a new writable PDF filename.");
        });
        done();
        refresh();
    }

private:
    void refresh() {
        auto n = range_->currentIndex();
        int64_t since = n ? std::time(nullptr) - (n == 1 ? 30 : 90) * 86400 : 0;
        since_ = since;
        impact_ = cases::summarize(records_, mail_, since);
        const auto& impact = impact_;
        export_->states.enabled = !impact.providers.empty();
        const bool networks = tabs_->currentIndex() == 2;
        headline_->accessibleName = to_string(impact.providers.size()) + " providers    /    " +
                                    to_string(impact.recurring) + " of " + to_string(impact.campaigns) +
                                    " campaigns seen again    /    " + to_string(impact.repeated) +
                                    " later messages";
        table_->clearSelection();
        table_->fractions.clear();
        details_.clear();
        std::vector<std::vector<std::string>> rows;
        if (!tabs_->currentIndex()) {
            table_->setColumns({{"name", "Provider", 205, 145, false, false},
                                {"sent", "SMTP", 70, 60, false, false},
                                {"forms", "Forms", 72, 59, false, false},
                                {"chart", "Response rate", 150, 88, false, false},
                                {"response", "Replied", 85, 68, false, false},
                                {"failed", "Rejected", 92, 78, false, false},
                                {"time", "Avg. wait", 94, 82, false, false},
                                {"closed", "Resolved", 90, 76, false, false}});
            for (const auto& p : impact.providers) {
                rows.push_back(
                    {toSafeAsciiLine(p.name), to_string(p.accepted), to_string(p.forms), "",
                     rate(p.acknowledged, p.reports), rate(p.rejected, p.accepted + p.rejected),
                     p.timed ? to_string(p.response_seconds / static_cast<int64_t>(p.timed) / 60) + " min" : "-",
                     to_string(p.resolved)});
                table_->fractions.push_back(
                    p.reports ? static_cast<float>(p.acknowledged) / static_cast<float>(p.reports) : 0.f);
                details_.push_back(
                    p.name + "\n" + to_string(p.reports) + " submitted cases, " + to_string(p.acknowledged) +
                    " with a recorded response, " + to_string(p.pending) + " awaiting a response. " +
                    to_string(p.open) + " open, " + to_string(p.resolved) + " resolved (" +
                    rate(p.resolved, p.reports) + ").\n" + to_string(p.rejected) +
                    " rejected by SMTP. Average wait uses cases with a known send and first response time.");
            }
            feedback("SMTP counts accepted recipients. Responses and resolutions come from case history.");
        } else {
            table_->setColumns({{"key", networks ? "Network or IP" : "Campaign", 190, 144, false, false},
                                {"mail", "Messages", 92, 80, false, false},
                                {"after", "Later", 70, 64, false, false},
                                {"chart", "Later share", 138, 88, false, false},
                                {"first", "First report", 181, 165, false, false},
                                {"last", "Last seen", 181, 165, false, false}});
            struct Group {
                int64_t first = 0;
                std::vector<const core::RowSummary*> rows;
                std::string recipient;
            };
            std::map<std::string, Group> groups;
            std::unordered_map<int64_t, std::string> keys, domains;
            for (auto& m : mail_) {
                if (m.state == core::MessageState::Ignored) continue;
                auto k =
                    networks ? (m.origin_asn ? "AS" + to_string(m.origin_asn) : m.injection_ip) : m.cluster_id;
                if (k.empty()) continue;
                keys[m.msg_id] = k;
                groups[k].rows.push_back(&m);
            }
            for (const auto& r : records_) {
                domains[r.message] = r.domains;
                if (!keys.contains(r.message)) continue;
                auto& g = groups.at(keys.at(r.message));
                auto at = r.delivery == "ACCEPTED" ? r.sent : 0;
                if (!at && r.submitted)
                    for (auto& e : r.history)
                        if (e.action == cases::Action::Submitted) at = e.at;
                if (at && at >= since && (!g.first || at < g.first)) {
                    g.first = at;
                    g.recipient = r.provider + " / message #" + to_string(r.message);
                }
            }
            for (auto& [key, g] : groups) {
                if (!g.first) continue;
                auto later = static_cast<size_t>(
                    std::ranges::count_if(g.rows, [&](auto* r) { return r->arrived_at > g.first; }));
                rows.push_back({toSafeAsciiLine(key), to_string(g.rows.size()), to_string(later), "",
                                "" + cases::timestamp(g.first), cases::timestamp(g.rows.back()->arrived_at)});
                table_->fractions.push_back(static_cast<float>(later) / static_cast<float>(g.rows.size()));
                std::string log = "First report to " + g.recipient + " on " + cases::timestamp(g.first);
                if (later) log += "\nCheck the original case for a follow-up before filing again.";
                std::string previous;
                for (auto* m : g.rows) {
                    auto& sites = domains[m->msg_id];
                    log += "\n" + cases::timestamp(m->arrived_at) + "  #" + to_string(m->msg_id) + "  " +
                           m->injection_ip + "  " + m->from_domain;
                    if (!sites.empty() && previous != sites) {
                        log += "  |  Domains observed: " + sites;
                        previous = sites;
                    }
                }
                details_.push_back(std::move(log));
            }
            feedback("Later arrivals show recurrence. They cannot establish what caused a change.");
        }
        detail_->setText(rows.empty() ? "No qualifying reports for this period." : "");
        table_->setRows(std::move(rows));
        if (!details_.empty()) table_->selectRow(0);
    }
    int64_t since_ = 0;
    cases::Impact impact_;
    Button* export_{};
    std::vector<cases::Record> records_;
    std::vector<core::RowSummary> mail_;
    std::vector<std::string> details_;
    SegmentedControl* tabs_{};
    Choice* range_{};
    Label* headline_{};
    ResultsTable* table_{};
    Editor* detail_{};
};
} // namespace

void AppShell::openOutcomes() {
    push(std::make_unique<Outcomes>(engine_), ctx_);
}
} // namespace spamsheriff::ui
