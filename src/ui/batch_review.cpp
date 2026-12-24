#include "ui/tool_dialog.h"
#include "core/sanitize.h"
#include <algorithm>

namespace spamsheriff::ui {
namespace {
using namespace nuski::ui;
using Set = std::unordered_set<int64_t>;

std::string privacyReport(cli::EngineFacade& engine, const core::TargetRecord& target, int64_t profile) {
    const auto form = target.contact_kind == core::ContactKind::WebformDossier || engine.needsReportForm(target);
    std::string draft;
    if (form) {
        auto evidence = engine.buildFormForTarget(target.id);
        draft = evidence.description + "\n" + evidence.redacted_email;
    } else {
        auto arf = engine.buildArfForTarget(target.id, {}, true, false, profile);
        if (!arf.ok) return "Preview unavailable. Check the original message.";
        draft = arf.part1_brief + "\n" + arf.part2_feedback_report + "\n" + arf.part3_payload;
        if (arf.pii_in_signed_region) draft = "Sensitive information may remain in signed content.\n" + draft;
    }
    const auto lower = core::toLowerAscii(draft);
    std::string issues;
    auto check = [&](const std::string& value) {
        if (!value.empty() && lower.find(core::toLowerAscii(value)) != lower.npos)
            issues += "Visible identity / " + value + "\n";
    };
    for (const auto& id : engine.listUserIdentities()) {
        check(id.email_lower);
        check(id.display_name);
        for (const auto& alias : id.aliases)
            check(alias);
    }
    if (lower.find("message-id:") != lower.npos) issues += "Message IDs may identify individual messages.\n";
    if (lower.find('?') != lower.npos && lower.find("http") != lower.npos)
        issues += "Check URLs for personal tracking parameters.\n";
    return "Text check only. Inspect encoded content and links yourself.\n" + issues + "\nRecipient / " +
           target.abuse_contact + "\n\n" + draft;
}

class BatchReview final : public ToolDialog {
public:
    BatchReview(cli::EngineFacade& engine, const TriageView& triage, int64_t profile, bool retry,
                std::function<void(cli::EngineFacade::Selection)> send)
        : ToolDialog("batch", "Review delivery"), engine_(engine), profile_(profile),
          items_(engine.reviewBatch(retry)) {
        auto weak = nuski::WeakRef<BatchReview>(*this);
        for (const auto& r : triage.queueTable().visibleSummaries())
            visible_.insert(r.msg_id);
        for (const auto& t : items_) {
            selected_.insert(t.id);
            ++counts_[core::toLowerAscii(t.abuse_contact)];
        }
        auto cases = engine.store().listCases(false);
        std::unordered_map<std::string, std::string> prior;
        auto key = [](const auto& r) { return core::toLowerAscii(r.address) + "\n" + r.campaign; };
        for (const auto& r : cases)
            if (!r.campaign.empty() && (r.submitted || r.delivery == "ACCEPTED"))
                prior.try_emplace(key(r), "Same campaign reported in message #" + std::to_string(r.message) +
                                              (r.ticket.empty() ? "" : " / ticket " + r.ticket) +
                                              ". Consider following up in Cases.\n");
        for (const auto& r : cases)
            if (!r.campaign.empty() && prior.contains(key(r))) followup_[r.target] = prior.at(key(r));
        excluded_ = cases.size() > items_.size() ? cases.size() - items_.size() : 0;
        for (const auto& r : cases) {
            if (selected_.contains(r.target)) continue;
            if (exclusions_.size() > 48000) {
                exclusions_ += "\nSee Cases for additional recipients.";
                break;
            }
            exclusions_ += "#" + std::to_string(r.message) + " / " + r.provider + " / " + r.address + " / " +
                           (r.archived                 ? "Archived"
                            : r.submitted              ? "Form submitted"
                            : r.delivery == "APPROVED" ? "Blocked by policy or existing delivery"
                                                       : r.delivery) +
                           "\n";
        }
        auto& top = line(body);
        button(top, "all", "All eligible", [this] { choose(false); });
        button(top, "visible", "In this view", [this] { choose(true); });
        button(top, "clear", "Clear", [this] {
            selected_.clear();
            refresh();
        });
        toggle_ = button(top, "toggle", "Toggle recipient", [this] { toggle(table_->selectedRow()); });
        auto* excluded = button(top, "excluded", "View exclusions", [this] {
            table_->clearSelection();
            preview_->setText(toSafeAsciiMultiline(exclusions_));
        });
        excluded->states.enabled = !exclusions_.empty();
        label(body,
              "Repeated addresses may be grouped into digests. Holds, submitted forms, archived mail and "
              "uncertain deliveries stay out. Final policy checks still apply.",
              13);
        table_ = &body.emplace<Table>();
        table_->semanticId = "batch/list";
        table_->accessibleName = "Eligible recipients";
        table_->sensitiveData = true;
        table_->flexGrow = 1;
        table_->minSize.height = 118;
        table_->setColumns({{"send", "Include", 80, 60, false, false},
                            {"msg", "Mail", 74, 55, false, false},
                            {"addr", "Recipient", 304, 150, false, false},
                            {"reason", "Status", 138, 90, false, false},
                            {"repeat", "Same address", 136, 110, false, false},
                            {"filter", "In view", 90, 64, false, false}});
        preview_ = reader(body, "privacy", "Privacy check and selected report preview");
        preview_->preferred.height = 120;
        keep(table_->selectionChanged.connect(weak, [](BatchReview& d, size_t i) {
            d.toggle_->states.enabled = i < d.items_.size();
            d.preview_->setText(i < d.items_.size()
                                    ? toSafeAsciiMultiline(d.followup_[d.items_[i].id] +
                                                           privacyReport(d.engine_, d.items_[i], d.profile_))
                                    : "");
        }));
        keep(table_->rowActivated.connect(weak, [](BatchReview& d, size_t i) { d.toggle(i); }));
        button(buttonBar, "cancel", "Cancel", [this] { reject(); });
        confirm_ = button(
            buttonBar, "confirm", "Send selected",
            [this, send = std::move(send)] {
                if (selected_.empty()) return;
                auto selection = std::make_shared<const Set>(selected_);
                send(std::move(selection));
                accept();
            },
            true);
        refresh();
    }

private:
    void choose(bool onlyVisible) {
        selected_.clear();
        for (const auto& t : items_)
            if (!onlyVisible || visible_.contains(t.msg_id)) selected_.insert(t.id);
        refresh();
    }
    void toggle(size_t i) {
        if (i >= items_.size()) return;
        auto id = items_[i].id;
        if (!selected_.erase(id)) selected_.insert(id);
        refresh(i);
    }
    void refresh(size_t focus = 0) {
        size_t hidden = 0;
        std::vector<std::vector<std::string>> rows;
        for (const auto& t : items_) {
            bool in = visible_.contains(t.msg_id), chosen = selected_.contains(t.id);
            if (!in && chosen) ++hidden;
            rows.push_back({chosen ? "Yes" : "No", "#" + std::to_string(t.msg_id),
                            toSafeAsciiLine(t.abuse_contact), std::string(core::toString(t.decision_state)),
                            std::to_string(counts_[core::toLowerAscii(t.abuse_contact)]), in ? "Yes" : "No"});
        }
        table_->clearSelection();
        table_->setRows(std::move(rows));
        if (focus < items_.size()) table_->selectRow(focus);
        feedback(std::to_string(selected_.size()) + " of " + std::to_string(items_.size()) + " selected / " +
                 std::to_string(hidden) + " outside view / " + std::to_string(excluded_) + " ineligible");
        confirm_->states.enabled = !selected_.empty();
        confirm_->accessibleName = "Send selected (" + std::to_string(selected_.size()) + ")";
    }
    cli::EngineFacade& engine_;
    int64_t profile_;
    std::vector<core::TargetRecord> items_;
    std::string exclusions_;
    size_t excluded_ = 0;
    std::unordered_map<int64_t, std::string> followup_;
    Set selected_, visible_;
    std::unordered_map<std::string, size_t> counts_;
    Table* table_{};
    Editor* preview_{};
    Button *toggle_{}, *confirm_{};
};

class PrivacyDialog final : public ToolDialog {
public:
    explicit PrivacyDialog(std::string text) : ToolDialog("privacy", "Privacy inspector") {
        reader(body, "report", "Identity matches and draft")->setText(toSafeAsciiMultiline(text));
        feedback("Match check for configured addresses and names. Check form fields separately.");
        done();
    }
};
} // namespace
void AppShell::openBatchReview(int64_t profile, bool retry) {
    auto review = std::make_unique<BatchReview>(
        engine_, *triage_, profile, retry, [this, profile, retry](cli::EngineFacade::Selection selected) {
            if (progress_running_ || selectedSmtpProfileId() != profile) {
                showToast("Review again", "The sending account or delivery state changed.");
                return;
            }
            dispatch_hint_ =
                "Sending " + std::to_string(selected->size()) + " selected reports. Keep SpamSheriff open.";
            sending_button_ = retry ? resume_failed_btn_ : send_batch_btn_;
            sending_button_->setLoading(true);
            startProgress();
            updateStatusBar();
            engine_.sendReviewed(profile, retry, std::move(selected));
        });
    push(std::move(review), ctx_);
}

void AppShell::openPrivacy() {
    auto t = inspector_->selectedTarget();
    if (!t) {
        showToast("Choose a recipient", "Select a recipient in Report first.");
        return;
    }
    push(std::make_unique<PrivacyDialog>(privacyReport(engine_, *t, selectedSmtpProfileId())), ctx_);
}
} // namespace spamsheriff::ui
