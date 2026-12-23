#include "ui/app_shell.h"

#include <algorithm>
#include <functional>

namespace spamsheriff::ui {
namespace {

using namespace nuski::ui;

class ArchiveDialog final : public ModalDialog {
    struct Entry {
        int64_t id;
        std::string caption;
        bool partial;
        bool selected;
    };
    static constexpr std::size_t pageSize = 6;

public:
    using Commit = std::function<bool(std::vector<int64_t>, std::string&)>;
    ArchiveDialog(const QueueTableView& queue, bool archive, Commit commit)
        : ModalDialog(archive ? "Archive messages" : "Restore messages"),
          action_(archive ? "Archive" : "Restore"), commit_(std::move(commit)) {
        semanticId = "archive";
        states.focusable = false;
        preferred = {700.f, 506.f};
        body.gap = 8.f;
        const auto selected = queue.selectedMessageId();
        std::size_t partialCount = 0;
        for (const auto& row : queue.visibleSummaries()) {
            if (row.sending_count || row.archived == archive) continue;
            const bool partial = row.sent_count && row.sent_count < row.target_count;
            if (partial) ++partialCount;
            if (selected == row.msg_id) offset_ = entries_.size() / pageSize * pageSize;
            auto caption = "#" + std::to_string(row.msg_id) + "     " + std::to_string(row.sent_count) +
                "/" + std::to_string(row.target_count) + " sent     " + toSafeAsciiLine(row.subject_utf8);
            entries_.push_back({row.msg_id, std::move(caption), partial, selected == row.msg_id});
        }
        auto& help = body.emplace<Label>(archive ?
            "Move selected messages to Archived and skip all remaining sends and retries. Report history stays intact." :
            "Return selected messages to the queue with their original decisions. Approved reports become eligible for sending again.",
            14.f, true);
        help.wordWrap = true;
        help.flexShrink = 0;

        auto& tools = body.emplace<FlexBox>(Direction::Row, 8.f);
        tools.flexShrink = 0;
        const auto weak = nuski::WeakRef<ArchiveDialog>(*this);
        auto button = [&](FlexBox& bar, std::string name, std::string id, auto handler) {
            auto& b = bar.emplace<Button>(std::move(name), ButtonVariant::Outline);
            b.buttonSize = ButtonSize::Compact;
            b.semanticId = "archive/" + id;
            keep(b.clicked.connect(weak, handler));
            return &b;
        };
        button(tools, "All in view (" + std::to_string(entries_.size()) + ")", "all",
               [](ArchiveDialog& self) { self.select(true, false); });
        auto* partial = button(tools, "Partly sent (" + std::to_string(partialCount) + ")", "partial",
               [](ArchiveDialog& self) { self.select(true, true); });
        partial->states.enabled = partialCount > 0;
        partial->tooltip = "Select just the messages with some reports sent and other targets still open.";
        button(tools, "Clear", "clear", [](ArchiveDialog& self) { self.select(false, false); });

        body.emplace<Divider>();
        for (std::size_t i = 0; i < std::min(entries_.size(), pageSize); ++i) {
            auto& box = body.emplace<CheckBox>();
            box.semanticId = "archive/row/" + std::to_string(i);
            box.sensitiveData = true;
            box.allowElide = true;
            keep(box.toggled.connect(weak, [i](ArchiveDialog& self, bool checked) {
                if (self.syncing_ || self.offset_ + i >= self.entries_.size()) return;
                self.entries_[self.offset_ + i].selected = checked;
                self.count();
            }));
            boxes_.push_back(&box);
        }
        body.emplace<FlexBox>(Direction::Column).flexGrow = 1;
        auto& pages = body.emplace<FlexBox>(Direction::Row, 8.f);
        pages.visible = entries_.size() > pageSize;
        pages.align = Align::Center;
        pages.flexShrink = 0;
        previous_ = button(pages, "Previous", "previous", [](ArchiveDialog& self) {
            self.offset_ -= pageSize;
            self.refresh();
        });
        page_ = &pages.emplace<Label>("", 13.f, true);
        page_->flexGrow = 1;
        next_ = button(pages, "Next", "next", [](ArchiveDialog& self) {
            self.offset_ += pageSize;
            self.refresh();
        });

        status_ = &buttonBar.emplace<Label>("", 14.f, true);
        status_->semanticId = "archive/status";
        status_->allowElide = true;
        status_->flexGrow = 1;
        auto& cancel = buttonBar.emplace<Button>("Cancel", ButtonVariant::Outline);
        cancel.semanticId = "archive/cancel";
        keep(cancel.clicked.connect(nuski::WeakRef<ModalDialog>(*this), &ModalDialog::reject));
        confirm_ = &buttonBar.emplace<Button>(action_, ButtonVariant::Primary);
        confirm_->semanticId = "archive/confirm";
        keep(confirm_->clicked.connect(weak, [](ArchiveDialog& self) {
            std::vector<int64_t> ids;
            for (const auto& entry : self.entries_) if (entry.selected) ids.push_back(entry.id);
            if (ids.empty()) return;
            std::string error;
            if (self.commit_(std::move(ids), error)) self.accept();
            else self.status_->accessibleName = self.status_->tooltip = std::move(error);
        }));
        refresh();
    }

private:
    void select(bool checked, bool onlyPartial) {
        for (auto& entry : entries_) entry.selected = checked && (!onlyPartial || entry.partial);
        refresh();
    }
    void count() {
        const auto n = std::count_if(entries_.begin(), entries_.end(), [](const Entry& e) { return e.selected; });
        status_->accessibleName = std::to_string(n) + " selected";
        status_->tooltip.clear();
        confirm_->states.enabled = n > 0;
        confirm_->accessibleName = action_ + " (" + std::to_string(n) + ")";
    }
    void refresh() {
        syncing_ = true;
        for (std::size_t i = 0; i < boxes_.size(); ++i) {
            auto& box = *boxes_[i];
            box.visible = offset_ + i < entries_.size();
            if (!box.visible) continue;
            const auto& entry = entries_[offset_ + i];
            box.accessibleName = box.tooltip = entry.caption;
            box.setChecked(entry.selected);
        }
        syncing_ = false;
        page_->accessibleName = std::to_string(offset_ + 1) + " to " +
            std::to_string(std::min(offset_ + pageSize, entries_.size())) + " of " + std::to_string(entries_.size());
        previous_->states.enabled = offset_ > 0;
        next_->states.enabled = offset_ + pageSize < entries_.size();
        count();
    }

    std::string action_;
    Commit commit_;
    std::vector<Entry> entries_;
    std::vector<CheckBox*> boxes_;
    std::size_t offset_ = 0;
    bool syncing_ = false;
    Label *page_ = nullptr, *status_ = nullptr;
    Button *previous_ = nullptr, *next_ = nullptr, *confirm_ = nullptr;
};

} // namespace

void AppShell::openArchiveDialog() {
    if (progress_running_) {
        showToast("Reports in progress", "Wait for delivery to finish before archiving messages.");
        return;
    }
    if (progress_expanded_) showProgress(false);
    const auto& queue = triage_->queueTable();
    if (queue.visibleSummaries().empty()) {
        showToast("No messages", "Choose a queue with messages first.");
        return;
    }
    if (std::ranges::all_of(queue.visibleSummaries(), [](const auto& row) { return row.sending_count; })) {
        showToast("Reports in progress", "No messages in this view can be archived until delivery finishes.");
        return;
    }
    const bool archive = triage_->activeFilter() != TriageView::kFilterArchived;
    push(std::make_unique<ArchiveDialog>(queue, archive,
        [this, archive](std::vector<int64_t> ids, std::string& error) {
            if (!engine_.setMessagesArchived(ids, archive, &error)) return false;
            const auto n = ids.size();
            last_action_ = UndoArchive{std::move(ids), archive};
            showUndoBanner(std::string(archive ? "Archived " : "Restored ") + std::to_string(n) +
                           (n == 1 ? " message." : " messages."));
            refreshNow();
            return true;
        }), ctx_);
}

} // namespace spamsheriff::ui
