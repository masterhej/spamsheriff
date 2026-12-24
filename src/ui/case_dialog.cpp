#include "ui/tool_dialog.h"
#include "core/paths.h"
#include "core/sanitize.h"
#include "parser/ingest_splitter.h"

#include <algorithm>
#include <fstream>
#include <unordered_set>

namespace spamsheriff::ui {
namespace {
using namespace nuski::ui;
using cases::Action;
class Cases final : public ToolDialog {
public:
    Cases(cli::EngineFacade& engine, AppShell& shell, bool search)
        : ToolDialog("cases", "Cases and search"), engine_(engine), shell_(shell) {
        auto weak = nuski::WeakRef<Cases>(*this);
        auto& header = line(body);
        tabs_ = &header.emplace<SegmentedControl>(std::vector<std::string>{"Cases", "All mail", "Replies"},
                                                  search ? 1 : 0);
        tabs_->semanticId = "cases/tabs";
        tabs_->accessibleName = "Case view";
        query_ = field(header, "search", "Sender, subject, IP, provider, site or ticket");
        button(header, "save_search", "Save search", [this] {
            if (query_->text().empty()) {
                feedback("Type a search to save.");
                return;
            }
            auto& db = engine_.store();
            for (int i = 4; i > 0; --i) {
                auto prior = db.preference("search" + std::to_string(i - 1));
                if (!db.setPreference("search" + std::to_string(i), prior)) {
                    feedback("Could not save.");
                    return;
                }
            }
            recall_ = 0;
            feedback(db.setPreference("search0", query_->text())
                         ? "Saved. Recall cycles through your last five searches."
                         : "Could not save.");
        });
        button(header, "recall", "Recall", [this] {
            auto& db = engine_.store();
            auto saved = db.preference("search" + std::to_string(recall_));
            if (saved.empty()) {
                recall_ = 0;
                saved = db.preference("search0");
            }
            if (saved.empty()) {
                feedback("No saved searches yet.");
                return;
            }
            query_->setText(saved);
            refresh();
            recall_ = (recall_ + 1) % 5;
        });
        auto& panels = body.emplace<Box>(Direction::Row, 12.f);
        panels.flexGrow = 1;
        table_ = &panels.emplace<Table>();
        table_->preferred.width = 435;
        table_->flexGrow = 1;
        table_->minSize.width = 340;
        table_->semanticId = "cases/list";
        table_->accessibleName = "Messages and provider cases";
        table_->sensitiveData = true;
        auto& right = panels.emplace<Box>(Direction::Column, 6.f);
        right.flexGrow = 1;
        right.preferred.width = 395;
        title_ = &label(right, "", 16);
        title_->wordWrap = false;
        title_->allowElide = true;
        preview_ = reader(right, "timeline", "History and selected reply");
        review_ = &line(body);
        back_ = button(*review_, "back", "Previous", [this] {
            if (cursor_) {
                --cursor_;
                updateCandidates();
                refresh();
            }
        });
        next_ = button(*review_, "next", "Next", [this] {
            if (cursor_ + 1 < inbox_.size()) {
                ++cursor_;
                updateCandidates();
                refresh();
            }
        });
        count_ = &label(*review_, "", 13);
        count_->flexGrow = 1;
        count_->allowElide = true;
        count_->wordWrap = false;
        button(*review_, "paste", "Paste reply", [this] { import(contextPtr()->paste()); });
        button(*review_, "file", "Import .eml", [this] {
            if (!contextPtr()->window) return;
            nuski::window::FileDialogOptions opts;
            opts.title = "Open provider reply";
            opts.filters = {{"Email", {"eml"}}};
            auto paths = nuski::window::openFileDialog(contextPtr()->window, opts);
            if (paths.empty()) return;
            std::ifstream in(core::utf8ToPath(paths.front()), std::ios::binary | std::ios::ate);
            if (!in || in.tellg() <= 0 || in.tellg() > static_cast<std::streamoff>(parser::kMaxRawMessageBytes)) {
                feedback("Choose a readable .eml up to 25 MB.");
                return;
            }
            std::string raw(static_cast<size_t>(in.tellg()), '\0');
            in.seekg(0);
            if (in.read(raw.data(), static_cast<std::streamsize>(raw.size()))) import(raw);
        });
        discard_ = button(*review_, "discard", "Discard", [this] {
            if (cursor_ < inbox_.size() && engine_.store().discardReply(inbox_[cursor_].id)) {
                reload();
                feedback("Reply removed.");
            }
        });
        edit_ = &line(body);
        action_ = choice(*edit_, "outcome", "Case update",
                         {"Note", "Acknowledged", "Investigating", "Needs evidence", "Resolved", "Closed"});
        ticket_ = field(*edit_, "ticket", "Provider ticket");
        note_ = field(*edit_, "note", "Optional note");
        apply_ = button(*edit_, "apply", "Save update", [this] { save(); }, true);
        reopen_ = button(buttonBar, "reopen", "Reopen form", [this] {
            if (selected_ && engine_.recordCase(selected_->target, Action::Reopened)) {
                reload();
                feedback("Form reopened. Prior email decisions apply again.");
            }
        });
        jump_ = button(buttonBar, "view", "View message", [this] { jump(); });
        done();
        keep(query_->changed.connect(weak, [](Cases& d, const auto&) { d.refresh(); }));
        keep(tabs_->changed.connect(weak, [](Cases& d, size_t) { d.refresh(); }));
        keep(table_->selectionChanged.connect(weak, [](Cases& d, size_t i) { d.select(i); }));
        keep(table_->rowActivated.connect(weak, [](Cases& d, size_t) { d.jump(); }));
        initialFocus = nuski::WeakRef<Widget>(*query_);
        reload();
    }

private:
    void import(std::string_view raw) {
        auto r = cases::parseReply(raw);
        if (!r) {
            feedback("Provide the original reply with headers.");
            return;
        }
        if (!engine_.store().queueReply(*r)) {
            feedback("Duplicate reply or storage error.");
            return;
        }
        cursor_ = inbox_.size();
        reload();
    }
    void reload() {
        selected_ = nullptr;
        records_ = engine_.store().listCases();
        inbox_ = engine_.store().pendingReplies();
        if (cursor_ >= inbox_.size()) cursor_ = 0;
        std::unordered_set<int64_t> has_target;
        for (const auto& r : records_)
            has_target.insert(r.message);
        for (const auto& m : engine_.listRowSummaries()) {
            if (!has_target.contains(m.msg_id)) {
                auto& r = records_.emplace_back();
                r.message = m.msg_id;
                r.subject = m.subject_utf8;
                r.ip = m.injection_ip;
                r.campaign = m.cluster_id;
                r.archived = m.archived;
                r.delivery = "No contacts";
            }
            const std::string& primary_sender = !m.from_address.empty() ? m.from_address : m.from_domain;
            sender_display_[m.msg_id] = primary_sender;
            senders_[m.msg_id] = core::toLowerAscii(
                !m.from_address.empty() && !m.from_domain.empty() &&
                        core::toLowerAscii(m.from_address).find(core::toLowerAscii(m.from_domain)) == std::string::npos
                    ? (m.from_address + " " + m.from_domain)
                    : primary_sender);
        }
        updateCandidates();
        refresh();
    }
    void updateCandidates() {
        candidates_.clear();
        if (!inbox_.empty() && cursor_ < inbox_.size()) {
            candidates_ = inbox_[cursor_].candidates(records_);
        }
    }
    void refresh() {
        selected_ = nullptr;
        const auto mode = tabs_->currentIndex();
        review_->visible = mode == 2;
        edit_->visible = mode != 1;
        apply_->accessibleName = mode == 2 ? "Attach reply" : "Save update";
        back_->states.enabled = cursor_ > 0;
        next_->states.enabled = cursor_ + 1 < inbox_.size();
        discard_->states.enabled = !inbox_.empty();
        count_->accessibleName = inbox_.empty() ? "Import a reply to match it"
                                                : std::to_string(cursor_ + 1) + " of " +
                                                      std::to_string(inbox_.size()) + " replies / " +
                                                      std::to_string(candidates_.size()) + " suggested cases";
        shown_.clear();
        const auto q = core::toLowerAscii(query_->text());
        std::unordered_set<int64_t> added;
        for (const auto& r : records_) {
            if (mode != 1 && !r.target) continue;
            if (!q.empty() && !r.matches(q) && senders_[r.message].find(q) == std::string::npos) continue;
            if (mode == 1 && !added.insert(r.message).second) continue;
            shown_.push_back(&r);
        }
        auto suggested = [&](const auto* r) {
            return std::ranges::find(candidates_, r->target) != candidates_.end();
        };
        if (mode == 2) std::stable_partition(shown_.begin(), shown_.end(), suggested);
        std::vector<std::vector<std::string>> data;
        for (const auto* r : shown_)
            data.push_back(
                {"#" + std::to_string(r->message), toSafeAsciiLine(mode == 1 ? r->subject : r->provider),
                 toSafeAsciiLine(mode == 1 ? sender_display_[r->message]
                                           : (mode == 2 && suggested(r) ? "Match / " : "") + r->status())});
        table_->setColumns({{"id", "Mail", 62, 50, false, false},
                            {"name", mode == 1 ? "Subject" : "Provider", 176, 112, false, false},
                            {"state", mode == 1 ? "Sender" : "Status", 164, 94, false, false}});
        table_->clearSelection();
        table_->setRows(std::move(data));
        if (!shown_.empty() && (mode != 2 || (candidates_.size() == 1 && suggested(shown_.front()))))
            table_->selectRow(0);
        else
            select(Table::kNone);
        feedback(mode == 2 ? "Verify sender and select the correct case before attaching."
                           : std::to_string(shown_.size()) + (shown_.size() == 1 ? " result / " : " results / ") +
                                 std::to_string(inbox_.size()) +
                                 (inbox_.size() == 1 ? " reply awaiting review" : " replies awaiting review"));
    }
    void select(size_t i) {
        selected_ = i < shown_.size() ? shown_[i] : nullptr;
        auto* r = selected_;
        const bool reply = tabs_->currentIndex() == 2;
        jump_->states.enabled = r;
        reopen_->visible = r && r->submitted && !reply && edit_->visible;
        apply_->states.enabled = r && r->target && (!reply || !inbox_.empty());
        ticket_->setText(r ? r->ticket : "");
        note_->setText("");
        action_->select(0);
        title_->accessibleName =
            r ? toSafeAsciiLine("#" + std::to_string(r->message) + "  /  " + r->subject) : "Select a case";
        std::string text;
        if (reply && !inbox_.empty()) {
            auto& item = inbox_[cursor_];
            text = (item.bounce ? "Delivery notice" : "Unverified reply") + std::string(" from ") + item.sender +
                   "\n" + item.subject + "\n\n" + item.excerpt + "\n\n";
        }
        if (r) {
            text += r->address + "\n" + sender_display_[r->message] + "\n" + r->ip + "\n" + r->domains + "\n";
            if (r->archived) text += "Archived / excluded from sending\n";
            if (r->target)
                text += "\nEmail / " + r->delivery + (r->sent ? "  " + cases::timestamp(r->sent) : "") + "\n";
            for (const auto& e : r->history) {
                text += "\n" + cases::timestamp(e.at) + "  " + cases::labels[static_cast<size_t>(e.action)] +
                        " " + e.ticket + "\n";
                if (!e.note.empty()) text += e.note + "\n";
                if (!e.reply.empty()) text += e.reply + "\n";
            }
        } else if (text.empty())
            text = "Search your messages or import a provider reply under Replies.";
        preview_->setText(toSafeAsciiMultiline(text));
    }
    void save() {
        if (!selected_) return;
        const bool attach = tabs_->currentIndex() == 2;
        if (attach && inbox_.empty()) return;
        auto action = static_cast<Action>(action_->currentIndex());
        if (!attach && action == Action::Note && note_->text().empty() && ticket_->text() == selected_->ticket) {
            feedback("Enter a note, ticket or change the outcome.");
            return;
        }
        if (!engine_.recordCase(selected_->target, action, ticket_->text(), note_->text(),
                                attach ? inbox_[cursor_].id : 0)) {
            feedback("Could not save. Check lengths or refresh Cases.");
            return;
        }
        const auto target = selected_->target;
        reload();
        if (!attach)
            for (size_t i = 0; i < shown_.size(); ++i)
                if (shown_[i]->target == target) table_->selectRow(i);
        feedback(attach ? "Reply attached." : "Case updated.");
    }
    void jump() {
        if (!selected_) return;
        auto& view = shell_.triageView();
        view.setActiveFilter(std::string(selected_->archived ? view.kFilterArchived : view.kFilterAll));
        view.queueTable().selectMessageId(selected_->message);
        shell_.inspectorTabs().selectTab("targets");
        accept();
    }
    cli::EngineFacade& engine_;
    AppShell& shell_;
    SegmentedControl* tabs_{};
    Table* table_{};
    Field *query_{}, *ticket_{}, *note_{};
    Editor* preview_{};
    Button *apply_{}, *back_{}, *next_{}, *discard_{}, *reopen_{}, *jump_{};
    Box *review_{}, *edit_{};
    Label *count_{}, *title_{};
    Choice* action_{};
    std::vector<cases::Record> records_;
    std::vector<cases::Reply> inbox_;
    std::vector<int64_t> candidates_;
    std::unordered_map<int64_t, std::string> senders_;
    std::unordered_map<int64_t, std::string> sender_display_;
    std::vector<const cases::Record*> shown_;
    const cases::Record* selected_{};
    size_t cursor_ = 0, recall_ = 0;
};
} // namespace
void AppShell::openCases(bool search) {
    if (progress_expanded_) showProgress(false);
    push(std::make_unique<Cases>(engine_, *this, search), ctx_);
}
} // namespace spamsheriff::ui
