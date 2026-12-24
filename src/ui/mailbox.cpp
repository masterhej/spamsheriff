#include "ui/tool_dialog.h"
#include <algorithm>
#include <charconv>

namespace spamsheriff::ui {
namespace {
int64_t accountId(store::Store& db) {
    auto saved = db.preference("sync.profile");
    int64_t id = 0;
    std::from_chars(saved.data(), saved.data() + saved.size(), id);
    return id;
}

class Mailbox final : public ToolDialog {
public:
    Mailbox(store::Store& db, AppShell& shell) : ToolDialog("mailbox", "Sync mailbox"), db_(db), shell_(shell) {
        preferred = {734, 440};
        profiles_ = db.listProfiles(core::ProfileKind::Imap);
        if (profiles_.empty()) {
            label(body, "Add an IMAP account in Settings to read messages or provider replies.", 17);
            button(
                buttonBar, "setup", "Set up account",
                [this] {
                    accept();
                    shell_.openSettingsDialog("profiles");
                },
                true);
            done();
            return;
        }
        std::vector<std::string> names;
        size_t selected = 0;
        auto saved = accountId(db_);
        for (auto& p : profiles_) {
            if (p.id == saved) selected = names.size();
            names.push_back(p.label + " / " + p.host);
        }
        auto& top = line(body);
        account_ = choice(top, "profile", "IMAP account", names, selected, 300);
        mode_ = choice(top, "mode", "Folder contents", {"Spam for review", "Provider replies only"},
                       db_.preference("sync.replies") == "1" ? 1 : 0, 225);
        label(body,
              "Enter the exact folder name or select a common folder. Each folder has its own sync position.");
        auto& namesRow = line(body);
        folder_ = field(namesRow, "folder", "IMAP folder");
        folder_->setText(db_.preference("sync.folder"));
        for (auto folder : {"INBOX", "Junk", "Spam", "Replies"})
            button(namesRow, folder, folder, [this, folder] { folder_->setText(folder); });
        auto& schedule = line(body);
        label(schedule, "While SpamSheriff is open");
        auto period = db_.preference("sync.minutes");
        timer_ = choice(schedule, "timer", "Sync schedule", {"Manual only", "Every 15 minutes", "Every hour"},
                        period == "60"   ? 2
                        : period == "15" ? 1
                                         : 0,
                        210);
        label(body, "Use a dedicated folder for replies. Review them under Tools > Cases and replies. Sync "
                    "leaves messages on the server and never submits complaints.");
        button(buttonBar, "save", "Save schedule", [this] { save(false); });
        button(buttonBar, "sync", "Sync now", [this] { save(true); }, true);
        done();
    }

private:
    void save(bool now) {
        const auto name = folder_->text();
        if (name.empty() || name.size() > 512 || cases::safeText(name, 512) != name) {
            feedback("Enter a valid folder name.");
            return;
        }
        auto id = profiles_[account_->currentIndex()].id;
        bool replies = mode_->currentIndex() == 1;
        if (!db_.setPreference("sync.minutes", "0") || !db_.setPreference("sync.profile", std::to_string(id)) ||
            !db_.setPreference("sync.folder", name) || !db_.setPreference("sync.replies", replies ? "1" : "0") ||
            !db_.setPreference("sync.minutes", timer_->currentIndex() == 2   ? "60"
                                               : timer_->currentIndex() == 1 ? "15"
                                                                             : "0")) {
            feedback("Could not save sync settings.");
            return;
        }
        shell_.configureSync();
        if (now) {
            accept();
            shell_.syncMailbox(id, name, replies);
        } else
            feedback("Schedule saved.");
    }
    store::Store& db_;
    AppShell& shell_;
    std::vector<core::ProfileRecord> profiles_;
    Choice *account_{}, *mode_{}, *timer_{};
    Field* folder_{};
};
} // namespace
void AppShell::openMailbox() {
    push(std::make_unique<Mailbox>(engine_.store(), *this), ctx_);
}
void AppShell::configureSync() {
    if (sync_timer_) {
        loop_.cancelTimer(sync_timer_);
        sync_timer_ = 0;
    }
    auto& db = engine_.store();
    const auto minutes = db.preference("sync.minutes");
    if (minutes != "15" && minutes != "60") return;
    auto profile = accountId(db);
    auto folder = db.preference("sync.folder");
    bool replies = db.preference("sync.replies") == "1";
    if (profile <= 0 || folder.empty()) return;
    sync_timer_ = loop_.addTimer((minutes == "60" ? 60 : 15) * 60000, true, [this, profile, folder, replies] {
        if (!syncing_) syncMailbox(profile, folder, replies);
    });
}
void AppShell::syncMailbox(int64_t profile, std::string folder, bool replies) {
    if (syncing_) {
        showToast("Sync in progress", "Wait for the current sync to finish.");
        return;
    }
    syncing_ = true;
    showToast("Checking mailbox", replies ? "Looking for replies." : "Looking for new messages.");
    engine_.syncMailbox(profile, std::move(folder), replies,
                        [poster = poster_, weak = nuski::WeakRef<AppShell>(*this),
                         alive = alive_](bool ok, std::string message) mutable {
                            if (!alive->load()) return;
                            poster.post([weak, ok, message = std::move(message)] {
                                weak.invoke([&](AppShell& self) {
                                    self.syncing_ = false;
                                    self.showToast(
                                        ok ? "Sync finished" : "Sync failed", toSafeAsciiLine(message, 128),
                                        ok ? nuski::ui::ToastSeverity::Info : nuski::ui::ToastSeverity::Warning);
                                    self.refreshNow();
                                });
                            });
                        });
}
} // namespace spamsheriff::ui
