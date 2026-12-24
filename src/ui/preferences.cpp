#include "ui/tool_dialog.h"
#include <nuski/desktop/dbus_session.h>
#include <nuski/desktop/notification.h>
#include <nuski/desktop/tray.h>

namespace spamsheriff::ui {
namespace {
class Preferences final : public ToolDialog {
public:
    Preferences(AppShell& shell, store::Store& db) : ToolDialog("preferences", "Preferences") {
        preferred = {740, 476};
        auto& layout = line(body);
        label(layout, "Layout");
        auto* density = choice(layout, "spacing", "Interface spacing", {"Compact", "Comfortable"},
                               db.preference("spacing") == "wide", 166);
        label(layout, "Menu language");
        auto* language = choice(layout, "language", "Menu language", {"English", "Español"},
                                db.preference("language") == "es", 152);
        label(body, "Shortcuts and menu language apply the next time you start SpamSheriff. Other changes apply "
                    "immediately.");
        auto& shortcuts = line(body);
        label(shortcuts, "Search");
        auto* search = choice(shortcuts, "search", "Search shortcut", {"Ctrl+F", "Ctrl+G", "Off"},
                              db.preference("key.search") == "G"     ? 1
                              : db.preference("key.search") == "off" ? 2
                                                                     : 0,
                              122);
        label(shortcuts, "Cases");
        auto* cases = choice(shortcuts, "cases", "Cases shortcut", {"Ctrl+J", "Ctrl+L", "Off"},
                             db.preference("key.cases") == "L"     ? 1
                             : db.preference("key.cases") == "off" ? 2
                                                                   : 0,
                             122);
        auto& desktop = line(body);
        auto* notices =
            choice(desktop, "notices", "Desktop notifications", {"No notifications", "Notify after reporting"},
                   db.preference("notify") == "1", 230);
        auto* tray = choice(desktop, "tray", "Tray icon", {"Hide tray icon", "Show tray icon"},
                            db.preference("tray") == "1", 185);
        label(body,
              "Desktop features depend on system support. Notifications contain no message or recipient details. "
              "Closing the main window still exits the app.",
              13);
        button(
            buttonBar, "save", "Save",
            [=, &db, &shell, this] {
                if (!db.setPreference("spacing", density->currentIndex() ? "wide" : "compact") ||
                    !db.setPreference("language", language->currentIndex() ? "es" : "en") ||
                    !db.setPreference("key.cases", cases->currentIndex() == 1   ? "L"
                                                   : cases->currentIndex() == 2 ? "off"
                                                                                : "J") ||
                    !db.setPreference("key.search", search->currentIndex() == 1   ? "G"
                                                    : search->currentIndex() == 2 ? "off"
                                                                                  : "F") ||
                    !db.setPreference("notify", notices->currentIndex() ? "1" : "0") ||
                    !db.setPreference("tray", tray->currentIndex() ? "1" : "0")) {
                    feedback("Could not save settings.");
                    return;
                }
                shell.applyPreferences();
                feedback("Preferences saved.");
            },
            true);
        done();
    }
};

class Tutorial final : public ToolDialog {
public:
    explicit Tutorial(AppShell& shell) : ToolDialog("tour", "Getting started") {
        preferred = {770, 480};
        title_ = &label(body, "", 20);
        example_ = reader(body, "example", "Practice message and delivery events");
        caption_ = &label(body, "");
        auto& options = line(body);
        a_ = button(options, "a", "First answer", [this] { answer(0); });
        b_ = button(options, "b", "Second answer", [this] { answer(1); });
        button(
            buttonBar, "setup", "Set up sending",
            [this, &shell] {
                accept();
                shell.openSettingsDialog("profiles")->showSendingSetupHint();
            },
            true);
        done();
        step();
    }

private:
    void step() {
        static constexpr const char* titles[] = {"1 / 3    Choose evidence", "2 / 3    Check your privacy",
                                                 "3 / 3    Record the result", "Ready to try your own mail"};
        static constexpr const char* text[] = {
            "Received: from mail.example (192.0.2.45) by mx.example.org\nFrom: Prize Team "
            "<prize@example.net>\nSubject: Claim your reward",
            "Draft to abuse@example.net\nReceived from 192.0.2.45 at 09:15 UTC\nTo: "
            "reader+private@example.org\nSubject: Claim your reward",
            "09:17   SMTP accepted the report\n09:19   Ticket 7745 created. We have received your complaint.",
            "1. Add your SMTP host, TLS port, username and password in Profiles.\n2. Test the connection and "
            "save the profile.\n3. Paste an original email or open an .eml file. Check each recipient and "
            "preview the evidence.\n4. Review the batch, then send. Track any replies under Cases."};
        static constexpr const char* prompts[] = {
            "Which field helps identify the connecting server?", "What should you check before sending?",
            "How should you record the ticket?",
            "The example stayed local. You can revisit this guide from Help."};
        static constexpr const char* first[] = {"Display name", "Personal address", "Resolved", ""};
        static constexpr const char* second[] = {"Received header", "Brand colors", "Acknowledged", ""};
        title_->accessibleName = titles[index_];
        example_->setText(text[index_]);
        caption_->accessibleName = prompts[index_];
        a_->visible = b_->visible = index_ < 3;
        a_->accessibleName = first[index_];
        b_->accessibleName = second[index_];
        feedback(index_ ? "Correct." : "Practice only. No messages will be sent.");
    }
    void answer(int choice) {
        if (index_ >= 3) return;
        if (choice == (index_ == 1 ? 0 : 1)) {
            ++index_;
            step();
        } else
            feedback(index_ == 2 ? "A ticket confirms receipt. Try again." : "Try the other answer.");
    }
    size_t index_ = 0;
    Label *title_{}, *caption_{};
    Editor* example_{};
    Button *a_{}, *b_{};
};
} // namespace

struct AppShell::Desktop {
    std::unique_ptr<nuski::desktop::DbusSession> session;
    std::unique_ptr<nuski::desktop::DesktopNotification> notice;
    std::unique_ptr<nuski::desktop::SystemTrayIcon> tray;
};
void AppShell::applyPreferences() {
    auto& db = engine_.store();
    const bool wide = db.preference("spacing") == "wide";
    tool_bar_->padding = wide ? 11.f : 6.f;
    if (workflow_) workflow_->padding = wide ? 10.f : 5.f;
    if (auto* main = dynamic_cast<nuski::ui::FlexBox*>(find("shell/main"))) main->gap = wide ? 5.f : 0.f;
    desktop_.reset();
    if (!ctx_.window) return;
    desktop_ = std::make_shared<Desktop>();
    using namespace nuski::desktop;
    auto bringForward = [](AppShell& self) {
        if (self.ctx_.window) self.ctx_.window->activate();
    };
    auto weak = nuski::WeakRef<AppShell>(*this);
    if (db.preference("notify") == "1") {
        NotificationOptions opts;
        opts.appName = "SpamSheriff";
        desktop_->session = std::make_unique<DbusSession>(loop_);
        desktop_->notice = std::make_unique<DesktopNotification>(*desktop_->session, opts);
        keep(desktop_->notice->clicked.connect(weak, bringForward));
    }
    if (db.preference("tray") == "1") {
        TrayOptions opts;
        opts.title = "SpamSheriff";
        opts.iconName = "spamsheriff";
        opts.menu = {{"focus", "Open SpamSheriff"}, {"quit", "Quit"}};
        desktop_->tray = std::make_unique<SystemTrayIcon>(loop_, opts);
        keep(desktop_->tray->activated.connect(weak, bringForward));
        keep(desktop_->tray->menuActionTriggered.connect(weak,
                                                         [bringForward](AppShell& self, const std::string& cmd) {
                                                             if (cmd == "quit")
                                                                 self.loop_.quit();
                                                             else
                                                                 bringForward(self);
                                                         }));
    }
}
void AppShell::notifyDesktop(std::string message) {
    if (desktop_ && desktop_->notice) desktop_->notice->show("SpamSheriff", std::move(message));
}
void AppShell::configureCommands() {
    using Key = nuski::window::Key;
    auto& db = engine_.store();
    auto configure = [&](const char* action, const std::string& binding, const char* alternate, Key key) {
        auto* item = actions_.find(action);
        if (binding == "off") {
            item->key = Key::Unknown;
            item->shortcutHint.clear();
        } else if (binding == alternate) {
            item->key = key;
            item->shortcutHint = "Ctrl+" + binding;
        }
    };
    configure("tools.search", db.preference("key.search"), "G", Key::G);
    configure("tools.cases", db.preference("key.cases"), "L", Key::L);
    if (db.preference("language") != "es") return;
    static const std::pair<const char*, const char*> translations[] = {
        {"file.open", "Abrir correo"},
        {"file.paste_clipboard", "Pegar"},
        {"file.paste", "Editar fuente"},
        {"file.settings", "Ajustes"},
        {"file.quit", "Salir"},
        {"tools.mailbox", "Sincronizar buzón"},
        {"tools.cases", "Casos y respuestas"},
        {"tools.search", "Buscar correo"},
        {"tools.outcomes", "Resultados"},
        {"tools.preferences", "Preferencias"},
        {"tools.privacy", "Privacidad"},
        {"tools.statistics", "Estadísticas"},
        {"tools.guide", "Guía de proveedores"},
        {"tools.settings", "Ajustes"},
        {"view.refresh", "Actualizar"},
        {"view.command_palette", "Comandos"},
        {"view.toggle_theme", "Cambiar tema"},
        {"help.about", "Acerca de"},
        {"help.tutorial", "Primeros pasos"},
        {"help.updates", "Buscar actualizaciones"},
        {"triage.approve", "Aprobar"},
        {"triage.hold", "Retener"},
        {"triage.suppress", "Suprimir"},
        {"triage.ignore", "Ignorar"},
        {"triage.whitelist", "Permitir"},
        {"triage.archive", "Archivar"},
        {"triage.delete", "Eliminar"},
        {"triage.undo_suppress", "Deshacer"},
        {"dispatch.send_batch", "Denunciar todos"},
        {"dispatch.resume_failed", "Reintentar fallidos"}};
    for (auto& [id, label] : translations)
        if (auto* item = actions_.find(id)) item->label = label;
}
void AppShell::openTutorial() {
    push(std::make_unique<Tutorial>(*this), ctx_);
}
void AppShell::openPreferences() {
    push(std::make_unique<Preferences>(*this, engine_.store()), ctx_);
}
} // namespace spamsheriff::ui
