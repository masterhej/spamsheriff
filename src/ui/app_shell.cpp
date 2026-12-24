#include "ui/app_shell.h"

#include "core/paths.h"
#include "core/platform_file.h"
#include "core/sanitize.h"
#include "parser/ingest_splitter.h"

#include <nuski/a11y/platform_a11y.h>
#include <nuski/gfx/draw_list.h>
#include <nuski/gfx/font.h>
#include <nuski/gpu/gpu_presenter.h>
#include <nuski/window/window.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <utility>

namespace spamsheriff::ui {
namespace {

struct ThemeChoice {
    nuski::Theme theme;
    const char* name;
    const char* action;
};

constexpr std::array kThemes{
    ThemeChoice{nuski::Theme::Midnight, "Midnight", "view.theme.midnight"},
    ThemeChoice{nuski::Theme::Daylight, "Daylight", "view.theme.daylight"},
    ThemeChoice{nuski::Theme::Graphite, "Graphite", "view.theme.graphite"},
    ThemeChoice{nuski::Theme::Nord, "Nord", "view.theme.nord"},
    ThemeChoice{nuski::Theme::SolarizedDark, "Solarized Dark", "view.theme.solarized_dark"},
    ThemeChoice{nuski::Theme::Paper, "Paper", "view.theme.paper"},
    ThemeChoice{nuski::Theme::Sage, "Sage", "view.theme.sage"},
    ThemeChoice{nuski::Theme::Amber, "Amber", "view.theme.amber"},
};

constexpr auto kThemeFile = "ui-theme";

std::vector<std::filesystem::path> inputPaths(const std::vector<std::string>& names) {
    std::vector<std::filesystem::path> paths;
    paths.reserve(names.size());
    for (const auto& name : names) {
        if (!name.empty() && name.find('\0') == name.npos && core::isValidUtf8(name)) {
            paths.push_back(core::utf8ToPath(name));
        }
    }
    return paths;
}

void configureMonospaceFont(nuski::ui::UiContext& ctx) {
    auto candidates = nuski::gfx::discoverSystemFonts();
    std::erase_if(candidates, [](const auto& font) {
        const auto family = core::toLowerAscii(font.names.family);
        return family.find("mono") == std::string::npos && family != "consolas" && family != "menlo" &&
               family != "courier" && family != "courier new" && family != "cascadia code" &&
               family != "fira code";
    });
    std::ranges::stable_sort(candidates, {}, [](const auto& font) {
        return std::pair{font.names.italic, std::abs(int(font.names.weight) - 400)};
    });
    for (const auto& font : candidates) {
        auto face = nuski::gfx::FontFace::loadFile(font.path, font.face_index);
        if (!face) continue;
        const auto narrow = face->glyphId(U'i');
        const auto wide = face->glyphId(U'W');
        if (narrow && wide && face->glyphMetrics(narrow).advance == face->glyphMetrics(wide).advance) {
            ctx.glyphs.setMonospaceFont(std::move(*face));
            break;
        }
    }
}

void updateResumeButton(nuski::ui::Button& button, std::size_t count, cli::EngineFacade& engine,
                        int64_t profile_id) {
    button.visible = count > 0 || engine.isSmtpProfilePaused(profile_id);
    button.accessibleName = count > 0 ? "Resume Failed (" + std::to_string(count) + ")" : "Resume SMTP";
}

void enableElideOnLabels(nuski::ui::Widget& w) {
    if (auto* lbl = dynamic_cast<nuski::ui::Label*>(&w)) {
        lbl->allowElide = true;
    }
    for (const auto& child : w.children()) {
        enableElideOnLabels(*child);
    }
}

} // namespace

AppShell::AppShell(cli::EngineFacade& engine, nuski::EventLoop& loop, nuski::ui::UiContext& ctx)
    : engine_(engine),
      loop_(loop),
      ctx_(ctx),
      poster_(loop.poster()) {
    semanticId = "app_shell";
    accessibleName = "SpamSheriff Forensic Cockpit";

    std::string saved;
    if (core::readSecureFileBounded(engine_.store().dataDir() / kThemeFile, 64, false, &saved)) {
        const auto it = std::ranges::find(kThemes, saved, &ThemeChoice::name);
        if (it != kThemes.end()) current_theme_ = it->theme;
    }
    ctx_.theme = nuski::themeTokens(current_theme_);

    registerActions();
    configureCommands();
    buildChrome();
    actions_.bindShortcuts(ctx_);
#ifdef __APPLE__
    // Keep Ctrl bindings for external keyboards and expose Command in menus.
    const nuski::WeakRef<nuski::ui::ActionRegistry> registry(actions_);
    for (const auto& action : actions_.all()) {
        if (!(action.mods & nuski::window::ModCtrl)) continue;
        const auto mods = static_cast<std::uint8_t>(
            (action.mods & ~nuski::window::ModCtrl) | nuski::window::ModSuper);
        ctx_.shortcut(action.key, mods, [registry, id = action.id] {
            registry.invoke([id](auto& actions) { actions.trigger(id); });
        });
        if (action.shortcutHint.starts_with("Ctrl+")) {
            actions_.find(action.id)->shortcutHint.replace(0, 4, "Cmd");
        }
    }
#endif
    wireEngineObservers();

    refreshSmtpProfiles();
    configureSync();
    applyPreferences();
    syncAutoSendToggle();
    refreshNow();
}

AppShell::~AppShell() {
    if (sync_timer_) loop_.cancelTimer(sync_timer_);
    alive_->store(false, std::memory_order_release);
    engine_.setObservers({});
    if (coalesce_timer_ != 0) {
        loop_.cancelTimer(coalesce_timer_);
        coalesce_timer_ = 0;
    }
}

void AppShell::registerActions() {
    actions_.registerAction({
        "file.open",
        "Open Email Files",
        "Ctrl+O",
        {},
        nuski::window::Key::O,
        nuski::window::ModCtrl,
        true,
        false,
        false,
        [this]() { openFilePicker(); },
    });

    actions_.registerAction({
        "file.paste_clipboard",
        "Paste Clipboard",
        {},
        {},
        nuski::window::Key::Unknown,
        nuski::window::ModNone,
        true,
        false,
        false,
        [this]() { pasteFromClipboard(); },
    });

    actions_.registerAction({
        "file.paste",
        "Edit Source",
        "Ctrl+Shift+V",
        {},
        nuski::window::Key::V,
        static_cast<std::uint8_t>(nuski::window::ModCtrl | nuski::window::ModShift),
        true,
        false,
        false,
        [this]() { (void)openPasteDrawer(); },
    });

    actions_.registerAction({
        "file.settings",
        "Settings",
        {},
        {},
        nuski::window::Key::Unknown,
        nuski::window::ModNone,
        true,
        false,
        false,
        [this]() { (void)openSettingsDialog(); },
    });

    actions_.registerAction({
        "file.quit",
        "Quit",
        {},
        {},
        nuski::window::Key::Unknown,
        nuski::window::ModNone,
        true,
        false,
        false,
        [this]() { loop_.quit(); },
    });

    // Triage actions intentionally have Key::Unknown here: bare shortcuts are handled
    // strictly inside QueueTableView::onKey when the queue has keyboard focus.
    actions_.registerAction({
        "triage.approve",
        "Approve Selected Message Targets",
        "A (Queue)",
        {},
        nuski::window::Key::Unknown,
        nuski::window::ModNone,
        true,
        false,
        false,
        [this]() {
            if (auto id = triage_->queueTable().selectedMessageId(); id.has_value()) {
                handleApproveMessage(*id);
            }
        },
    });

    actions_.registerAction({
        "triage.hold",
        "Hold Selected Message Targets",
        "H (Queue)",
        {},
        nuski::window::Key::Unknown,
        nuski::window::ModNone,
        true,
        false,
        false,
        [this]() {
            if (auto id = triage_->queueTable().selectedMessageId(); id.has_value()) {
                handleHoldMessage(*id);
            }
        },
    });

    actions_.registerAction({
        "triage.suppress",
        "Suppress Selected Abuse Contact",
        "S (Queue)",
        {},
        nuski::window::Key::Unknown,
        nuski::window::ModNone,
        true,
        false,
        false,
        [this]() {
            if (auto id = triage_->queueTable().selectedMessageId(); id.has_value()) {
                handleSuppressMessage(*id);
            }
        },
    });

    const auto registerQueueAction = [this](std::string id, std::string label, std::string hint,
                                            void (AppShell::*handler)(int64_t)) {
        actions_.registerAction({
            std::move(id),
            std::move(label),
            std::move(hint),
            {},
            nuski::window::Key::Unknown,
            nuski::window::ModNone,
            true,
            false,
            false,
            [this, handler]() {
                if (const auto selected = triage_->queueTable().selectedMessageId()) {
                    (this->*handler)(*selected);
                }
            },
        });
    };
    actions_.registerAction({
        "triage.archive", "Archive or Restore Messages", {}, {},
        nuski::window::Key::Unknown, nuski::window::ModNone, true, false, false,
        [this] { openArchiveDialog(); },
    });
    registerQueueAction("triage.ignore", "Ignore / Mark OK", "I (Queue)", &AppShell::toggleIgnoreMessage);
    registerQueueAction("triage.whitelist", "Whitelist Sender", "W (Queue)", &AppShell::whitelistMessage);
    registerQueueAction("triage.delete", "Delete Message", "Del (Queue)", &AppShell::deleteMessage);

    actions_.registerAction({
        "triage.undo_suppress",
        "Undo Last Action",
        "Ctrl+Z",
        {},
        nuski::window::Key::Z,
        nuski::window::ModCtrl,
        true,
        false,
        false,
        [this]() { (void)undoLastAction(); },
    });

    actions_.registerAction({
        "dispatch.send_batch",
        "Send Approved Batch",
        "Ctrl+Enter",
        {},
        nuski::window::Key::Return,
        nuski::window::ModCtrl,
        true,
        false,
        false,
        [this]() { triggerSendBatch(); },
    });

    actions_.registerAction({
        "dispatch.resume_failed",
        "Resume Failed Reports",
        "Ctrl+Shift+Enter",
        {},
        nuski::window::Key::Return,
        static_cast<std::uint8_t>(nuski::window::ModCtrl | nuski::window::ModShift),
        true,
        false,
        false,
        [this]() { triggerResumeFailedBatch(); },
    });

    actions_.registerAction({
        "view.command_palette",
        "Command Palette",
        "Ctrl+K",
        {},
        nuski::window::Key::K,
        nuski::window::ModCtrl,
        true,
        false,
        false,
        [this]() { (void)openCommandPalette(); },
    });

    actions_.registerAction({
        "view.toggle_theme",
        "Next Color Theme",
        "Ctrl+T",
        {},
        nuski::window::Key::T,
        nuski::window::ModCtrl,
        true,
        false,
        false,
        [this]() { toggleTheme(); },
    });
    for (const auto& choice : kThemes) {
        actions_.registerAction({
            choice.action, std::string(choice.name) + " Theme", {}, {},
            nuski::window::Key::Unknown, nuski::window::ModNone,
            true, true, choice.theme == current_theme_,
            [this, theme = choice.theme] { setTheme(theme); },
        });
    }
    actions_.registerAction({"tools.cases",
                             "Cases and replies",
                             "Ctrl+J",
                             {},
                             nuski::window::Key::J,
                             nuski::window::ModCtrl,
                             true,
                             false,
                             false,
                             [this] { openCases(); }});
    actions_.registerAction({"tools.search",
                             "Search all mail",
                             "Ctrl+F",
                             {},
                             nuski::window::Key::F,
                             nuski::window::ModCtrl,
                             true,
                             false,
                             false,
                             [this] { openCases(true); }});
    actions_.registerAction(
        {"tools.mailbox", "Sync mailbox", {}, {}, nuski::window::Key::Unknown, 0, true, false, false, [this] {
             openMailbox();
         }});
    actions_.registerAction(
        {"tools.preferences", "Preferences", {}, {}, nuski::window::Key::Unknown, 0, true, false, false, [this] {
             openPreferences();
         }});
    actions_.registerAction(
        {"help.tutorial", "Getting started", {}, {}, nuski::window::Key::Unknown, 0, true, false, false, [this] {
             openTutorial();
         }});
    actions_.registerAction(
        {"help.updates", "Check for updates", {}, {}, nuski::window::Key::Unknown, 0, true, false, false, [this] {
             openUpdates();
         }});
    actions_.registerAction({"tools.outcomes",
                             "Reporting outcomes",
                             {},
                             {},
                             nuski::window::Key::Unknown,
                             0,
                             true,
                             false,
                             false,
                             [this] { openOutcomes(); }});
    actions_.registerAction({"tools.privacy",
                             "Privacy inspector",
                             {},
                             {},
                             nuski::window::Key::Unknown,
                             nuski::window::ModNone,
                             true,
                             false,
                             false,
                             [this] { openPrivacy(); }});
    actions_.registerAction({
        "tools.statistics", "Spam Statistics", {}, {},
        nuski::window::Key::Unknown, nuski::window::ModNone,
        true, false, false, [this] { openStatistics(); },
    });
    actions_.registerAction({
        "tools.guide", "Reporting Guide", {}, {},
        nuski::window::Key::Unknown, nuski::window::ModNone,
        true, false, false, [this] { openReportingGuide(); },
    });
    actions_.registerAction({
        "help.about", "About SpamSheriff", {}, {},
        nuski::window::Key::Unknown, nuski::window::ModNone,
        true, false, false, [this] { openAboutDialog(); },
    });

    actions_.registerAction({
        "view.refresh",
        "Refresh Queue",
        {},
        {},
        nuski::window::Key::Unknown,
        nuski::window::ModNone,
        true,
        false,
        false,
        [this]() { refreshNow(); },
    });

    actions_.registerAction({
        "tools.settings",
        "Configure Profiles & Mailhosts",
        {},
        {},
        nuski::window::Key::Unknown,
        nuski::window::ModNone,
        true,
        false,
        false,
        [this]() { (void)openSettingsDialog(); },
    });
}

void AppShell::arrange(nuski::gfx::RectF area) {
    // Leave room for both dispatch actions on compact windows. Edit Source
    // remains available through File and Ctrl+Shift+V at every width.
    const bool crowded = progress_btn_->visible && resume_failed_btn_->visible;
    edit_source_btn_->visible = !crowded || area.width >= 1150;
    smtp_label_->visible = area.width >= 1150 || (!progress_btn_->visible && !resume_failed_btn_->visible);
    OverlayStack::arrange(area);
}

void AppShell::buildChrome() {
    auto& main_col = emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Column, 0.f, 0.f);
    main_col.semanticId = "shell/main";

    // 1. MenuBar
    auto& menubar = main_col.emplace<nuski::ui::MenuBar>(&actions_);
    menubar.semanticId = "shell/menubar";
    menubar.flexShrink = 0.f;
    bool spanish = engine_.store().preference("language") == "es";
    menubar.addMenu("file", spanish ? "Archivo" : "File",
                    {"file.paste_clipboard", "file.paste", "file.open", "file.settings", "", "file.quit"});
    menubar.addMenu("triage", spanish ? "Revisar" : "Triage",
                    {"triage.approve", "triage.hold", "triage.suppress", "triage.ignore", "triage.whitelist",
                     "triage.archive", "triage.delete", "triage.undo_suppress", "", "dispatch.send_batch",
                     "dispatch.resume_failed"});
    std::vector<std::string> view_actions{"view.command_palette", "view.refresh", "", "view.toggle_theme", ""};
    for (const auto& choice : kThemes) view_actions.emplace_back(choice.action);
    menubar.addMenu("view", spanish ? "Vista" : "View", std::move(view_actions));
    menubar.addMenu("tools", spanish ? "Herramientas" : "Tools",
                    {"tools.cases", "tools.search", "tools.mailbox", "tools.outcomes", "tools.privacy",
                     "tools.statistics", "tools.guide", "tools.preferences", "tools.settings"});
    menubar.addMenu("help", spanish ? "Ayuda" : "Help", {"help.tutorial", "help.updates", "help.about"});
    menu_bar_ = &menubar;

    // 2. Compact ToolBar
    auto& toolbar = main_col.emplace<nuski::ui::ToolBar>(&actions_);
    toolbar.semanticId = "shell/toolbar";
    toolbar.gap = 4.f;
    toolbar.padding = 6.f;
    toolbar.flexShrink = 0.f;
    tool_bar_ = &toolbar;

    auto& clip_btn = toolbar.emplace<nuski::ui::Button>(
        "Paste Clipboard", nuski::ui::ButtonVariant::Tonal);
    clip_btn.semanticId = "toolbar/paste_clipboard";
    clip_btn.tooltip = "Paste and analyze original email source from the clipboard";
    clip_btn.minSize = {124.f, 30.f};
    clip_btn.flexShrink = 0.f;

    auto& paste_btn = toolbar.emplace<nuski::ui::Button>("Edit Source", nuski::ui::ButtonVariant::Tonal);
    edit_source_btn_ = &paste_btn;
    paste_btn.semanticId = "toolbar/paste";
    paste_btn.tooltip = "Paste and review raw email before analysis";
    paste_btn.minSize = {60.f, 30.f};
    paste_btn.flexShrink = 0.f;

    auto& open_btn = toolbar.emplace<nuski::ui::Button>("Open", nuski::ui::ButtonVariant::Tonal);
    open_btn.semanticId = "toolbar/open";
    open_btn.tooltip = "Open .eml or .mbox files";
    open_btn.minSize = {58.f, 30.f};
    open_btn.flexShrink = 0.f;

    auto& settings_btn = toolbar.emplace<nuski::ui::Button>("Settings", nuski::ui::ButtonVariant::Tonal);
    settings_btn.semanticId = "toolbar/settings";
    settings_btn.minSize = {76.f, 30.f};
    settings_btn.flexShrink = 0.f;

    toolbar.addSeparator();

    auto& opsec = toolbar.emplace<nuski::ui::StatusPill>("PASSIVE", nuski::ui::StatusPill::Tone::Info);
    opsec.semanticId = "toolbar/opsec_badge";
    opsec.flexShrink = 0.f;
    opsec_badge_ = &opsec;

    auto& auto_send = toolbar.emplace<nuski::ui::ToggleSwitch>("Auto-Send", false);
    auto_send.semanticId = "toolbar/auto_send";
    auto_send.tooltip = "Automatic sending requires a trusted mailhost and a verified SMTP profile";
    auto_send.minSize = {112.f, 30.f};
    auto_send.flexShrink = 0.f;
    auto_send_toggle_ = &auto_send;

    auto& smtp_lbl = toolbar.emplace<nuski::ui::Label>("SMTP:", 13.f, true);
    smtp_label_ = &smtp_lbl;
    smtp_lbl.semanticId = "toolbar/smtp_label";
    smtp_lbl.flexShrink = 0.f;

    auto& smtp_slot = toolbar.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 0.f, 0.f);
    smtp_slot.semanticId = "toolbar/smtp_slot";
    smtp_slot.preferred = {168.f, 34.f};
    smtp_slot.minSize = {92.f, 34.f};
    smtp_slot.flexShrink = 1.f;
    smtp_slot_ = &smtp_slot;

    auto& spacer = toolbar.emplace<nuski::ui::Widget>();
    spacer.semanticId = "toolbar/spacer";
    spacer.flexGrow = 1.f;
    spacer.minSize = {8.f, 1.f};

    buildProgressButton(toolbar);

    auto& send_btn = toolbar.emplace<nuski::ui::Button>("Report All", nuski::ui::ButtonVariant::Primary);
    send_btn.semanticId = "toolbar/send_batch";
    send_btn.tooltip = "Send all approved reports in the active queue, including those outside the current view";
    send_btn.minSize = {100.f, 30.f};
    send_btn.flexShrink = 0.f;
    send_batch_btn_ = &send_btn;

    auto& resume = toolbar.emplace<nuski::ui::Button>("Resume Failed", nuski::ui::ButtonVariant::Tonal);
    resume.semanticId = "toolbar/resume_failed";
    resume.tooltip = "Resume SMTP and send eligible retries and approved reports across the queue";
    resume.flexShrink = 0.f;
    resume.visible = false;
    resume_failed_btn_ = &resume;
    for (auto* button : {&clip_btn, &paste_btn, &open_btn, &settings_btn, &send_btn, &resume}) {
        button->buttonSize = nuski::ui::ButtonSize::Compact;
    }
    keep(resume.clicked.connect(nuski::WeakRef<AppShell>(*this),
                                [](AppShell& self) { self.triggerResumeFailedBatch(); }));

    keep(clip_btn.clicked.connect(nuski::WeakRef<AppShell>(*this),
                                  [](AppShell& self) { self.pasteFromClipboard(); }));
    keep(open_btn.clicked.connect(nuski::WeakRef<AppShell>(*this),
                                  [](AppShell& self) { self.openFilePicker(); }));
    keep(paste_btn.clicked.connect(nuski::WeakRef<AppShell>(*this),
                                   [](AppShell& self) { (void)self.openPasteDrawer(); }));
    keep(settings_btn.clicked.connect(nuski::WeakRef<AppShell>(*this),
                                      [](AppShell& self) { (void)self.openSettingsDialog(); }));
    keep(send_btn.clicked.connect(nuski::WeakRef<AppShell>(*this),
                                  [](AppShell& self) { self.triggerSendBatch(); }));
    keep(auto_send.toggled.connect(nuski::WeakRef<AppShell>(*this),
                                   [](AppShell& self, bool checked) {
                                       if (self.syncing_auto_send_) {
                                           return;
                                       }
                                       if (!self.engine_.setAutoSendEnabled(checked, self.selectedSmtpProfileId())) {
                                           self.syncing_auto_send_ = true;
                                           self.auto_send_toggle_->setChecked(false);
                                           self.syncing_auto_send_ = false;
                                           self.showToast(
                                               "Auto-Send needs verification",
                                               "Set up a mailhost and confirm a canary in Settings.",
                                               nuski::ui::ToastSeverity::Warning, 6000);
                                       } else {
                                           self.showToast(checked ? "Auto-Send on" : "Auto-Send off",
                                                          checked ? "Eligible reports can send automatically."
                                                                  : "Send reports manually.");
                                       }
                                       self.updateStatusBar();
                                   }));

    buildWorkflowBar(main_col);

    // 3. Dedicated non-overlapping Undo banner (hidden when idle)
    auto& undo_bar = main_col.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 6.f);
    undo_bar.semanticId = "shell/undo_banner";
    undo_bar.align = nuski::ui::Align::Center;
    undo_bar.flexShrink = 0.f;
    undo_bar.visible = false;
    undo_banner_ = &undo_bar;

    auto& undo_lbl = undo_bar.emplace<nuski::ui::Label>("", 13.f, false);
    undo_lbl.semanticId = "shell/undo_banner/text";
    undo_lbl.allowElide = true;
    undo_lbl.flexGrow = 1.f;
    undo_banner_label_ = &undo_lbl;

    auto& undo_btn = undo_bar.emplace<nuski::ui::Button>("Undo", nuski::ui::ButtonVariant::Primary);
    undo_btn.semanticId = "shell/undo_banner/undo";
    undo_btn.minSize = {80.f, 28.f};
    undo_btn.flexShrink = 0.f;

    auto& dismiss_btn = undo_bar.emplace<nuski::ui::Button>("Dismiss", nuski::ui::ButtonVariant::Ghost);
    dismiss_btn.semanticId = "shell/undo_banner/dismiss";
    dismiss_btn.minSize = {72.f, 28.f};
    dismiss_btn.flexShrink = 0.f;

    keep(
        undo_btn.clicked.connect(nuski::WeakRef<AppShell>(*this), [](AppShell& self) { (void)self.undoLastAction(); }));
    keep(dismiss_btn.clicked.connect(nuski::WeakRef<AppShell>(*this),
                                     [](AppShell& self) { self.dismissUndoBanner(); }));

    buildDeliveryView(main_col);
    buildWelcome(main_col);

    // 4. Main 3-Pane Nested Splitter
    auto& split = main_col.emplace<nuski::ui::Splitter>(nuski::ui::Direction::Row, 0.50f);
    split.semanticId = "shell/splitter";
    split.accessibleName = "Main Workspace Splitter";
    split.minPaneSize = 360.f;
    split.flexGrow = 1.f;
    main_splitter_ = &split;

    auto& triage = split.emplace<TriageView>();
    triage_ = &triage;
    keep(triage.archiveRequested.connect(nuski::WeakRef<AppShell>(*this), &AppShell::openArchiveDialog));

    auto& inspector = split.emplace<InspectorTabs>();
    inspector_ = &inspector;
    keep(inspector.tabBar().changed.connect(nuski::WeakRef<AppShell>(*this),
        [](AppShell& self, std::string) { self.updateWorkflow(); }));

    inspector.setResumableCountProvider([this](int64_t msg_id) {
        return engine_.resumableTargetCount(msg_id);
    });
    keep(inspector.retryMessageFailedRequested.connect(nuski::WeakRef<AppShell>(*this),
        [](AppShell& self, int64_t msg_id) { self.triggerResumeMessageFailed(msg_id); }));
    inspector.setArfPreviewBuilder([this](int64_t target_id, core::MungeMode mode) {
        return engine_.buildArfForTarget(target_id, mode, true, false, selectedSmtpProfileId());
    });
    inspector.setDossierTextBuilder([this](int64_t target_id, core::MungeMode mode) {
        return engine_.buildDossierForTarget(target_id, mode, selectedSmtpProfileId());
    });
    inspector.setChainProvider([this](int64_t id) { return engine_.messageChainEnabled(id); });
    keep(inspector.chainChanged.connect(nuski::WeakRef<AppShell>(*this),
        [](AppShell& self, int64_t id, bool enabled) {
            self.engine_.setMessageChainEnabled(id, enabled);
            self.showToast(enabled ? "Report chain included" : "Report chain removed",
                "Applies to all recipients of this message for this session.");
        }));
    inspector.setPortalProvider([this](const core::TargetRecord& target) {
        return engine_.reportPortal(target);
    }, [this](const core::TargetRecord& target) { return engine_.needsReportForm(target); });
    keep(inspector.targetSelected.connect(nuski::WeakRef<AppShell>(*this), [](AppShell& self, int64_t id) {
        if (!self.progress_expanded_) self.selectReportForm(id);
    }));
    keep(inspector.formRequested.connect(nuski::WeakRef<AppShell>(*this), &AppShell::openAbuseForm));
    inspector.setMungeModeProvider([this](int64_t target_id) {
        return engine_.targetMungeMode(target_id);
    });
    inspector.setReporterFromProvider([this]() -> std::string {
        const int64_t pid = selectedSmtpProfileId();
        if (pid > 0) {
            if (const auto prof = engine_.getProfile(pid); prof.has_value() && !prof->username.empty()) {
                return prof->username;
            }
        }
        return "abuse-reporter@spamsheriff.local";
    });
    inspector.setUserIdentitiesProvider([this]() {
        return engine_.listUserIdentities();
    });

    keep(triage.messageSelected.connect(nuski::WeakRef<AppShell>(*this),
                                        [](AppShell& self, int64_t msg_id) {
                                            self.onMessageSelected(msg_id);
                                        }));
    keep(triage.selectionCleared.connect(nuski::WeakRef<AppShell>(*this),
                                         [](AppShell& self) {
                                             self.onSelectionCleared();
                                         }));
    keep(triage.approveRequested.connect(nuski::WeakRef<AppShell>(*this),
                                         [](AppShell& self, int64_t msg_id) {
                                             self.handleApproveMessage(msg_id);
                                         }));
    keep(triage.holdRequested.connect(nuski::WeakRef<AppShell>(*this),
                                      [](AppShell& self, int64_t msg_id) {
                                          self.handleHoldMessage(msg_id);
                                      }));
    keep(triage.suppressRequested.connect(nuski::WeakRef<AppShell>(*this),
                                          [](AppShell& self, int64_t msg_id) {
                                              self.handleSuppressMessage(msg_id);
                                          }));
    const auto shell = nuski::WeakRef<AppShell>(*this);
    keep(triage.ignoreRequested.connect(shell, &AppShell::toggleIgnoreMessage));
    keep(triage.whitelistRequested.connect(shell, &AppShell::whitelistMessage));
    keep(triage.deleteRequested.connect(shell, &AppShell::deleteMessage));
    keep(inspector.ignoreMessageRequested.connect(shell, &AppShell::ignoreMessage));
    keep(inspector.unignoreMessageRequested.connect(shell, &AppShell::unignoreMessage));
    keep(inspector.whitelistMessageRequested.connect(shell, &AppShell::whitelistMessage));
    keep(inspector.deleteMessageRequested.connect(shell, &AppShell::deleteMessage));
    keep(triage.toggleApproveHoldRequested.connect(nuski::WeakRef<AppShell>(*this),
                                                   [](AppShell& self, int64_t msg_id) {
                                                       self.handleToggleApproveHoldMessage(msg_id);
                                                   }));
    keep(triage.filterChanged.connect(nuski::WeakRef<AppShell>(*this),
                                      [](AppShell& self, std::string) {
                                          self.updateStatusBar();
                                          self.focusSuggestedForm();
                                      }));

    keep(inspector.approveTargetRequested.connect(nuski::WeakRef<AppShell>(*this),
                                                  [](AppShell& self, int64_t target_id) {
                                                      self.engine_.approveTarget(target_id);
                                                      self.refreshNow();
                                                  }));
    keep(inspector.holdTargetRequested.connect(nuski::WeakRef<AppShell>(*this),
                                               [](AppShell& self, int64_t target_id) {
                                                   self.engine_.holdTarget(target_id, "Held by operator");
                                                   self.refreshNow();
                                               }));
    keep(inspector.selectAllTargetsRequested.connect(nuski::WeakRef<AppShell>(*this),
                                                     [](AppShell& self, int64_t msg_id) {
                                                         self.handleApproveMessage(msg_id);
                                                     }));
    keep(inspector.selectNoTargetsRequested.connect(nuski::WeakRef<AppShell>(*this),
                                                    [](AppShell& self, int64_t msg_id) {
                                                        self.handleHoldMessage(msg_id);
                                                    }));
    keep(inspector.sendMessageReportsRequested.connect(nuski::WeakRef<AppShell>(*this),
                                                       [](AppShell& self, int64_t msg_id) {
                                                           self.triggerSendMessageReports(msg_id);
                                                       }));
    keep(inspector.trustMailhostRequested.connect(nuski::WeakRef<AppShell>(*this),
                                                  [](AppShell& self, std::string hostname) {
                                                      self.handleTrustMailhost(std::move(hostname));
                                                  }));
    keep(inspector.suppressContactRequested.connect(nuski::WeakRef<AppShell>(*this),
                                                    [](AppShell& self, std::string contact) {
                                                        self.handleSuppressContact(std::move(contact));
                                                    }));
    keep(inspector.mungeModeChanged.connect(nuski::WeakRef<AppShell>(*this),
                                            [](AppShell& self, int64_t target_id, core::MungeMode mode) {
                                                self.engine_.setTargetMungeMode(target_id, mode);
                                            }));

    // 5. StatusBar
    auto& sbar = main_col.emplace<nuski::ui::StatusBar>();
    sbar.semanticId = "shell/statusbar";
    sbar.flexShrink = 0.f;
    status_bar_ = &sbar;

    // 6. ToastHost as direct OverlayStack child (kept hidden when count() == 0)
    auto& toasts = emplace<nuski::ui::ToastHost>();
    toasts.semanticId = "shell/toasts";
    toasts.reducedMotion = true;
    toasts.visible = false;
    toast_host_ = &toasts;
}

void AppShell::wireEngineObservers() {
    cli::EngineObservers obs;
    auto alive = alive_;
    obs.on_rows_changed = [this, alive](std::vector<core::RowSummary> rows) {
        if (!alive->load(std::memory_order_acquire)) {
            return;
        }
        enqueueRowSnapshot(std::move(rows));
    };
    obs.on_transcript_line = [this, alive](std::string line) {
        if (!alive->load(std::memory_order_acquire)) {
            return;
        }
        enqueueTranscriptLine(std::move(line));
    };
    obs.on_intake_idle = [this, alive] {
        if (alive->load(std::memory_order_acquire)) scheduleCoalescedFlush();
    };
    obs.on_report_progress = [this, alive](cli::ReportProgress progress) {
        if (alive->load(std::memory_order_acquire)) enqueueDelivery(std::move(progress));
    };
    obs.on_batch_complete = [this, alive](const cli::BatchDispatchSummary& summary) {
        if (alive->load(std::memory_order_acquire)) enqueueDelivery(summary);
    };
    engine_.setObservers(std::move(obs));
}

void AppShell::enqueueRowSnapshot(std::vector<core::RowSummary> rows) {
    {
        std::lock_guard<std::mutex> lock(pending_mu_);
        pending_rows_ = std::move(rows);
    }
    scheduleCoalescedFlush();
}

void AppShell::enqueueTranscriptLine(std::string line) {
    {
        std::lock_guard<std::mutex> lock(pending_mu_);
        constexpr std::size_t kMaxPendingLines = 256U;
        if (pending_transcript_lines_.size() >= kMaxPendingLines) {
            pending_transcript_lines_.erase(pending_transcript_lines_.begin());
        }
        pending_transcript_lines_.push_back(std::move(line));
    }
    scheduleCoalescedFlush();
}

void AppShell::scheduleCoalescedFlush() {
    if (!flush_scheduled_.exchange(true, std::memory_order_acq_rel)) {
        auto alive = alive_;
        nuski::WeakRef<AppShell> self(*this);
        poster_.post([self, alive]() {
            if (!alive->load(std::memory_order_acquire)) {
                return;
            }
            self.invoke([](AppShell& shell) { shell.onCoalescePosted(); });
        });
    }
}

void AppShell::onCoalescePosted() {
    const auto now = loop_.now();
    const auto elapsed = now - last_flush_time_;
    if (elapsed >= nuski::Clock::Time(kCoalesceIntervalMs)) {
        flushCoalescedUpdates();
        return;
    }
    if (coalesce_timer_ == 0) {
        const int remaining = std::max(1, kCoalesceIntervalMs - static_cast<int>(elapsed.count()));
        nuski::WeakRef<AppShell> self(*this);
        coalesce_timer_ = loop_.addTimer(remaining, false, [self]() {
            self.invoke([](AppShell& shell) {
                shell.coalesce_timer_ = 0;
                shell.flushCoalescedUpdates();
            });
        });
    }
}

void AppShell::flushCoalescedUpdates() {
    flush_scheduled_.store(false, std::memory_order_release);

    std::optional<std::vector<core::RowSummary>> rows;
    std::vector<std::string> lines;
    std::vector<DeliveryEvent> events;
    {
        std::lock_guard<std::mutex> lock(pending_mu_);
        events.swap(pending_delivery_);
        rows = std::move(pending_rows_);
        pending_rows_.reset();
        lines = std::move(pending_transcript_lines_);
        pending_transcript_lines_.clear();
    }

    last_flush_time_ = loop_.now();

    if (rows.has_value()) {
        applyRowSnapshot(std::move(*rows));
    }
    if (!events.empty()) applyDeliveryEvents(std::move(events));
    updateImport();
    if (inspector_) {
        for (const auto& line : lines) {
            inspector_->appendLiveTranscriptLine(line);
        }
    }
    if (ctx_.window) {
        ctx_.window->requestFrame();
    }

    bool has_more = false;
    {
        std::lock_guard<std::mutex> lock(pending_mu_);
        has_more = pending_rows_.has_value() || !pending_transcript_lines_.empty() || !pending_delivery_.empty();
    }
    if (has_more) {
        scheduleCoalescedFlush();
    }
}

void AppShell::applyRowSnapshot(std::vector<core::RowSummary> rows) {
    const auto t0 = std::chrono::steady_clock::now();

    // Run the related queries in one state-lane task while the UI scans the snapshot.
    std::optional<std::future<std::pair<std::vector<core::CampaignSummary>, std::size_t>>> summary;
    if (engine_.store().isOpen()) {
        try {
            summary = engine_.store().submitStateTask([&engine = engine_] {
                return std::pair{engine.listCampaigns(), engine.resumableTargetCount()};
            });
        } catch (const std::runtime_error&) {
            summary.reset();
        }
    }

    int64_t max_id = 0;
    for (const auto& r : rows) {
        if (r.msg_id > max_id) {
            max_id = r.msg_id;
        }
    }
    const bool has_newer_msg = (max_id > highest_seen_msg_id_);
    if (max_id > highest_seen_msg_id_) {
        highest_seen_msg_id_ = max_id;
    }

    auto [campaigns, resumable] = summary.has_value()
        ? summary->get()
        : std::pair<std::vector<core::CampaignSummary>, std::size_t>{};
    if (triage_) {
        if (!progress_expanded_) {
            welcome_->visible = rows.empty();
            main_splitter_->visible = !rows.empty();
        }
        triage_->updateData(std::move(rows), std::move(campaigns));
        if (select_newest_on_next_snapshot_ && has_newer_msg && max_id > 0) {
            select_newest_on_next_snapshot_ = false;
            if (std::ranges::none_of(triage_->queueTable().visibleSummaries(),
                                     [max_id](const auto& row) { return row.msg_id == max_id; })) {
                triage_->setActiveFilter(std::string(TriageView::kFilterAll));
            }
            triage_->queueTable().selectMessageId(max_id);
            if (inspector_) {
                inspector_->selectTab("targets");
            }
        }
    }
    if (const auto sel = triage_ ? triage_->queueTable().selectedSummary() : std::nullopt;
        sel.has_value()) {
        selected_msg_id_ = sel->msg_id;
        const bool summary_changed =
            !last_inspected_summary_.has_value() || last_inspected_summary_->msg_id != sel->msg_id ||
            last_inspected_summary_->archived != sel->archived || last_inspected_summary_->state != sel->state ||
            last_inspected_summary_->target_count != sel->target_count ||
            last_inspected_summary_->submitted_count != sel->submitted_count ||
            last_inspected_summary_->portal_count != sel->portal_count ||
            last_inspected_summary_->forms != sel->forms ||
            last_inspected_summary_->approved_count != sel->approved_count ||
            last_inspected_summary_->held_count != sel->held_count ||
            last_inspected_summary_->sent_count != sel->sent_count ||
            last_inspected_summary_->sending_count != sel->sending_count ||
            last_inspected_summary_->failed_count != sel->failed_count ||
            last_inspected_summary_->cluster_id != sel->cluster_id;
        if (summary_changed) {
            last_inspected_summary_ = *sel;
            if (inspector_) {
                auto detail = engine_.getMessageDetail(sel->msg_id);
                syncInferredMailhostHint(detail);
                inspector_->setMessageDetail(std::move(detail));
            }
        }
    } else {
        selected_msg_id_.reset();
        last_inspected_summary_.reset();
        if (inspector_) {
            inspector_->setInferredMailhostHint(std::nullopt);
            inspector_->setMessageDetail(std::nullopt);
        }
    }
    if (!progress_running_) updateDeliveryForms(triage_->allSummaries());
    resumable_targets_total_ = resumable;
    updateResumeButton(*resume_failed_btn_, resumable, engine_, selectedSmtpProfileId());
    updateStatusBar();

    const auto t1 = std::chrono::steady_clock::now();
    last_apply_duration_ms_ =
        std::chrono::duration<double, std::milli>(t1 - t0).count();
    ++applied_snapshots_;
}

void AppShell::refreshNow() {
    syncOpSecBadge();
    last_inspected_summary_.reset();
    applyRowSnapshot(engine_.listRowSummaries());
}

void AppShell::onMessageSelected(int64_t msg_id) {
    selected_msg_id_ = msg_id;
    last_inspected_summary_ = triage_ ? triage_->queueTable().selectedSummary() : std::nullopt;
    if (inspector_) {
        auto detail = engine_.getMessageDetail(msg_id);
        syncInferredMailhostHint(detail);
        inspector_->setMessageDetail(std::move(detail));
    }
    updateWorkflow();
    focusSuggestedForm();
}

void AppShell::onSelectionCleared() {
    selected_msg_id_.reset();
    last_inspected_summary_.reset();
    if (inspector_) {
        inspector_->setInferredMailhostHint(std::nullopt);
        inspector_->setMessageDetail(std::nullopt);
    }
    updateWorkflow();
}

void AppShell::handleApproveMessage(int64_t msg_id) {
    if (last_inspected_summary_ && last_inspected_summary_->archived) return;
    // Approving skipped targets directly would bypass Restore and invalidate Undo.
    const auto selected = triage_->queueTable().selectedSummary();
    if (selected && selected->msg_id == msg_id && selected->state == core::MessageState::Ignored) return;
    const auto targets = engine_.listTargetsForMessage(msg_id);
    for (const auto& t : targets) {
        using core::DecisionState;
        if (!t.abuse_contact.empty() &&
            t.contact_kind != core::ContactKind::WebformDossier &&
            !requiresIndividualReview(t) &&
            t.decision_state != DecisionState::Accepted &&
            t.decision_state != DecisionState::Queued && t.decision_state != DecisionState::Sending &&
            t.decision_state != DecisionState::DeliveryUnknown &&
            !engine_.isContactPermanentlySuppressed(t.abuse_contact)) {
            engine_.approveTarget(t.id);
        }
    }
    refreshNow();
}

void AppShell::handleHoldMessage(int64_t msg_id) {
    if (last_inspected_summary_ && last_inspected_summary_->archived) return;
    const auto targets = engine_.listTargetsForMessage(msg_id);
    for (const auto& t : targets) {
        if (t.contact_kind == core::ContactKind::WebformDossier) {
            continue;
        }
        if (t.decision_state == core::DecisionState::Draft ||
            t.decision_state == core::DecisionState::Approved) {
            engine_.holdTarget(t.id, "Held via triage shortcut");
        }
    }
    refreshNow();
}

void AppShell::handleToggleApproveHoldMessage(int64_t msg_id) {
    const auto targets = engine_.listTargetsForMessage(msg_id);
    bool any_approved = false;
    for (const auto& t : targets) {
        if (t.decision_state == core::DecisionState::Approved) {
            any_approved = true;
            break;
        }
    }
    if (any_approved) {
        handleHoldMessage(msg_id);
    } else {
        handleApproveMessage(msg_id);
    }
}

void AppShell::handleSuppressMessage(int64_t msg_id) {
    if (last_inspected_summary_ && last_inspected_summary_->archived) return;
    std::string contact;
    const auto targets = engine_.listTargetsForMessage(msg_id);
    for (const auto& t : targets) {
        if (!t.abuse_contact.empty()) {
            contact = t.abuse_contact;
            break;
        }
    }
    if (contact.empty()) {
        if (const auto sel = triage_ ? triage_->queueTable().selectedSummary() : std::nullopt;
            sel.has_value() && sel->msg_id == msg_id && !sel->from_domain.empty()) {
            contact = sel->from_domain;
        }
    }
    if (contact.empty()) {
        return;
    }
    handleSuppressContact(std::move(contact));
}

void AppShell::handleSuppressContact(std::string contact) {
    if (contact.empty() || (last_inspected_summary_ && last_inspected_summary_->archived)) {
        return;
    }
    // Snapshot any pre-existing suppression so Undo never destroys an earlier entry.
    const std::string key_lower = core::toLowerAscii(contact);
    std::optional<store::Store::SuppressionRecord> prior;
    for (const auto& existing : engine_.listSuppressions()) {
        if (core::toLowerAscii(existing.contact_or_domain) == key_lower) {
            prior = existing;
            break;
        }
    }

    engine_.suppressContact(contact, "operator", "Suppressed via operator triage");
    last_action_ = UndoSuppressionState{contact, std::move(prior)};
    last_suppressed_contact_ = contact;
    showUndoBanner("Suppressed " + toSafeAsciiLine(contact, 64U));
    showToast("Contact Suppressed", toSafeAsciiLine(contact, 64U), nuski::ui::ToastSeverity::Warning);
    refreshNow();
}

void AppShell::toggleIgnoreMessage(int64_t msg_id) {
    if (last_inspected_summary_ && last_inspected_summary_->archived) return;
    const auto selected = triage_->queueTable().selectedSummary();
    if (!selected || selected->msg_id != msg_id) return;
    if (selected->state == core::MessageState::Ignored) {
        unignoreMessage(msg_id);
    } else {
        ignoreMessage(msg_id);
    }
}

void AppShell::ignoreMessage(int64_t msg_id) {
    std::string error;
    if (!engine_.ignoreMessage(msg_id, "Marked OK", &error)) {
        showToast("Cannot mark OK", error, nuski::ui::ToastSeverity::Error);
        return;
    }
    last_action_ = UndoMessages{{msg_id}, {}, {}};
    showUndoBanner("Marked message #" + std::to_string(msg_id) + " OK. It will not be reported.");
    refreshNow();
}

void AppShell::unignoreMessage(int64_t msg_id) {
    std::string error;
    if (!engine_.unignoreMessage(msg_id, &error)) {
        showToast("Cannot restore message", error, nuski::ui::ToastSeverity::Error);
        return;
    }
    removeMessageFromUndo(msg_id);
    refreshNow();
}

void AppShell::whitelistMessage(int64_t msg_id) {
    if (last_inspected_summary_ && last_inspected_summary_->archived) return;
    const auto existing = engine_.listWhitelist();
    auto result = engine_.whitelistMessage(msg_id);
    if (!result.ok) {
        showToast("Cannot whitelist sender", result.error, nuski::ui::ToastSeverity::Error);
        return;
    }
    UndoMessages undo{std::move(result.ignored_msg_ids), result.entry, {}};
    for (const auto& record : existing) {
        if (record.entry == result.entry) {
            undo.previous = record;
            break;
        }
    }
    last_action_ = std::move(undo);
    showUndoBanner("Whitelisted " + result.kind + " " + toSafeAsciiLine(result.entry));
    refreshNow();
}

void AppShell::deleteMessage(int64_t msg_id) {
    std::string error;
    if (!engine_.deleteMessage(msg_id, &error)) {
        showToast("Cannot delete message", error, nuski::ui::ToastSeverity::Error);
        return;
    }
    removeMessageFromUndo(msg_id);
    refreshNow();
    showToast("Message deleted", "Removed message #" + std::to_string(msg_id));
}

void AppShell::removeMessageFromUndo(int64_t msg_id) {
    if (auto* undo = std::get_if<UndoMessages>(&last_action_)) {
        std::erase(undo->ids, msg_id);
        if (undo->ids.empty() && undo->whitelist_entry.empty()) dismissUndoBanner();
    } else if (auto* archive = std::get_if<UndoArchive>(&last_action_)) {
        if (!std::erase(archive->ids, msg_id)) return;
        if (archive->ids.empty()) dismissUndoBanner();
        else showUndoBanner("Undo still applies to " + std::to_string(archive->ids.size()) +
                            (archive->ids.size() == 1 ? " remaining message." : " remaining messages."));
    }
}

bool AppShell::undoLastSuppression() {
    return std::holds_alternative<UndoSuppressionState>(last_action_) && undoLastAction();
}

bool AppShell::undoLastAction() {
    std::string error;
    bool ok = true;
    if (const auto* suppression = std::get_if<UndoSuppressionState>(&last_action_)) {
        const auto& prior = suppression->previous;
        ok = prior ? engine_.store().addSuppression(prior->contact_or_domain, prior->kind, prior->reason,
                                                    prior->created_at, &error)
                   : engine_.removeSuppression(suppression->contact, &error);
    } else if (const auto* undoArchive = std::get_if<UndoArchive>(&last_action_)) {
        ok = engine_.setMessagesArchived(undoArchive->ids, !undoArchive->archived, &error);
    } else if (auto* undo = std::get_if<UndoMessages>(&last_action_)) {
        if (!undo->whitelist_entry.empty()) {
            const auto& prior = undo->previous;
            ok = prior
                     ? engine_.store().addWhitelist(prior->entry, prior->kind, prior->reason, prior->created_at, &error)
                     : engine_.removeWhitelist(undo->whitelist_entry, &error);
            if (ok) undo->whitelist_entry.clear();
        }
        // Keep only the remaining work if a database write fails partway through Undo.
        while (ok && !undo->ids.empty()) {
            ok = engine_.unignoreMessage(undo->ids.back(), &error);
            if (ok) undo->ids.pop_back();
        }
    } else {
        return false;
    }
    if (ok) {
        dismissUndoBanner();
        clearToasts();
    } else {
        showToast("Undo failed", error, nuski::ui::ToastSeverity::Error);
    }
    refreshNow();
    return ok;
}

void AppShell::showUndoBanner(std::string text) {
    if (!std::holds_alternative<UndoSuppressionState>(last_action_)) last_suppressed_contact_.clear();
    if (const auto* undo = actions_.find("triage.undo_suppress")) {
        text += "  (" + undo->shortcutHint + " to undo)";
    }
    undo_banner_label_->accessibleName = std::move(text);
    undo_banner_->visible = true;
}

void AppShell::dismissUndoBanner() {
    last_action_ = std::monostate{};
    last_suppressed_contact_.clear();
    undo_banner_->visible = false;
}

void AppShell::pasteFromClipboard() {
    std::string clip = ctx_.paste();
    if (clip.starts_with("\xef\xbb\xbf")) clip.erase(0, 3);
    if (clip.find_first_not_of(" \r\n\t") == std::string::npos) {
        openPasteDrawer()->showClipboardHint();
        return;
    }
    if (clip.find('\0') != std::string::npos || !core::isValidUtf8(clip)) {
        showToast("Clipboard is not plain text", "Open the original .eml file instead.", nuski::ui::ToastSeverity::Warning);
        return;
    }
    if (!parser::looksLikeEmailSource(clip)) {
        if (clip.size() > parser::kMaxRawMessageBytes) {
            showToast("Clipboard too large", "Open an .eml or .mbox file instead.", nuski::ui::ToastSeverity::Warning);
            return;
        }
        openPasteDrawer()->editor().setText(std::move(clip));
        return;
    }
    beginImport();
    engine_.ingestRawBytes(std::move(clip), core::IngestSource::Paste);
}

PasteDrawer* AppShell::openPasteDrawer() {
    while (top() != nullptr) {
        close(ctx_);
    }
    auto drawer = std::make_unique<PasteDrawer>();
    PasteDrawer* ptr = drawer.get();
    drawer->keep(drawer->rawSubmitted.connect(
        nuski::WeakRef<AppShell>(*this),
        [](AppShell& self, std::string raw_bytes) {
            self.beginImport();
            self.engine_.ingestRawBytes(std::move(raw_bytes), core::IngestSource::Paste);
        }));
    push(std::move(drawer), ctx_);
    return ptr;
}

SettingsDialog* AppShell::openSettingsDialog(std::string_view initial_tab) {
    while (top() != nullptr) {
        close(ctx_);
    }
    auto dlg = std::make_unique<SettingsDialog>(&engine_, &loop_);
    SettingsDialog* ptr = dlg.get();
    if (!initial_tab.empty()) {
        dlg->selectTab(initial_tab);
    }
    dlg->keep(dlg->profilesChanged.connect(nuski::WeakRef<AppShell>(*this), [](AppShell& self) {
        self.refreshSmtpProfiles();
        self.refreshNow();
    }));
    dlg->keep(
        dlg->whitelistChanged.connect(nuski::WeakRef<AppShell>(*this), [](AppShell& self, const std::string& entry) {
            const auto* undo = std::get_if<UndoMessages>(&self.last_action_);
            if (undo && undo->whitelist_entry == entry) self.dismissUndoBanner();
        }));
    dlg->keep(dlg->opsecModeChanged.connect(nuski::WeakRef<AppShell>(*this),
                                            [](AppShell& self, core::OpSecMode) {
                                                self.syncOpSecBadge();
                                                self.updateStatusBar();
                                            }));
    dlg->keep(dlg->autoSendEligibilityChanged.connect(nuski::WeakRef<AppShell>(*this),
                                                      [](AppShell& self, bool) {
                                                          self.syncAutoSendToggle();
                                                          self.updateStatusBar();
                                                      }));
    push(std::move(dlg), ctx_);
    return ptr;
}

nuski::ui::CommandPalette* AppShell::openCommandPalette() {
    while (top() != nullptr) {
        close(ctx_);
    }
    return &nuski::ui::CommandPalette::open(actions_, *this, ctx_);
}

void AppShell::openFilePicker() {
    if (!ctx_.window) {
        return;
    }
    nuski::window::FileDialogOptions opts;
    opts.title = "Open Email Files (.eml / .mbox)";
    opts.multiple = true;
    opts.filters = {{"Email files", {"eml", "mbox"}}};
    const auto picked = nuski::window::openFileDialog(ctx_.window, opts);
    auto paths = inputPaths(picked);
    if (paths.empty()) return;
    beginImport();
    engine_.ingestFiles(std::move(paths), core::IngestSource::FilePicker);
}

void AppShell::handleTrustMailhost(std::string hostname) {
    std::string err;
    const auto id = engine_.trustMailhostDomain(hostname, &err);
    if (!id.has_value()) {
        showToast(
            "Mailhost Error",
            toSafeAsciiLine(err, 120U),
            nuski::ui::ToastSeverity::Error,
            4000);
        return;
    }
    if (inspector_) {
        inspector_->setInferredMailhostHint(std::nullopt);
    }
    syncAutoSendToggle();
    updateStatusBar();
    showToast(
        "Mailhost Trusted",
        "Saved " + toSafeAsciiLine(hostname, 64U) + " as your inbound mail server.",
        nuski::ui::ToastSeverity::Success,
        3500);
}

void AppShell::syncInferredMailhostHint(const std::optional<core::MessageDetail>& detail) {
    if (!inspector_) {
        return;
    }
    if (!detail.has_value()) {
        inspector_->setInferredMailhostHint(std::nullopt);
        return;
    }
    for (const auto& mh : engine_.listMailhosts()) {
        if (mh.kind == core::MailhostKind::DirectIngress) {
            inspector_->setInferredMailhostHint(std::nullopt);
            return;
        }
    }
    for (const auto& h : detail->hops) {
        if (h.trust_class == core::TrustClass::InjectionBoundary && !h.by_host.empty()) {
            inspector_->setInferredMailhostHint(h.by_host);
            return;
        }
    }
    inspector_->setInferredMailhostHint(std::nullopt);
}

void AppShell::toggleTheme() {
    const auto current = std::ranges::find(kThemes, current_theme_, &ThemeChoice::theme);
    const auto next = (static_cast<std::size_t>(current - kThemes.begin()) + 1) % kThemes.size();
    setTheme(kThemes[next].theme);
}

void AppShell::setTheme(nuski::Theme theme) {
    const auto choice = std::ranges::find(kThemes, theme, &ThemeChoice::theme);
    if (choice == kThemes.end()) return;
    // Checkable menu actions toggle themselves before invoking their handler.
    for (const auto& item : kThemes) actions_.setChecked(item.action, item.theme == theme);
    if (theme == current_theme_) return;
    current_theme_ = theme;
    ctx_.theme = nuski::themeTokens(theme);
    const std::string_view name(choice->name);
    const std::span bytes(reinterpret_cast<const uint8_t*>(name.data()), name.size());
    if (!core::writeFileAtomicallySecure(engine_.store().dataDir() / kThemeFile, bytes, true)) {
        showToast("Theme applied for this session", "Could not save your theme preference.",
                  nuski::ui::ToastSeverity::Warning);
    }
    updateStatusBar();
    if (ctx_.window) {
        ctx_.window->requestFrame();
    }
}

void AppShell::showToast(
    std::string title,
    std::string body,
    nuski::ui::ToastSeverity severity,
    int duration_ms) {
    if (!toast_host_) {
        return;
    }
    toast_host_->visible = true;
    (void)toast_host_->show(
        toSafeAsciiLine(title, 64U),
        toSafeAsciiLine(body, 140U),
        duration_ms,
        severity);
    for (const auto& ch : toast_host_->children()) {
        if (ch) {
            ch->allowElide = true;
        }
    }
}

void AppShell::clearToasts() {
    if (!toast_host_) {
        return;
    }
    toast_host_->clear();
    toast_host_->visible = false;
}

void AppShell::paint(nuski::ui::Painter& p, nuski::ui::UiContext& c) {
    c.fill(p, bounds, c.theme.window);
}

bool AppShell::onFileDrop(const nuski::window::FileDropEvent& e, nuski::ui::UiContext&) {
    auto paths = inputPaths(e.paths);
    if (paths.empty()) {
        return false;
    }
    beginImport();
    engine_.ingestFiles(std::move(paths), core::IngestSource::FileDrop);
    return true;
}

int64_t AppShell::selectedSmtpProfileId() const noexcept {
    if (selected_smtp_index_ < smtp_profile_ids_.size()) {
        return smtp_profile_ids_[selected_smtp_index_];
    }
    return 0;
}

void AppShell::refreshSmtpProfiles() {
    if (!smtp_slot_) {
        return;
    }
    if (smtp_combo_) {
        smtp_slot_->take(*smtp_combo_);
        smtp_combo_ = nullptr;
    }
    smtp_profile_ids_.clear();

    const auto profiles = engine_.listProfiles(core::ProfileKind::Smtp);
    std::vector<std::string> options;
    if (profiles.empty()) {
        options.push_back("No profile");
        selected_smtp_index_ = 0;
    } else {
        options.reserve(profiles.size());
        smtp_profile_ids_.reserve(profiles.size());
        for (const auto& p : profiles) {
            options.push_back(toSafeAsciiLine(p.label.empty() ? p.host : p.label, 36U));
            smtp_profile_ids_.push_back(p.id);
        }
        if (selected_smtp_index_ >= options.size()) {
            selected_smtp_index_ = 0;
        }
    }

    auto& combo = smtp_slot_->emplace<nuski::ui::ComboBox>(std::move(options), selected_smtp_index_);
    combo.semanticId = "toolbar/smtp_profile";
    combo.accessibleName = "SMTP Profile";
    combo.states.enabled = !profiles.empty();
    combo.tooltip = profiles.empty() ? "Add an SMTP profile in Settings" : "Sending account";
    combo.allowElide = true;
    combo.flexGrow = 1.f;
    combo.minSize = {92.f, 32.f};
    smtp_combo_ = &combo;

    engine_.setActiveSmtpProfileId(selectedSmtpProfileId());

    combo.keep(combo.changed.connect(nuski::WeakRef<AppShell>(*this),
                                     [](AppShell& self, std::size_t idx) {
                                         self.selected_smtp_index_ = idx;
                                         self.engine_.setActiveSmtpProfileId(self.selectedSmtpProfileId());
                                         self.syncAutoSendToggle();
                                         self.refreshResumeButton();
                                         self.refreshNow();
                                     }));
    syncAutoSendToggle();
    refreshResumeButton();
    updateWorkflow();
}

void AppShell::refreshResumeButton() {
    resumable_targets_total_ = engine_.resumableTargetCount();
    updateResumeButton(*resume_failed_btn_, resumable_targets_total_, engine_, selectedSmtpProfileId());
}

void AppShell::syncOpSecBadge() {
    if (!opsec_badge_) {
        return;
    }
    const auto st = engine_.status();
    if (st.opsec_mode == core::OpSecMode::Active) {
        opsec_badge_->accessibleName = "ACTIVE";
        opsec_badge_->tooltip = "Active analysis may follow links from messages";
        opsec_badge_->tone = nuski::ui::StatusPill::Tone::Warning;
    } else {
        opsec_badge_->accessibleName = "PASSIVE";
        opsec_badge_->tooltip = "Passive analysis skips opening links from messages";
        opsec_badge_->tone = nuski::ui::StatusPill::Tone::Info;
    }
}

void AppShell::syncAutoSendToggle() {
    if (!auto_send_toggle_) {
        return;
    }
    const int64_t pid = selectedSmtpProfileId();
    const bool eligible = engine_.canEnableAutoSend(pid);
    if (!eligible && engine_.isAutoSendEnabled()) {
        (void)engine_.setAutoSendEnabled(false, pid);
    }
    const bool enabled = engine_.isAutoSendEnabled() && eligible;
    syncing_auto_send_ = true;
    auto_send_toggle_->setChecked(enabled);
    syncing_auto_send_ = false;
}

void AppShell::updateStatusBar() {
    std::size_t total = 0;
    std::size_t ready_targets_total = 0;
    std::size_t sent_targets_total = 0;
    std::size_t sending_targets_total = 0;
    std::size_t failed_targets_total = 0;
    std::size_t ignored_messages = 0;
    if (triage_) {
        const auto& rows = triage_->allSummaries();
        for (const auto& r : rows) {
            if (r.archived) continue;
            ++total;
            sent_targets_total += r.sent_count;
            if (r.state == core::MessageState::Ignored) {
                ++ignored_messages;
                continue;
            }
            ready_targets_total += r.approved_count;
            sending_targets_total += r.sending_count;
            failed_targets_total += r.failed_count;
        }
    }

    if (send_batch_btn_) {
        send_batch_btn_->states.enabled = ready_targets_total > 0 && !sending_button_ && !progress_running_;
        resume_failed_btn_->states.enabled = !sending_button_ && !progress_running_;
        send_batch_btn_->accessibleName =
            ready_targets_total > 0U
                ? ("Report All (" + std::to_string(ready_targets_total) + ")")
                : "Report All";
    }
    updateWorkflow();

    if (!status_bar_) {
        return;
    }

    std::string queue_seg =
        "Msgs: " + std::to_string(total) +
        " | Sent: " + std::to_string(sent_targets_total) +
        " | Ready: " + std::to_string(ready_targets_total);
    if (sending_targets_total > 0U) {
        queue_seg += " | Sending: " + std::to_string(sending_targets_total);
    }
    if (failed_targets_total > 0U) {
        queue_seg += " | Failed: " + std::to_string(failed_targets_total);
    }
    if (ignored_messages > 0U) {
        queue_seg += " | Ignored: " + std::to_string(ignored_messages);
    }
    status_bar_->setSegment("queue", std::move(queue_seg), false);
    status_bar_->setSegment(
        "filter",
        "View: " + (triage_ ? triage_->activeFilterLabel() : std::string("All Messages")),
        false);
    // Full refreshes and settings changes already synchronize the toolbar badge.
    status_bar_->setSegment(
        "opsec",
        "OpSec: " + (opsec_badge_ ? opsec_badge_->accessibleName : std::string("PASSIVE")),
        true);
    status_bar_->setSegment(
        "theme",
        std::string("Theme: ") + std::ranges::find(kThemes, current_theme_, &ThemeChoice::theme)->name,
        true);

    enableElideOnLabels(*status_bar_);
}

int runGuiShell(const cli::CliOptions& opts) {
    cli::EngineOptions engine_opts;
    if (opts.data_dir.has_value()) {
        engine_opts.data_dir = *opts.data_dir;
    }
    engine_opts.initial_opsec_mode = opts.opsec_mode;

    cli::EngineFacade engine(std::move(engine_opts));
    std::string init_err;
    if (!engine.initialize(&init_err)) {
        std::cerr << "Failed to initialize SpamSheriff engine: " << init_err << "\n";
        return 1;
    }

    const auto sys_font = nuski::gfx::defaultSystemFont();
    if (!sys_font.has_value()) {
        std::cerr << "Failed to discover default system font.\n";
        engine.shutdown();
        return 1;
    }
    const auto font_face = nuski::gfx::FontFace::loadFile(sys_font->path, sys_font->face_index);
    if (!font_face.has_value()) {
        std::cerr << "Failed to load system font face.\n";
        engine.shutdown();
        return 1;
    }

    nuski::EventLoop loop;
    nuski::window::WindowConfig cfg;
    cfg.title = "SpamSheriff";
    cfg.appId = "com.cyberfracture.spamsheriff";
    cfg.width = 1280;
    cfg.height = 800;
    cfg.minWidth = 1024;
    cfg.minHeight = 680;
    cfg.decorated = true;
    cfg.renderer = nuski::window::RendererPolicy::GpuFirst;

    auto win = nuski::window::Window::createNative(cfg, loop);
    if (!win) {
        std::cerr << "Failed to create native SpamSheriff window.\n";
        engine.shutdown();
        return 1;
    }

    auto presenter = nuski::gpu::createPresenter(win->surfaceHandle(), cfg.renderer, win.get());
    if (!presenter) {
        std::cerr << "Failed to create Nuski GPU-first presenter.\n";
        engine.shutdown();
        return 1;
    }

    nuski::ui::UiContext ctx(*font_face, nuski::themeTokens(nuski::Theme::Midnight), &loop);
    ctx.glyphs.fonts.enableSystemFallbacks();
    configureMonospaceFont(ctx);
    ctx.window = win.get();
    ctx.presenter = presenter.get();

    AppShell shell(engine, loop, ctx);
    nuski::a11y::PlatformA11y accessibility(
        loop,
        [&](const nuski::ui::SemanticActionRequest& request) {
            if (!ctx.window) return false;
            const bool handled = ctx.dispatchSemanticAction(shell, request);
            if (handled && ctx.window) {
                ctx.window->requestFrame();
            }
            return handled;
        },
        win->surfaceHandle().surface);
    ctx.addSemanticSnapshotObserver(&accessibility);
    nuski::gfx::DrawList draw_list;

    win->setEventCallback([&](const nuski::window::InputEvent& ev) {
        if (!ctx.window) return;
        if (std::holds_alternative<nuski::window::CloseEvent>(ev)) {
            // Stop dispatch immediately, but let any active paint callback unwind.
            ctx.window = nullptr;
            ctx.presenter = nullptr;
            loop.quit();
            return;
        }
        if (std::holds_alternative<nuski::window::ResizeEvent>(ev)) {
            win->requestFrame();
            return;
        }
        if (std::holds_alternative<nuski::window::PaintEvent>(ev)) {
            const auto pw = win->physicalWidth();
            const auto ph = win->physicalHeight();
            const float sc = win->scale();
            if (pw > 0U && ph > 0U) {
                (void)presenter->resize(pw, ph, sc);
                ctx.RenderFrame(
                    shell,
                    draw_list,
                    static_cast<float>(win->logicalWidth()),
                    static_cast<float>(win->logicalHeight()),
                    sc);
                if (!ctx.presenter) return;
                (void)presenter->present(
                    draw_list,
                    ctx.glyphs.atlas,
                    ctx.sprites.atlas,
                    nuski::ui::UiContext::rgba(ctx.theme.window));
            }
            return;
        }
        (void)ctx.dispatch(shell, ev);
    });

    win->setPlatformEventCallback([&](const nuski::window::PlatformEvent& ev) {
        if (ctx.window) (void)ctx.dispatch(shell, ev);
    });

    win->show();
    win->requestFrame();
    loop.run();

    win->setPlatformEventCallback({});
    win->setEventCallback({});
    ctx.removeSemanticSnapshotObserver(&accessibility);
    ctx.window = nullptr;
    ctx.presenter = nullptr;
    presenter.reset();
    win->close();
    engine.shutdown();
    return 0;
}

} // namespace spamsheriff::ui
