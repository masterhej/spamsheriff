#pragma once

#include "cli/cli_runner.h"
#include "cli/engine_facade.h"
#include "core/types.h"
#include "ui/inspector_tabs.h"
#include "ui/paste_drawer.h"
#include "ui/settings_dialog.h"
#include "ui/triage_view.h"

#include <nuski/core/event_loop.h>
#include <nuski/core/theme.h>
#include <nuski/ui/app_chrome.h>
#include <nuski/ui/controls.h>
#include <nuski/ui/desktop_controls.h>
#include <nuski/ui/layout.h>

#include <atomic>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace spamsheriff::ui {

class DeliveryView;

// Root 3-pane SpamSheriff forensic cockpit shell.
// Inherits OverlayStack so modals (PasteDrawer, SettingsDialog, CommandPalette),
// popup menus, toasts, and root FileDropEvent bubbling integrate cleanly.
class AppShell : public nuski::ui::OverlayStack {
public:
    static constexpr int kCoalesceIntervalMs = 33; // <= 30 Hz UI snapshot coalescing

    AppShell(cli::EngineFacade& engine, nuski::EventLoop& loop, nuski::ui::UiContext& ctx);
    ~AppShell() override;
    void arrange(nuski::gfx::RectF area) override;

    AppShell(const AppShell&) = delete;
    AppShell& operator=(const AppShell&) = delete;

    // Thread-safe coalesced snapshot ingress (<= 30 Hz one-shot timer; zero repeating timers).
    void enqueueRowSnapshot(std::vector<core::RowSummary> rows);
    void enqueueTranscriptLine(std::string line);
    void refreshNow();

    // Modals & primary commands
    void pasteFromClipboard();
    PasteDrawer* openPasteDrawer();
    void openArchiveDialog();
    void openAboutDialog();
    void openReportingGuide();
    void openStatistics();
    void openOutcomes();
    void openMailbox();
    void openPreferences();
    void openTutorial();
    void openUpdates();
    void configureSync();
    void syncMailbox(int64_t profile, std::string folder, bool replies);
    void applyPreferences();
    void configureCommands();
    void notifyDesktop(std::string message);
    void openCases(bool search = false);
    void openBatchReview(int64_t profile, bool retry);
    void openPrivacy();
    SettingsDialog* openSettingsDialog(std::string_view initial_tab = "profiles");
    nuski::ui::CommandPalette* openCommandPalette();
    void openFilePicker();
    void triggerSendBatch();
    void triggerResumeFailedBatch();
    void triggerResumeMessageFailed(int64_t msg_id);
    void triggerSendMessageReports(int64_t msg_id);
    void ignoreMessage(int64_t msg_id);
    void unignoreMessage(int64_t msg_id);
    void whitelistMessage(int64_t msg_id);
    void deleteMessage(int64_t msg_id);
    bool undoLastAction();
    bool undoLastSuppression();
    void toggleTheme();
    void setTheme(nuski::Theme theme);
    void showToast(
        std::string title,
        std::string body,
        nuski::ui::ToastSeverity severity = nuski::ui::ToastSeverity::Info,
        int duration_ms = 3500);
    void clearToasts();

    // Root paint & file-drop handling
    void paint(nuski::ui::Painter& p, nuski::ui::UiContext& c) override;
    bool onFileDrop(const nuski::window::FileDropEvent& e, nuski::ui::UiContext& c) override;

    // Accessors for UI integration and automated tests
    [[nodiscard]] nuski::ui::MenuBar& menuBar() noexcept { return *menu_bar_; }
    [[nodiscard]] nuski::ui::ToolBar& toolBar() noexcept { return *tool_bar_; }
    [[nodiscard]] nuski::ui::Splitter& mainSplitter() noexcept { return *main_splitter_; }
    [[nodiscard]] TriageView& triageView() noexcept { return *triage_; }
    [[nodiscard]] InspectorTabs& inspectorTabs() noexcept { return *inspector_; }
    [[nodiscard]] std::optional<int64_t> selectedMessageId() const noexcept {
        return selected_msg_id_;
    }
    [[nodiscard]] nuski::ui::ActionRegistry& actionRegistry() noexcept { return actions_; }
    [[nodiscard]] nuski::ui::StatusBar& statusBar() noexcept { return *status_bar_; }
    [[nodiscard]] nuski::ui::ToastHost& toastHost() noexcept { return *toast_host_; }
    [[nodiscard]] nuski::ui::Button& resumeFailedButton() noexcept { return *resume_failed_btn_; }
    [[nodiscard]] nuski::ui::ToggleSwitch& autoSendToggle() noexcept { return *auto_send_toggle_; }
    [[nodiscard]] nuski::ui::StatusPill& opsecBadge() noexcept { return *opsec_badge_; }
    [[nodiscard]] bool isUndoBannerVisible() const noexcept {
        return undo_banner_ && undo_banner_->visible;
    }
    [[nodiscard]] const std::string& lastSuppressedContact() const noexcept {
        return last_suppressed_contact_;
    }
    [[nodiscard]] uint64_t appliedSnapshotCount() const noexcept {
        return applied_snapshots_;
    }
    [[nodiscard]] double lastApplyDurationMs() const noexcept {
        return last_apply_duration_ms_;
    }
    [[nodiscard]] uint64_t sendBatchInvocationCount() const noexcept {
        return send_batch_invocations_;
    }
    [[nodiscard]] int64_t selectedSmtpProfileId() const noexcept;
    void setDryRunDispatch(bool dry_run) noexcept { dry_run_dispatch_ = dry_run; }

private:
    void registerActions();
    void buildChrome();
    void buildWelcome(nuski::ui::FlexBox& parent);
    void openAbuseForm(bool launch);
    void openReportForm(const core::ReportFormLink& link);
    void showAbuseForm(const core::TargetRecord& target, bool launch);
    void buildWorkflowBar(nuski::ui::FlexBox& parent);
    void updateWorkflow();
    void updateDeliveryForms(const std::vector<core::RowSummary>& rows);
    const std::vector<core::ReportFormLink>* workflowForms() const;
    void stepForm(int direction);
    void selectReportForm(int64_t target_id);
    void focusSuggestedForm();
    void beginImport();
    void updateImport();
    void startDispatch(std::optional<int64_t> message, bool retry);
    void wireEngineObservers();
    void buildProgressButton(nuski::ui::FlexBox& toolbar);
    void buildDeliveryView(nuski::ui::FlexBox& parent);
    void showProgress(bool expanded);
    void startProgress();
    void updateProgress();
    void finishProgress(const cli::BatchDispatchSummary& summary);
    using DeliveryEvent = std::variant<cli::ReportProgress, cli::BatchDispatchSummary>;
    void enqueueDelivery(DeliveryEvent event);
    void applyDeliveryEvents(std::vector<DeliveryEvent> events);

    void scheduleCoalescedFlush();
    void onCoalescePosted();
    void flushCoalescedUpdates();
    void applyRowSnapshot(std::vector<core::RowSummary> rows);

    void onMessageSelected(int64_t msg_id);
    void onSelectionCleared();
    void handleApproveMessage(int64_t msg_id);
    void handleHoldMessage(int64_t msg_id);
    void handleToggleApproveHoldMessage(int64_t msg_id);
    void handleSuppressMessage(int64_t msg_id);
    void handleSuppressContact(std::string contact);
    void handleTrustMailhost(std::string hostname);
    void handleBatchComplete(const cli::BatchDispatchSummary& summary);
    void refreshResumeButton();
    void refreshSmtpProfiles();
    void syncOpSecBadge();
    void syncAutoSendToggle();
    void syncInferredMailhostHint(const std::optional<core::MessageDetail>& detail);
    void updateStatusBar();
    void toggleIgnoreMessage(int64_t msg_id);
    void showUndoBanner(std::string text);
    void dismissUndoBanner();
    void removeMessageFromUndo(int64_t msg_id);

    cli::EngineFacade& engine_;
    nuski::EventLoop& loop_;
    nuski::ui::UiContext& ctx_;
    nuski::EventLoop::Poster poster_;

    nuski::ui::ActionRegistry actions_;
    nuski::ui::MenuBar* menu_bar_ = nullptr;
    nuski::ui::ToolBar* tool_bar_ = nullptr;
    nuski::ui::StatusPill* opsec_badge_ = nullptr;
    nuski::ui::ToggleSwitch* auto_send_toggle_ = nullptr;
    nuski::ui::FlexBox* smtp_slot_ = nullptr;
    nuski::ui::ComboBox* smtp_combo_ = nullptr;
    nuski::ui::Button* resume_failed_btn_ = nullptr;
    nuski::ui::Button* send_batch_btn_ = nullptr;
    nuski::ui::Button* sending_button_ = nullptr;
    DeliveryView* delivery_ = nullptr;
    nuski::ui::Button* edit_source_btn_ = nullptr;
    nuski::ui::Label* smtp_label_ = nullptr;
    nuski::ui::Button* progress_btn_ = nullptr;
    bool progress_running_ = false;
    bool progress_expanded_ = false;
    std::string dispatch_hint_;
    nuski::ui::FlexBox* workflow_ = nullptr;
    nuski::ui::StatusPill* workflow_badge_ = nullptr;
    nuski::ui::Label* workflow_hint_ = nullptr;
    nuski::ui::Button* workflow_action_ = nullptr;
    nuski::ui::ProgressBar* workflow_progress_ = nullptr;
    enum class NextStep { None, AllMessages, Smtp, Report, Transcript, Hops, Form };
    nuski::ui::Button *previous_form_ = nullptr, *next_form_ = nullptr;
    std::optional<core::ReportFormLink> suggested_form_;
    std::vector<core::ReportFormLink> delivery_forms_;
    NextStep next_step_ = NextStep::None;
    std::optional<cli::IntakeProgress> import_start_;
    nuski::ui::FlexBox* undo_banner_ = nullptr;
    nuski::ui::Label* undo_banner_label_ = nullptr;
    nuski::ui::FlexBox* welcome_ = nullptr;
    nuski::ui::Splitter* main_splitter_ = nullptr;
    TriageView* triage_ = nullptr;
    InspectorTabs* inspector_ = nullptr;
    nuski::ui::StatusBar* status_bar_ = nullptr;
    nuski::ui::ToastHost* toast_host_ = nullptr;

    struct UndoSuppressionState {
        std::string contact;
        std::optional<store::Store::SuppressionRecord> previous;
    };

    struct UndoMessages {
        std::vector<int64_t> ids;
        std::string whitelist_entry;
        std::optional<store::Store::WhitelistRecord> previous;
    };

    struct UndoArchive {
        std::vector<int64_t> ids;
        bool archived;
    };

    std::vector<int64_t> smtp_profile_ids_;
    std::size_t resumable_targets_total_ = 0;
    std::size_t selected_smtp_index_ = 0;
    std::optional<int64_t> selected_msg_id_;
    std::optional<core::RowSummary> last_inspected_summary_;
    std::string last_suppressed_contact_;
    std::variant<std::monostate, UndoSuppressionState, UndoMessages, UndoArchive> last_action_;
    bool syncing_auto_send_ = false;
    bool dry_run_dispatch_ = false;
    bool select_newest_on_next_snapshot_ = false;
    int64_t highest_seen_msg_id_ = 0;
    nuski::Theme current_theme_ = nuski::Theme::Midnight;

    // Coalescing state (0 repeating timers)
    std::shared_ptr<std::atomic<bool>> alive_ = std::make_shared<std::atomic<bool>>(true);
    std::mutex pending_mu_;
    std::optional<std::vector<core::RowSummary>> pending_rows_;
    std::vector<std::string> pending_transcript_lines_;
    std::vector<DeliveryEvent> pending_delivery_;
    std::atomic<bool> flush_scheduled_{false};
    nuski::Clock::Time last_flush_time_{-100};
    struct Desktop;
    std::shared_ptr<Desktop> desktop_;
    bool syncing_ = false;
    nuski::EventLoop::TimerId sync_timer_{0};
    nuski::EventLoop::TimerId coalesce_timer_{0};

    uint64_t applied_snapshots_ = 0;
    double last_apply_duration_ms_ = 0.0;
    uint64_t send_batch_invocations_ = 0;
};

// Launches the native GPU-first SpamSheriff GUI window.
[[nodiscard]] int runGuiShell(const cli::CliOptions& opts);

} // namespace spamsheriff::ui
