#include "ui/app_shell.h"

#include <nuski/window/window.h>

#include <algorithm>

namespace spamsheriff::ui {
namespace {

using Tone = nuski::ui::StatusPill::Tone;
using Severity = nuski::ui::ToastSeverity;

std::string counted(std::size_t count, const char* singular, const char* plural) {
    return std::to_string(count) + " " + (count == 1 ? singular : plural);
}

} // namespace

void AppShell::buildWorkflowBar(nuski::ui::FlexBox& parent) {
    using namespace nuski::ui;
    workflow_ = &parent.emplace<FlexBox>(Direction::Row, 10.f);
    workflow_->semanticId = "shell/workflow";
    workflow_->role = SemanticRole::StatusBar;
    workflow_->align = Align::Center;
    workflow_->insets = {10, 4, 10, 4};
    workflow_->flexShrink = 0.f;
    workflow_->minSize.height = 38.f;

    workflow_badge_ = &workflow_->emplace<StatusPill>("");
    workflow_badge_->semanticId = "workflow/state";
    workflow_badge_->flexShrink = 0.f;
    workflow_hint_ = &workflow_->emplace<Label>("", 14.f);
    workflow_hint_->semanticId = "workflow/hint";
    workflow_hint_->flexGrow = 1.f;
    workflow_hint_->allowElide = true;
    workflow_progress_ = &workflow_->emplace<ProgressBar>();
    workflow_progress_->semanticId = "workflow/progress";
    workflow_progress_->preferred = {144.f, 8.f};
    auto formButton = [&](std::string label, std::string id, int direction) {
        auto& button = workflow_->emplace<Button>(std::move(label), ButtonVariant::Outline);
        button.semanticId = std::move(id);
        button.buttonSize = ButtonSize::Compact;
        button.flexShrink = 0;
        button.visible = false;
        keep(button.clicked.connect(nuski::WeakRef<AppShell>(*this), [direction](AppShell& self) {
            self.stepForm(direction);
        }));
        return &button;
    };
    previous_form_ = formButton("Previous", "workflow/previous_form", -1);
    next_form_ = formButton("Next", "workflow/next_form", 1);
    workflow_action_ = &workflow_->emplace<Button>("", ButtonVariant::Outline);
    workflow_action_->semanticId = "workflow/action";
    workflow_action_->buttonSize = ButtonSize::Compact;
    workflow_action_->flexShrink = 0.f;
    keep(workflow_action_->clicked.connect(nuski::WeakRef<AppShell>(*this), [](AppShell& self) {
        const auto step = self.next_step_;
        if (step != NextStep::Form && self.progress_expanded_) self.showProgress(false);
        switch (step) {
            case NextStep::Form:
                if (self.suggested_form_) self.openReportForm(*self.suggested_form_);
                break;
            case NextStep::AllMessages:
                self.triage_->setActiveFilter(std::string(TriageView::kFilterAll));
                break;
            case NextStep::Smtp: self.openSettingsDialog("profiles")->showSendingSetupHint(); break;
            case NextStep::Report: self.inspector_->selectTab("targets"); break;
            case NextStep::Transcript: self.inspector_->selectTab("transcript"); break;
            case NextStep::Hops: self.inspector_->selectTab("hops"); break;
            case NextStep::None: break;
        }
    }));
}

const std::vector<core::ReportFormLink>* AppShell::workflowForms() const {
    if (progress_expanded_) return delivery_forms_.empty() ? nullptr : &delivery_forms_;
    const auto& row = last_inspected_summary_;
    if (!row || row->archived || row->state == core::MessageState::Ignored ||
        row->sending_count || row->forms.empty()) return nullptr;
    return &row->forms;
}

void AppShell::focusSuggestedForm() {
    if (!progress_expanded_ && next_step_ == NextStep::Form && suggested_form_ &&
        triage_->activeFilter() == TriageView::kFilterForms) {
        inspector_->focusFormTarget(suggested_form_->target_id);
    }
}

void AppShell::selectReportForm(int64_t target_id) {
    const auto* forms = workflowForms();
    if (!forms) return;
    auto it = std::ranges::find(*forms, target_id, &core::ReportFormLink::target_id);
    if (it == forms->end()) return;
    suggested_form_ = *it;
    updateWorkflow();
}

void AppShell::stepForm(int direction) {
    const auto* forms = workflowForms();
    if (!forms || !suggested_form_) return;
    auto it = std::ranges::find(*forms, *suggested_form_);
    if (it == forms->end()) return;
    if (direction > 0 && it + 1 != forms->end()) ++it;
    else if (direction < 0 && it != forms->begin()) --it;
    suggested_form_ = *it;
    if (!progress_expanded_) inspector_->focusFormTarget(it->target_id);
    updateWorkflow();
}

void AppShell::updateWorkflow() {
    const auto show = [this](std::string state, Tone tone, std::string hint,
                             NextStep step = NextStep::None, std::string action = {}) {
        workflow_->visible = true;
        workflow_badge_->accessibleName = std::move(state);
        workflow_badge_->tone = tone;
        workflow_hint_->accessibleName = std::move(hint);
        workflow_hint_->tooltip = workflow_hint_->accessibleName;
        if ((step == NextStep::Transcript && inspector_->currentTabKey() == "transcript") ||
            (step == NextStep::Hops && inspector_->currentTabKey() == "hops")) {
            step = NextStep::Report;
            action = "Back to Report";
        }
        next_step_ = step;
        workflow_action_->tooltip.clear();
        workflow_action_->visible = step != NextStep::None;
        workflow_action_->accessibleName = std::move(action);
    };

    previous_form_->visible = next_form_->visible = false;
    const bool busy = progress_running_ || sending_button_ || import_start_;
    workflow_progress_->setIndeterminate(busy);
    workflow_progress_->visible = busy;
    const auto& row = last_inspected_summary_;
    if (sending_button_ || progress_running_) {
        workflow_progress_->accessibleName = "Sending reports";
        show("Sending", Tone::Info, dispatch_hint_);
    } else if (import_start_) {
        const auto progress = engine_.intakeProgress();
        const auto added = progress.added - import_start_->added;
        workflow_progress_->accessibleName = "Analyzing email";
        show("Analyzing", Tone::Info, added ? std::to_string(added) + " added so far. Checking remaining messages"
                                           : "Checking email headers, delivery routes and abuse contacts");
    } else if (triage_->allSummaries().empty()) {
        workflow_->visible = false;
    } else if (const auto* forms = workflowForms()) {
        auto current = suggested_form_ ? std::ranges::find(*forms, *suggested_form_) : forms->end();
        if (current == forms->end()) {
            current = std::ranges::find(*forms, true, &core::ReportFormLink::rejected);
            if (current == forms->end()) current = forms->begin();
        }
        suggested_form_ = *current;
        previous_form_->visible = next_form_->visible = forms->size() > 1;
        previous_form_->states.enabled = current != forms->begin();
        next_form_->states.enabled = current + 1 != forms->end();
        const auto position = forms->size() == 1 ? "Report form" :
            "Form " + std::to_string(current - forms->begin() + 1) + " of " + std::to_string(forms->size());
        auto hint = "Message #" + std::to_string(current->msg_id) + "  /  " + toSafeAsciiLine(current->provider, 54);
        hint += current->rejected ? "  /  Email rejected. Report online instead." :
                                    "  /  Open the site with redacted fields ready to copy.";
        show(position, current->rejected ? Tone::Warning : Tone::Info, std::move(hint), NextStep::Form, "Open form");
        workflow_action_->tooltip = current->url;
    } else if (!row && triage_->activeFilter() == TriageView::kFilterArchived) {
        show("Archive empty", Tone::Neutral, "Use Archive in the queue to put messages here.",
             NextStep::AllMessages, "Show All Messages");
    } else if (!row && triage_->activeFilter() == TriageView::kFilterAll) {
        show("Queue clear", Tone::Success, "Open Archived to review or restore previous messages.");
    } else if (!row) {
        show("No matches", Tone::Neutral, "This view is empty. Your other messages are still in the queue.",
             NextStep::AllMessages, "Show All Messages");
    } else if (row->archived) {
        show("Archived", Tone::Neutral, "Excluded from sending and retries. Use Restore to return it to the queue.");
    } else if (row->state == core::MessageState::Ignored) {
        show("Ignored", Tone::Neutral, "This message is excluded from reporting. Choose Restore to review it again.");
    } else if (row->sending_count) {
        show("Sending", Tone::Info, "Follow delivery in the Transcript tab.", NextStep::Transcript, "View Transcript");
    } else if (row->failed_count) {
        show("Check delivery", Tone::Warning, "Some reports failed or are unconfirmed. Check the transcript before retrying.",
             NextStep::Transcript, "View Transcript");
    } else if (row->approved_count && selectedSmtpProfileId() <= 0) {
        show("Set up sending", Tone::Warning, "You can review reports now. Add an SMTP profile to send them.",
             NextStep::Smtp, "Set Up SMTP");
    } else if (row->approved_count) {
        show("Ready", Tone::Info, "Send Reports applies to this message. Report All sends every approved report in the queue.",
             inspector_->currentTabKey() == "targets" ? NextStep::None : NextStep::Report, "View Report");
    } else if (row->portal_count && row->sent_count == row->target_count) {
        show("Manual submission", Tone::Info, "Review the provider and the redacted evidence in Form Fields.",
             inspector_->currentTabKey() == "targets" ? NextStep::None : NextStep::Report, "View Report");
    } else if (row->target_count && row->sent_count == row->target_count) {
        show("Sent", Tone::Success, "All email reports for this message were accepted by the SMTP server.",
             NextStep::Transcript, "View Transcript");
    } else if (row->submitted_count && !row->target_count) {
        show("Form submitted", Tone::Success, "Submission recorded. Track the provider response in Cases.");
    } else if (!row->target_count) {
        show("No recipients", Tone::Neutral, "No abuse contacts were found. Check the delivery route and original headers.",
             NextStep::Hops, "View Hops");
    } else {
        show("Review", Tone::Neutral, "Select a recipient to preview the report. Check the boxes to approve sending.",
             inspector_->currentTabKey() == "targets" ? NextStep::None : NextStep::Report, "View Report");
    }
}

void AppShell::beginImport() {
    if (progress_expanded_) showProgress(false);
    if (!import_start_) import_start_ = engine_.intakeProgress();
    select_newest_on_next_snapshot_ = true;
    updateWorkflow();
    // Even empty folders and oversized pastes that enqueue no work must settle.
    scheduleCoalescedFlush();
}

void AppShell::updateImport() {
    if (!import_start_) return;
    const auto progress = engine_.intakeProgress();
    if (progress.pending) {
        updateWorkflow();
        return;
    }
    {
        // Wait for the last row update before clearing the new-message selection.
        std::lock_guard<std::mutex> lock(pending_mu_);
        if (pending_rows_) return;
    }
    const auto added = progress.added - import_start_->added;
    const auto duplicates = progress.duplicates - import_start_->duplicates;
    const auto replies = progress.replies - import_start_->replies;
    const auto skipped = progress.skipped - import_start_->skipped;
    import_start_.reset();
    select_newest_on_next_snapshot_ = false;
    updateWorkflow();

    if (replies) {
        showToast("Review provider replies",
                  std::to_string(replies) + " in Cases / Replies. " + std::to_string(added) + " emails added.");
    } else if (!added && !skipped && duplicates) {
        showToast("Already in the queue", counted(duplicates, "duplicate skipped", "duplicates skipped"));
    } else if (!added) {
        showToast("No messages added", "Check the source and the 25 MB limit.", Severity::Warning);
    } else {
        auto title = counted(added, "message added", "messages added");
        std::string detail;
        if (duplicates) detail = counted(duplicates, "duplicate", "duplicates");
        if (skipped) detail += (detail.empty() ? "" : ", ") + std::to_string(skipped) + " skipped";
        showToast(std::move(title), std::move(detail), skipped ? Severity::Warning : Severity::Success, 2400);
    }
}

void AppShell::triggerSendBatch() { startDispatch(std::nullopt, false); }
void AppShell::triggerSendMessageReports(int64_t id) { startDispatch(id, false); }
void AppShell::triggerResumeFailedBatch() { startDispatch(std::nullopt, true); }
void AppShell::triggerResumeMessageFailed(int64_t id) { startDispatch(id, true); }

void AppShell::startDispatch(std::optional<int64_t> message, bool retry) {
    if (sending_button_ || progress_running_) return;
    ++send_batch_invocations_;
    const auto profile = selectedSmtpProfileId();
    if (!dry_run_dispatch_) {
        std::size_t ready = 0;
        for (const auto& row : engine_.listRowSummaries()) {
            if (message && *message != row.msg_id) continue;
            if (!row.archived && row.state != core::MessageState::Ignored) ready += row.approved_count;
        }
        if (!retry && !ready) {
            showToast("No reports selected", "Check recipients in the Report tab.", Severity::Warning);
            return;
        }
        if (retry && !engine_.resumableTargetCount(message) && !engine_.isSmtpProfilePaused(profile)) {
            showToast("Nothing to retry", "No failed reports are eligible.");
            return;
        }
        if (profile <= 0) {
            openSettingsDialog("profiles")->showSendingSetupHint();
            return;
        }
        if (!message && engine_.store().getProfile(profile)) {
            if (engine_.reviewBatch(retry).empty()) {
                showToast("Nothing to send",
                          "No eligible recipients remain. Review the report and delivery history.");
                return;
            }
            openBatchReview(profile, retry);
            return;
        }
        dispatch_hint_ = retry ? "Resuming delivery" : "Sending " + counted(ready, "report", "reports");
        dispatch_hint_ += message ? " for message #" + std::to_string(*message) : " across the queue";
        dispatch_hint_ += ". Keep SpamSheriff open.";
        sending_button_ = message ? (retry ? &inspector_->retryFailedButton() : &inspector_->sendReportsButton())
                                  : (retry ? resume_failed_btn_ : send_batch_btn_);
        sending_button_->setLoading(true);
        startProgress();
        updateStatusBar();
    }

    if (retry) {
        if (message) engine_.resumeFailedForMessage(*message, profile, dry_run_dispatch_);
        else engine_.resumeFailedBatch(profile, dry_run_dispatch_);
    } else {
        if (message) engine_.sendApprovedForMessage(*message, profile, dry_run_dispatch_);
        else engine_.sendApprovedBatch(profile, dry_run_dispatch_);
    }
}

void AppShell::handleBatchComplete(const cli::BatchDispatchSummary& summary) {
    using Failure = cli::BatchDispatchSummary::Failure;
    if (sending_button_) sending_button_->setLoading(false);
    sending_button_ = nullptr;
    if (progress_running_) {
        finishProgress(summary);
        notifyDesktop("Reporting finished. Review delivery and form status in SpamSheriff.");
    }
    inspector_->setDispatchBusy(false);
    if (summary.failure == Failure::MissingProfile) refreshSmtpProfiles();
    refreshNow();
    if (ctx_.window) ctx_.window->requestFrame();

    // One result per operation. Individual outcomes remain in the queue and transcript.
    const auto sent = std::to_string(summary.sent_count) + " sent";
    if (summary.failure != Failure::None) {
        const char* reason = "Check the queue and SMTP settings.";
        switch (summary.failure) {
            case Failure::MissingProfile: reason = "Choose a saved SMTP profile in Settings."; break;
            case Failure::Credentials: reason = "Re-enter the SMTP password in Settings."; break;
            case Failure::DispatchLock: reason = "Check for another send in progress."; break;
            default: break;
        }
        showToast("Sending stopped", reason, Severity::Error, 6500);
    } else if (summary.quota_exceeded || summary.profile_paused) {
        std::string title = summary.quota_exceeded ? "SMTP limit reached" : "SMTP profile paused";
        if (summary.retry_after_seconds > 0) title += " - wait " + std::to_string(summary.retry_after_seconds) + "s";
        showToast(title, sent + ", " + std::to_string(summary.deferred_count) + " waiting. " +
                  (resumable_targets_total_ ? "Resume Failed." : "Resume SMTP."), Severity::Warning, 8000);
    } else if (dry_run_dispatch_) {
        showToast("Dry run complete", "No reports sent.");
    } else if (summary.delivery_unknown_count) {
        showToast(sent + ", " + std::to_string(summary.delivery_unknown_count) + " unconfirmed",
                  "Check the transcript before retrying.", Severity::Warning, 7000);
    } else if (summary.deferred_count || summary.rejected_count) {
        showToast(sent + ", " + std::to_string(summary.deferred_count + summary.rejected_count) + " failed",
                  "Check the Transcript tab for details.", Severity::Error, 6500);
    } else if (summary.skipped_count || !summary.sent_count) {
        showToast(sent + ", " + std::to_string(summary.skipped_count) + " skipped",
                  "Review recipients and send limits.", Severity::Warning);
    } else {
        showToast(counted(summary.sent_count, "report sent", "reports sent"),
                  "Accepted by the SMTP server.", Severity::Success);
    }
}

} // namespace spamsheriff::ui
