#include "ui/app_shell.h"

#include "core/paths.h"
#include "core/platform_file.h"

#include <nuski/window/window.h>

namespace spamsheriff::ui {
namespace {

using namespace nuski::ui;

// Keep a snapshot of one recipient. Background queue changes must never switch
// the site or the evidence while someone is filling in a form in another window.
class AbuseFormDialog final : public ModalDialog {
public:
    AbuseFormDialog(InspectorTabs& inspector, dispatch::AbuseForm form, std::string provider,
                    std::string guidance, std::string portal, std::function<bool()> submit)
        : ModalDialog("Abuse form fields"), inspector_(inspector), portal_(std::move(portal)) {
        semanticId = "form";
        preferred = {770.f, 576.f};
        body.gap = 8.f;
        auto& title = body.emplace<Label>(std::move(provider), 17.f);
        title.semanticId = "form/provider";
        title.allowElide = true;
        title.flexShrink = 0.f;
        auto& advice = body.emplace<Label>(std::move(guidance), 14.f);
        advice.semanticId = "form/guidance";
        advice.wordWrap = true;
        advice.flexShrink = 0.f;

        fields_.push_back({"description", "Description", std::move(form.description)});
        for (auto& field : form.fields) fields_.push_back(std::move(field));
        fields_.push_back({"email", "Redacted email", std::move(form.redacted_email)});

        auto& columns = body.emplace<FlexBox>(Direction::Row, 14.f);
        columns.flexGrow = 1.f;
        auto& scroll = columns.emplace<ScrollArea>();
        scroll.semanticId = "form/list";
        scroll.accessibleName = "Fields to copy";
        scroll.preferred.width = 256.f;
        scroll.flexShrink = 0.f;
        auto& rows = scroll.emplace<FlexBox>(Direction::Column, 4.f, 3.f);
        for (std::size_t i = 0; i < fields_.size(); ++i) {
            auto& field = fields_[i];
            auto& row = rows.emplace<FlexBox>(Direction::Row, 4.f);
            row.minSize.height = 32.f;
            row.flexShrink = 0.f;
            auto& name = row.emplace<Button>(field.label, ButtonVariant::Ghost);
            name.semanticId = "form/field/" + field.key;
            name.buttonSize = ButtonSize::Compact;
            name.flexGrow = 1.f;
            name.centered = false;
            name.allowElide = true;
            name.tooltip = "Preview " + field.label;
            selectors_.push_back(&name);
            keep(name.clicked.connect(nuski::WeakRef<AbuseFormDialog>(*this),
                [i](AbuseFormDialog& self) { self.selectField(i); }));
            auto& copy = row.emplace<Button>("Copy", ButtonVariant::Outline);
            copy.semanticId = "form/copy/" + field.key;
            copy.buttonSize = ButtonSize::Compact;
            copy.flexShrink = 0.f;
            copy.tooltip = "Copy " + field.label;
            keep(copy.clicked.connect(nuski::WeakRef<AbuseFormDialog>(*this),
                [i](AbuseFormDialog& self) { self.copyField(i); }));
        }

        auto& details = columns.emplace<FlexBox>(Direction::Column, 6.f);
        details.flexGrow = 1.f;
        details.preferred.width = 420.f;
        field_title_ = &details.emplace<Label>("", 14.f);
        field_title_->semanticId = "form/field_title";
        editor_ = &details.emplace<TextEdit>();
        editor_->semanticId = "form/value";
        editor_->sensitiveData = true;
        editor_->wordWrap = true;
        editor_->flexGrow = 1.f;
        editor_->minSize = {240.f, 160.f};
        auto& note = details.emplace<Label>(
            "Review IDs and tracking links before sharing. They can still identify you. You submit the form yourself.", 13.f, true);
        note.wordWrap = true;
        note.flexShrink = 0.f;
        status_ = &buttonBar.emplace<Label>("", 13.f);
        status_->semanticId = "form/status";
        status_->flexGrow = 1.f;
        status_->allowElide = true;
        auto& save = buttonBar.emplace<Button>("Save Redacted .eml", ButtonVariant::Outline);
        save.semanticId = "form/save";
        save.tooltip = "Save a copy of the email with recipient redactions and binary content removed";
        keep(save.clicked.connect(nuski::WeakRef<AbuseFormDialog>(*this), &AbuseFormDialog::saveEmail));
        if (!portal_.empty()) {
            copy_link_ = &buttonBar.emplace<Button>("Copy link", ButtonVariant::Outline);
            copy_link_->semanticId = "form/copy_link";
            copy_link_->visible = false;
            copy_link_->tooltip = portal_;
            keep(copy_link_->clicked.connect(nuski::WeakRef<AbuseFormDialog>(*this), [](AbuseFormDialog& self) {
                self.contextPtr()->copy(self.portal_);
                self.status_->accessibleName = "Link copied.";
            }));
            auto& open = buttonBar.emplace<Button>("Open form", ButtonVariant::Primary);
            open_ = &open;
            open.semanticId = "form/open";
            open.tooltip = portal_;
            keep(open.clicked.connect(nuski::WeakRef<AbuseFormDialog>(*this), &AbuseFormDialog::openPortal));
        }
        if (submit) {
            auto& mark = buttonBar.emplace<Button>("Mark submitted", ButtonVariant::Outline);
            mark.semanticId = "form/submitted";
            mark.tooltip = "Record this provider only after you submit the website form. Stops email retries for "
                           "this recipient.";
            keep(mark.clicked.connect(nuski::WeakRef<AbuseFormDialog>(*this),
                                      [submit = std::move(submit)](AbuseFormDialog& self) {
                                          if (submit())
                                              self.accept();
                                          else
                                              self.status_->accessibleName = "Refresh and retry.";
                                      }));
        }
        auto& done = buttonBar.emplace<Button>("Done", ButtonVariant::Tonal);
        done.semanticId = "form/done";
        keep(done.clicked.connect(nuski::WeakRef<ModalDialog>(*this), &ModalDialog::accept));
        initialFocus = nuski::WeakRef<Widget>(*selectors_.front());
        selectField(0);
    }

    void openPortal() {
        if (portal_.empty()) return;
        std::string error;
        const bool opened = inspector_.launchPortal(portal_, &error);
        open_->accessibleName = opened ? "Reopen form" : "Try again";
        copy_link_->visible = !opened;
        status_->accessibleName = opened ? "Form opened. Copy fields here." : "Browser unavailable. Copy the link.";
        status_->tooltip = status_->accessibleName;
    }

private:
    void selectField(std::size_t i) {
        if (selected_ == 0) fields_.front().value = editor_->text();
        selected_ = i;
        for (std::size_t j = 0; j < selectors_.size(); ++j) selectors_[j]->states.selected = j == i;
        const auto& field = fields_[i];
        constexpr std::size_t preview_limit = 65536;
        const bool shortened = i != 0 && field.value.size() > preview_limit;
        field_title_->accessibleName = field.label +
            (i == 0 ? " (editable)" : shortened ? " (preview only, Copy uses the full value)" : "");
        editor_->accessibleName = field.label;
        editor_->readOnly = i != 0;
        editor_->setText(shortened ? toSafeAsciiMultiline(field.value, preview_limit) : field.value);
        editor_->select(0, 0);
        status_->accessibleName.clear();
    }

    void copyField(std::size_t i) {
        selectField(i);
        if (fields_[i].value.empty()) {
            status_->accessibleName = "Enter a description first.";
            return;
        }
        if (auto* ctx = contextPtr()) {
            ctx->copy(fields_[i].value);
            status_->accessibleName = fields_[i].label + " copied.";
        }
    }

    void saveEmail() {
        auto* ctx = contextPtr();
        if (!ctx || !ctx->window) return;
        nuski::window::FileDialogOptions options;
        options.title = "Save redacted email";
        options.defaultName = "redacted-report.eml";
        options.filters = {{"Email", {"eml"}}};
        auto path = nuski::window::saveFileDialog(ctx->window, options);
        if (!path || path->empty()) return;
        const auto& message = fields_.back().value;
        const std::span bytes(reinterpret_cast<const uint8_t*>(message.data()), message.size());
        status_->accessibleName = core::writeFileAtomicallySecure(core::utf8ToPath(*path), bytes, false)
            ? "Redacted email saved." : "Could not save. Choose a new filename.";
    }

    InspectorTabs& inspector_;
    std::string portal_;
    std::vector<dispatch::AbuseFormField> fields_;
    std::vector<Button*> selectors_;
    std::size_t selected_ = std::string::npos;
    Label* field_title_ = nullptr;
    Label* status_ = nullptr;
    TextEdit* editor_ = nullptr;
    Button *open_ = nullptr, *copy_link_ = nullptr;
};

} // namespace

void AppShell::openAbuseForm(bool launch) {
    if (const auto target = inspector_->selectedTarget()) showAbuseForm(*target, launch);
}

void AppShell::openReportForm(const core::ReportFormLink& link) {
    // Delivery results may refer to a different message than the inspector.
    // A stale shortcut must never open a different provider or a new report.
    const auto target = engine_.store().getTargetById(link.target_id);
    const auto message = engine_.store().getMessageById(link.msg_id);
    if (!target || target->msg_id != link.msg_id || !engine_.needsReportForm(*target) ||
        !message || message->archived || message->state == core::MessageState::Ignored ||
        inspector_->portalFor(*target) != link.url) {
        showToast("Form no longer available", "Review this message in the queue.", ToastSeverity::Warning);
        return;
    }
    showAbuseForm(*target, true);
}

void AppShell::showAbuseForm(const core::TargetRecord& target, bool launch) {
    auto portal = inspector_->portalFor(target);
    if (launch && portal.empty()) {
        showToast("Form unavailable", "No verified reporting site for this provider.", ToastSeverity::Warning);
        return;
    }
    auto form = engine_.buildFormForTarget(target.id);
    if (form.fields.empty()) {
        std::string error;
        if (launch && inspector_->launchPortal(portal, &error)) {
            showToast("Form opened", "Original email unavailable. No fields could be prepared.", ToastSeverity::Warning);
        } else {
            showToast("Form unavailable", "The original email could not be read.", ToastSeverity::Warning);
        }
        return;
    }
    const auto* op = engine_.reportOperator(target);
    auto provider = op ? op->name : toSafeAsciiLine(target.operator_name, 100U);
    if (provider.empty()) provider = toSafeAsciiLine(target.abuse_contact, 100U);
    provider = "Message #" + std::to_string(target.msg_id) + "  /  " + provider;
    std::string guidance = op ? op->report_guidance : "";
    if (op && op->abuse_email == "abuse@google.com" && target.role == core::TargetRole::SaasBackend) {
        guidance = "Use the report option for the specific Google service. Include the exact resource URL and what you observed.";
    }
    if (target.role == core::TargetRole::Registrar) {
        guidance = "Check for DNS abuse first. Send ordinary spam complaints to the sending provider. " + guidance;
    } else if (guidance.empty()) {
        guidance = "Select a field to review it. Use Copy beside each field to paste its value into the provider's form.";
    }
    std::function<bool()> submit;
    if (!portal.empty() && !target.form_submitted && target.decision_state != core::DecisionState::Accepted &&
        target.decision_state != core::DecisionState::DeliveryUnknown && !progress_running_) {
        submit = [this, id = target.id] {
            if (!engine_.recordCase(id, cases::Action::Submitted)) return false;
            showToast("Form submitted", "Recorded for this provider. Use Cases to reopen.");
            return true;
        };
    }
    auto dialog = std::make_unique<AbuseFormDialog>(*inspector_, std::move(form), std::move(provider),
                                                    std::move(guidance), std::move(portal), std::move(submit));
    auto* view = dialog.get();
    push(std::move(dialog), ctx_);
    if (launch) view->openPortal();
}

} // namespace spamsheriff::ui
