#include "ui/paste_drawer.h"
#include "parser/ingest_splitter.h"

#include <utility>

namespace spamsheriff::ui {

PasteDrawer::PasteDrawer()
    : nuski::ui::ModalDialog("Paste Raw Email Source") {
    semanticId = "paste_drawer";
    // Keep Dialog container non-focusable so FocusTraversal and HitTargetOcclusion
    // target the interactive controls inside the modal rather than the dialog shell.
    states.focusable = false;
    preferred = {720.f, 520.f};
    minSize = {520.f, 380.f};

    heading.semanticId = "paste_drawer/heading";
    heading.allowElide = true;
    heading.flexShrink = 0.f;

    body.semanticId = "paste_drawer/body";
    buttonBar.semanticId = "paste_drawer/buttons";
    buttonBar.flexShrink = 0.f;

    auto& prompt = body.emplace<nuski::ui::Label>(
        "Use Show original or View source in your mail app. Paste one or more complete messages.", 13.f, true);
    prompt.semanticId = "paste_drawer/prompt";
    prompt.allowElide = true;
    prompt.flexShrink = 0.f;

    auto& edit = body.emplace<nuski::ui::TextEdit>();
    edit.semanticId = "paste_drawer/editor";
    edit.accessibleName = "Raw Email Source";
    edit.placeholder = "Paste the original email, including the headers and body";
    edit.sensitiveData = true;
    edit.monospace = true;
    edit.wordWrap = true;
    edit.flexGrow = 1.f;
    edit.preferred = {680.f, 330.f};
    edit.minSize = {460.f, 200.f};
    editor_ = &edit;
    initialFocus = nuski::WeakRef<nuski::ui::Widget>(edit);

    auto& status = body.emplace<nuski::ui::Label>("Waiting for email source.", 13.f, true);
    status.semanticId = "paste_drawer/status";
    status.allowElide = true;
    status.flexShrink = 0.f;
    status_label_ = &status;

    auto& cancel = buttonBar.emplace<nuski::ui::Button>("Cancel", nuski::ui::ButtonVariant::Ghost);
    cancel.semanticId = "paste_drawer/cancel";
    cancel.minSize = {80.f, 32.f};
    cancel.flexShrink = 0.f;
    cancel_btn_ = &cancel;

    auto& ingest = buttonBar.emplace<nuski::ui::Button>(
        "Analyze Email", nuski::ui::ButtonVariant::Primary);
    ingest.semanticId = "paste_drawer/ingest";
    ingest.minSize = {144.f, 32.f};
    ingest.flexShrink = 0.f;
    ingest_btn_ = &ingest;
    ingest.states.enabled = false;

    keep(edit.changed.connect(nuski::WeakRef<PasteDrawer>(*this),
        [](PasteDrawer& self, const std::string& text) {
            const bool has_text = text.find_first_not_of(" \t\r\n") != std::string::npos;
            self.ingest_btn_->states.enabled = has_text;
            self.status_label_->accessibleName = !has_text ? "Waiting for email source."
                : !parser::looksLikeEmailSource(text)
                    ? "Headers may be missing. Copy the full original for better results."
                    : "Ready to analyze. You can review the recipients in the Report tab.";
        }));
    keep(cancel.clicked.connect(nuski::WeakRef<PasteDrawer>(*this),
                                [](PasteDrawer& self) { self.reject(); }));
    keep(ingest.clicked.connect(nuski::WeakRef<PasteDrawer>(*this),
                                [](PasteDrawer& self) { self.submitCurrent(); }));
    keep(edit.escapePressed.connect(nuski::WeakRef<PasteDrawer>(*this),
                                    [](PasteDrawer& self) { self.reject(); }));
}

void PasteDrawer::showClipboardHint() {
    status_label_->accessibleName = "No clipboard text available. Copy the original email, then paste it here.";
}

void PasteDrawer::submitCurrent() {
    if (!editor_) {
        return;
    }
    std::string raw = editor_->text();
    if (raw.find_first_not_of(" \t\r\n") == std::string::npos) {
        if (status_label_) {
            status_label_->accessibleName = "Paste a complete email to begin.";
        }
        return;
    }
    rawSubmitted.emit(std::move(raw));
    accept();
}

} // namespace spamsheriff::ui
