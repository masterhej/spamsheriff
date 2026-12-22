#pragma once

#include <nuski/ui/controls.h>
#include <nuski/ui/overlays.h>
#include <nuski/ui/text_controls.h>

#include <string>

namespace spamsheriff::ui {

// Modal dialog opened via Ctrl+Shift+V or toolbar Paste action for ingesting
// single or multi-message raw RFC 5322 email source.
class PasteDrawer : public nuski::ui::ModalDialog {
public:
    PasteDrawer();

    [[nodiscard]] nuski::ui::TextEdit& editor() noexcept { return *editor_; }
    [[nodiscard]] nuski::ui::Button& ingestButton() noexcept { return *ingest_btn_; }
    [[nodiscard]] nuski::ui::Button& cancelButton() noexcept { return *cancel_btn_; }

    void submitCurrent();
    void showClipboardHint();

    nuski::Signal<std::string> rawSubmitted;

private:
    nuski::ui::TextEdit* editor_ = nullptr;
    nuski::ui::Label* status_label_ = nullptr;
    nuski::ui::Button* ingest_btn_ = nullptr;
    nuski::ui::Button* cancel_btn_ = nullptr;
};

} // namespace spamsheriff::ui
