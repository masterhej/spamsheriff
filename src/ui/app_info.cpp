#include "ui/app_shell.h"

#include "core/app_info.h"
#include "core/paths.h"
#include "core/platform_file.h"

#include <nuski/desktop/open_external.h>
#include <nuski/gfx/image.h>

namespace spamsheriff::ui {
namespace {

using namespace nuski::ui;

void addAppIcon(FlexBox& parent, float size) {
    const auto path = core::resolveAssetPath("spamsheriff-icon.png");
    std::string bytes;
    if (!path || !core::readSecureFileBounded(*path, 1024 * 1024, false, &bytes)) return;
    auto image = nuski::gfx::decodePng({reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size()});
    if (!image) return;
    auto& icon = parent.emplace<ImageView>("SpamSheriff");
    icon.preferred = {size, size};
    icon.flexShrink = 0.f;
    icon.setImage("spamsheriff/icon", std::move(*image));
}

} // namespace

void AppShell::openAboutDialog() {
    auto dialog = std::make_unique<ModalDialog>("About SpamSheriff");
    dialog->semanticId = "about";
    dialog->preferred.width = 510.f;
    dialog->body.gap = 12.f;

    auto& brand = dialog->body.emplace<FlexBox>(Direction::Row, 16.f);
    brand.align = Align::Center;
    addAppIcon(brand, 72.f);
    auto& identity = brand.emplace<FlexBox>(Direction::Column, 2.f);
    identity.flexGrow = 1.f;
    auto& product = identity.emplace<FlexBox>(Direction::Row, 12.f);
    product.align = Align::Center;
    product.emplace<Label>("SpamSheriff", 23.f);
    product.emplace<StatusPill>("Version " SPAMSHERIFF_VERSION).semanticId = "about/version";
    identity.emplace<Label>(core::kCopyright, 14.f).semanticId = "about/copyright";
    identity.emplace<Label>("GNU Affero General Public License v3 (AGPL-3.0-only)", 12.f, true)
        .semanticId = "about/license";

    auto& site = dialog->body.emplace<Button>(core::kWebsite, ButtonVariant::AccentText);
    site.semanticId = "about/website";
    site.tooltip = "Open the SpamSheriff website in your browser";
    site.buttonSize = ButtonSize::Compact;
    dialog->body.emplace<Divider>();
    auto& notice = dialog->body.emplace<Label>(core::kWarrantyNotice, 14.f);
    notice.semanticId = "about/warranty";
    notice.wordWrap = true;

    auto& feedback = dialog->buttonBar.emplace<Label>("", 13.f, true);
    feedback.semanticId = "about/feedback";
    feedback.flexGrow = 1.f;
    auto& copy = dialog->buttonBar.emplace<Button>("Copy Link", ButtonVariant::Outline);
    copy.semanticId = "about/copy";
    auto& done = dialog->buttonBar.emplace<Button>("Done", ButtonVariant::Primary);
    done.semanticId = "about/done";
    done.minSize.width = 84.f;
    dialog->initialFocus = nuski::WeakRef<Widget>(done);
    dialog->keep(site.clicked.connect(nuski::WeakRef<Label>(feedback), [](Label& status) {
        status.accessibleName = nuski::desktop::openExternal(core::kWebsite)
            ? "Opened in your browser." : "Browser unavailable. Copy the link.";
    }));
    dialog->keep(copy.clicked.connect(nuski::WeakRef<Label>(feedback), [this](Label& status) {
        ctx_.copy(core::kWebsite);
        status.accessibleName = "Link copied.";
    }));
    dialog->keep(done.clicked.connect(nuski::WeakRef<ModalDialog>(*dialog), &ModalDialog::accept));
    push(std::move(dialog), ctx_);
}

void AppShell::buildWelcome(FlexBox& parent) {
    auto& welcome = parent.emplace<FlexBox>(Direction::Column, 12.f, 24.f);
    welcome.semanticId = "shell/welcome";
    welcome.align = Align::Center;
    welcome.justify = Justify::Center;
    welcome.flexGrow = 1.f;
    welcome_ = &welcome;

    addAppIcon(welcome, 92.f);
    welcome.emplace<Label>("Inspect a suspicious email", 24.f);
    welcome.emplace<Label>("Drop .eml or .mbox files here, or paste the original email with its headers.", 15.f, true);
    auto& inputs = welcome.emplace<FlexBox>(Direction::Row, 10.f, 6.f);
    auto& paste = inputs.emplace<Button>("Paste Clipboard", ButtonVariant::Primary);
    paste.semanticId = "welcome/paste";
    auto& open = inputs.emplace<Button>("Open Email Files", ButtonVariant::Outline);
    open.semanticId = "welcome/open";
    auto& learn = inputs.emplace<Button>("Get started", ButtonVariant::Outline);
    learn.semanticId = "welcome/learn";
    keep(learn.clicked.connect(nuski::WeakRef<AppShell>(*this), &AppShell::openTutorial));
    keep(paste.clicked.connect(nuski::WeakRef<AppShell>(*this), &AppShell::pasteFromClipboard));
    keep(open.clicked.connect(nuski::WeakRef<AppShell>(*this), &AppShell::openFilePicker));
    welcome.emplace<Label>("Review the delivery route, choose recipients and preview each report before sending.",
                           13.f, true);
}

} // namespace spamsheriff::ui
