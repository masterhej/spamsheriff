#include "ui/settings_dialog.h"

#include "core/paths.h"
#include "core/sanitize.h"
#include "ui/triage_view.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <utility>

namespace spamsheriff::ui {
namespace {

std::size_t utf8CodepointCount(std::string_view s) noexcept {
    std::size_t count = 0;
    for (unsigned char b : s) {
        if ((b & 0xC0U) != 0x80U) {
            ++count;
        }
    }
    return count;
}

std::size_t utf8ByteOffsetForIndex(std::string_view s, std::size_t cp_index) noexcept {
    std::size_t count = 0;
    for (std::size_t i = 0; i < s.size(); ++i) {
        if ((static_cast<unsigned char>(s[i]) & 0xC0U) != 0x80U) {
            if (count == cp_index) {
                return i;
            }
            ++count;
        }
    }
    return s.size();
}

std::pair<std::size_t, std::size_t> orderedRange(std::size_t x, std::size_t y) noexcept {
    return x <= y ? std::pair<std::size_t, std::size_t>{x, y}
                  : std::pair<std::size_t, std::size_t>{y, x};
}

std::string trimAscii(std::string_view sv) {
    std::size_t start = 0;
    while (start < sv.size() && std::isspace(static_cast<unsigned char>(sv[start])) != 0) {
        ++start;
    }
    std::size_t end = sv.size();
    while (end > start && std::isspace(static_cast<unsigned char>(sv[end - 1U])) != 0) {
        --end;
    }
    return std::string(sv.substr(start, end - start));
}

std::vector<std::string> splitCsv(std::string_view raw) {
    std::vector<std::string> out;
    std::size_t pos = 0;
    while (pos <= raw.size()) {
        const std::size_t comma = raw.find(',', pos);
        const std::string item = trimAscii(
            comma == std::string_view::npos ? raw.substr(pos) : raw.substr(pos, comma - pos));
        if (!item.empty()) {
            out.push_back(item);
        }
        if (comma == std::string_view::npos) {
            break;
        }
        pos = comma + 1U;
    }
    return out;
}

} // namespace

// --- SecretLineEdit ---

SecretLineEdit::SecretLineEdit() : nuski::ui::LineEdit("") {
    passwordMode = true;
    placeholder = "Enter password (hidden)";
    accessibleName = "Secret Password";
    minSize = {120.f, 32.f};
}

SecretLineEdit::~SecretLineEdit() {
    secret_.clear();
}

void SecretLineEdit::setSecret(std::string_view plaintext) {
    replaceSecretRange(0, text().size(), plaintext);
}

void SecretLineEdit::clearSecret() {
    secret_.clear();
    LineEdit::setText("");
    select(0, 0);
    secretChanged.emit();
}

core::SecureString SecretLineEdit::copySecret() const {
    return core::SecureString(secret_.view());
}

void SecretLineEdit::replaceSecretRange(
    std::size_t mask_start,
    std::size_t mask_end,
    std::string_view replacement) {
    if (mask_start > mask_end) {
        std::swap(mask_start, mask_end);
    }

    // Strip line breaks from single-line secret input into a cleansed buffer.
    std::vector<char> clean_rep;
    clean_rep.reserve(replacement.size());
    for (char ch : replacement) {
        if (ch != '\r' && ch != '\n') {
            clean_rep.push_back(ch);
        }
    }

    const std::string_view cur = secret_.view();
    const std::size_t total_cur_chars = utf8CodepointCount(cur);
    mask_start = std::min(mask_start, total_cur_chars);
    mask_end = std::min(mask_end, total_cur_chars);

    const std::size_t byte_start = utf8ByteOffsetForIndex(cur, mask_start);
    const std::size_t byte_end = utf8ByteOffsetForIndex(cur, mask_end);

    std::vector<char> next_buf;
    next_buf.reserve(byte_start + clean_rep.size() + (cur.size() - byte_end));
    next_buf.insert(next_buf.end(), cur.begin(), cur.begin() + static_cast<std::ptrdiff_t>(byte_start));
    next_buf.insert(next_buf.end(), clean_rep.begin(), clean_rep.end());
    next_buf.insert(next_buf.end(), cur.begin() + static_cast<std::ptrdiff_t>(byte_end), cur.end());

    const std::size_t inserted_chars =
        utf8CodepointCount(std::string_view(clean_rep.data(), clean_rep.size()));
    core::cleanseBuffer(clean_rep);

    secret_ = core::SecureString(std::move(next_buf));
    const std::size_t next_total_chars = utf8CodepointCount(secret_.view());
    const std::size_t next_cursor = std::min(mask_start + inserted_chars, next_total_chars);

    // Strictly populate LineEdit::value with '*' placeholders only (zero plaintext bytes).
    LineEdit::setText(std::string(next_total_chars, '*'));
    select(next_cursor, next_cursor);
    secretChanged.emit();
}

bool SecretLineEdit::onText(const nuski::window::TextInputEvent& e, nuski::ui::UiContext&) {
    if (readOnly) {
        return true;
    }
    const auto [a, b] = orderedRange(anchor(), cursor());
    replaceSecretRange(a, b, e.text);
    return true;
}

bool SecretLineEdit::onPreedit(const nuski::window::ImePreeditEvent&, nuski::ui::UiContext&) {
    // Do not expose password preedit text inside LineEdit::preedit_.
    return false;
}

bool SecretLineEdit::onKey(const nuski::window::KeyEvent& e, nuski::ui::UiContext& c) {
    if (!e.pressed) {
        return false;
    }

    if ((e.mods & (nuski::window::ModCtrl | nuski::window::ModSuper)) != 0U) {
        switch (e.key) {
            case nuski::window::Key::A:
                select(0, text().size());
                return true;
            case nuski::window::Key::C:
            case nuski::window::Key::X:
                // Never copy secret bytes to clipboard.
                return true;
            case nuski::window::Key::V:
                if (!readOnly) {
                    std::string clip = c.paste();
                    if (!clip.empty()) {
                        const auto [a, b] = orderedRange(anchor(), cursor());
                        replaceSecretRange(a, b, clip);
                    }
                    core::cleanseString(clip);
                }
                return true;
            case nuski::window::Key::Z:
            case nuski::window::Key::Y:
                // Disable undo history to avoid retaining plaintext snapshots.
                return true;
            case nuski::window::Key::Backspace:
                if (!readOnly) {
                    const auto [a, b] = orderedRange(anchor(), cursor());
                    if (a != b) {
                        replaceSecretRange(a, b, {});
                    } else if (a > 0U) {
                        replaceSecretRange(0U, a, {});
                    }
                }
                return true;
            case nuski::window::Key::Delete:
                if (!readOnly) {
                    const auto [a, b] = orderedRange(anchor(), cursor());
                    if (a != b) {
                        replaceSecretRange(a, b, {});
                    } else if (b < text().size()) {
                        replaceSecretRange(b, text().size(), {});
                    }
                }
                return true;
            case nuski::window::Key::Left:
            case nuski::window::Key::Right:
            case nuski::window::Key::Home:
            case nuski::window::Key::End:
                return LineEdit::onKey(e, c);
            default:
                return false;
        }
    }

    switch (e.key) {
        case nuski::window::Key::Left:
        case nuski::window::Key::Right:
        case nuski::window::Key::Home:
        case nuski::window::Key::End:
            return LineEdit::onKey(e, c);
        case nuski::window::Key::Return:
            enterPressed.emit();
            return true;
        case nuski::window::Key::Escape:
            escapePressed.emit();
            return true;
        case nuski::window::Key::Backspace:
            if (!readOnly) {
                const auto [a, b] = orderedRange(anchor(), cursor());
                if (a != b) {
                    replaceSecretRange(a, b, {});
                } else if (a > 0U) {
                    replaceSecretRange(a - 1U, a, {});
                }
            }
            return true;
        case nuski::window::Key::Delete:
            if (!readOnly) {
                const auto [a, b] = orderedRange(anchor(), cursor());
                if (a != b) {
                    replaceSecretRange(a, b, {});
                } else if (b < text().size()) {
                    replaceSecretRange(b, b + 1U, {});
                }
            }
            return true;
        default:
            if (!e.text.empty()) {
                if (!readOnly) {
                    const auto [a, b] = orderedRange(anchor(), cursor());
                    replaceSecretRange(a, b, e.text);
                }
                return true;
            }
            return false;
    }
}

// --- SettingsDialog ---

SettingsDialog::SettingsDialog(cli::EngineFacade* engine, nuski::EventLoop* loop)
    : nuski::ui::ModalDialog("SpamSheriff Settings"), engine_(engine), loop_(loop) {
    semanticId = "settings_dialog";
    states.focusable = false;
    preferred = {800.f, 640.f};
    minSize = {660.f, 480.f};

    heading.semanticId = "settings_dialog/heading";
    heading.allowElide = true;
    heading.flexShrink = 0.f;

    body.semanticId = "settings_dialog/body";
    buttonBar.semanticId = "settings_dialog/buttons";
    buttonBar.flexShrink = 0.f;

    auto& tabs = body.emplace<nuski::ui::TabBar>();
    tabs.semanticId = "settings/tabs";
    tabs.flexShrink = 0.f;
    auto& t0 = tabs.addTab("profiles", "SMTP / IMAP");
    t0.minSize = {96.f, 30.f};
    t0.flexShrink = 0.f;
    auto& t1 = tabs.addTab("mailhosts", "Mailhosts & IDs");
    t1.minSize = {112.f, 30.f};
    t1.flexShrink = 0.f;
    auto& t2 = tabs.addTab("automation", "Automation & OpSec");
    t2.minSize = {136.f, 30.f};
    t2.flexShrink = 0.f;
    auto& t3 = tabs.addTab("whitelist", "Whitelist");
    t3.flexShrink = 0.f;
    tab_bar_ = &tabs;

    auto& scroll = body.emplace<nuski::ui::ScrollArea>();
    scroll.semanticId = "settings/scroll";
    scroll.verticalPolicy = nuski::ui::ScrollArea::ScrollPolicy::Auto;
    scroll.horizontalPolicy = nuski::ui::ScrollArea::ScrollPolicy::Never;
    scroll.flexGrow = 1.f;
    scroll.minSize = {580.f, 300.f};
    scroll_ = &scroll;

    auto& stack = scroll.emplace<nuski::ui::StackBox>();
    stack.semanticId = "settings/stack";
    stack_ = &stack;

    auto& p0 = stack.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Column, 10.f, 8.f);
    p0.semanticId = "settings/page_profiles";
    buildProfilesTab(p0);

    auto& p1 = stack.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Column, 10.f, 8.f);
    p1.semanticId = "settings/page_mailhosts";
    buildMailhostsTab(p1);

    auto& p2 = stack.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Column, 10.f, 8.f);
    p2.semanticId = "settings/page_automation";
    buildAutomationTab(p2);

    auto& p3 = stack.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Column, 10.f, 8.f);
    p3.semanticId = "settings/page_whitelist";
    buildWhitelistTab(p3);

    auto& close_btn = buttonBar.emplace<nuski::ui::Button>("Close", nuski::ui::ButtonVariant::Tonal);
    close_btn.semanticId = "settings_dialog/close";
    close_btn.minSize = {80.f, 32.f};
    close_btn.flexShrink = 0.f;
    close_btn_ = &close_btn;

    keep(close_btn.clicked.connect(nuski::WeakRef<SettingsDialog>(*this),
                                   [](SettingsDialog& self) { self.accept(); }));

    keep(tabs.changed.connect(nuski::WeakRef<SettingsDialog>(*this),
                              [](SettingsDialog& self, std::string key) {
                                  if (!self.stack_) return;
                                  if (key == "profiles") self.stack_->active = 0;
                                  else if (key == "mailhosts") self.stack_->active = 1;
                                  else if (key == "automation") self.stack_->active = 2;
                                  else if (key == "whitelist") self.stack_->active = 3;
                                  if (self.scroll_) self.scroll_->scrollTo(0.f);
                              }));

    refreshFromEngine();
}

void SettingsDialog::buildProfilesTab(nuski::ui::FlexBox& page) {
    // Row 1: Profile selector + New
    {
        auto& row = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        row.align = nuski::ui::Align::Center;
        row.flexShrink = 0.f;

        auto& lbl = row.emplace<nuski::ui::Label>("Profile:", 13.f, true);
        lbl.preferred = {92.f, 24.f};
        lbl.flexShrink = 0.f;

        auto& slot = row.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 0.f, 0.f);
        slot.semanticId = "settings/profiles/selector_slot";
        slot.flexGrow = 1.f;
        slot.minSize = {140.f, 34.f};
        prof_selector_slot_ = &slot;

        auto& new_btn = row.emplace<nuski::ui::Button>("New", nuski::ui::ButtonVariant::Tonal);
        new_btn.semanticId = "settings/profiles/new";
        new_btn.minSize = {64.f, 32.f};
        new_btn.flexShrink = 0.f;
        keep(new_btn.clicked.connect(nuski::WeakRef<SettingsDialog>(*this),
                                     [](SettingsDialog& self) { self.clearProfileForm(); }));
    }

    // Row 2: Kind + Rate Preset
    {
        auto& row = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        row.align = nuski::ui::Align::Center;
        row.flexShrink = 0.f;

        auto& kind_lbl = row.emplace<nuski::ui::Label>("Kind:", 13.f, true);
        kind_lbl.preferred = {92.f, 24.f};
        kind_lbl.flexShrink = 0.f;

        auto& kind = row.emplace<nuski::ui::SegmentedControl>(
            std::vector<std::string>{"SMTP", "IMAP"}, 0U);
        kind.semanticId = "settings/profiles/kind";
        kind.accessibleName = "Profile Kind";
        kind.flexShrink = 0.f;
        prof_kind_ = &kind;

        auto& rate_lbl = row.emplace<nuski::ui::Label>("Rate:", 13.f, true);
        rate_lbl.preferred = {56.f, 24.f};
        rate_lbl.flexShrink = 0.f;

        auto& rate = row.emplace<nuski::ui::SegmentedControl>(
            std::vector<std::string>{"Standard (20/m)", "Dedicated (60/m)"}, 0U);
        rate.semanticId = "settings/profiles/rate";
        rate.accessibleName = "SMTP Rate Preset";
        rate.flexShrink = 0.f;
        prof_rate_ = &rate;
    }

    // Row 3: Label
    {
        auto& row = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        row.align = nuski::ui::Align::Center;
        row.flexShrink = 0.f;

        auto& lbl = row.emplace<nuski::ui::Label>("Label:", 13.f, true);
        lbl.preferred = {92.f, 24.f};
        lbl.flexShrink = 0.f;

        auto& edit = row.emplace<nuski::ui::LineEdit>();
        edit.semanticId = "settings/profiles/label";
        edit.accessibleName = "Profile Label";
        edit.placeholder = "Primary Abuse Relay";
        edit.flexGrow = 1.f;
        edit.minSize = {140.f, 32.f};
        prof_label_ = &edit;
    }

    // Row 4: Host + Port
    {
        auto& row = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        row.align = nuski::ui::Align::Center;
        row.flexShrink = 0.f;

        auto& host_lbl = row.emplace<nuski::ui::Label>("Host:", 13.f, true);
        host_lbl.preferred = {92.f, 24.f};
        host_lbl.flexShrink = 0.f;

        auto& host = row.emplace<nuski::ui::LineEdit>();
        host.semanticId = "settings/profiles/host";
        host.accessibleName = "Server Hostname";
        host.placeholder = "smtp.example.com";
        host.flexGrow = 1.f;
        host.preferred = {180.f, 34.f};
        host.minSize = {120.f, 32.f};
        prof_host_ = &host;

        auto& port_lbl = row.emplace<nuski::ui::Label>("Port:", 13.f, true);
        port_lbl.preferred = {52.f, 24.f};
        port_lbl.flexShrink = 0.f;

        auto& port = row.emplace<nuski::ui::LineEdit>("587");
        port.semanticId = "settings/profiles/port";
        port.accessibleName = "Server Port";
        port.preferred = {90.f, 34.f};
        port.minSize = {72.f, 32.f};
        port.flexShrink = 0.f;
        prof_port_ = &port;
    }

    // Row 5: TLS
    {
        auto& row = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        row.align = nuski::ui::Align::Center;
        row.flexShrink = 0.f;

        auto& lbl = row.emplace<nuski::ui::Label>("TLS:", 13.f, true);
        lbl.preferred = {92.f, 24.f};
        lbl.flexShrink = 0.f;

        auto& tls = row.emplace<nuski::ui::SegmentedControl>(
            std::vector<std::string>{"STARTTLS", "Implicit TLS"}, 0U);
        tls.semanticId = "settings/profiles/tls";
        tls.accessibleName = "TLS Mode";
        tls.flexShrink = 0.f;
        prof_tls_ = &tls;
    }

    // Row 6: Username
    {
        auto& row = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        row.align = nuski::ui::Align::Center;
        row.flexShrink = 0.f;

        auto& lbl = row.emplace<nuski::ui::Label>("Username:", 13.f, true);
        lbl.preferred = {92.f, 24.f};
        lbl.flexShrink = 0.f;

        auto& user = row.emplace<nuski::ui::LineEdit>();
        user.semanticId = "settings/profiles/username";
        user.accessibleName = "Account Username";
        user.placeholder = "reporter@example.com";
        user.flexGrow = 1.f;
        user.minSize = {140.f, 32.f};
        prof_username_ = &user;
    }

    // Row 7: Secret Password
    {
        auto& row = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        row.align = nuski::ui::Align::Center;
        row.flexShrink = 0.f;

        auto& lbl = row.emplace<nuski::ui::Label>("Password:", 13.f, true);
        lbl.preferred = {92.f, 24.f};
        lbl.flexShrink = 0.f;

        auto& pwd = row.emplace<SecretLineEdit>();
        pwd.semanticId = "settings/profiles/password";
        pwd.accessibleName = "Account Password";
        pwd.flexGrow = 1.f;
        pwd.minSize = {140.f, 32.f};
        prof_password_ = &pwd;
    }

    // Row 8: Save / Test / Delete
    {
        auto& row = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        row.align = nuski::ui::Align::Center;
        row.flexShrink = 0.f;

        auto& save_btn = row.emplace<nuski::ui::Button>("Save Profile", nuski::ui::ButtonVariant::Primary);
        save_btn.semanticId = "settings/profiles/save";
        save_btn.minSize = {112.f, 32.f};
        save_btn.flexShrink = 0.f;
        prof_save_btn_ = &save_btn;

        auto& test_btn = row.emplace<nuski::ui::Button>("Test Connection", nuski::ui::ButtonVariant::Tonal);
        test_btn.semanticId = "settings/profiles/test";
        test_btn.minSize = {132.f, 32.f};
        test_btn.flexShrink = 0.f;
        prof_test_btn_ = &test_btn;

        auto& del_btn = row.emplace<nuski::ui::Button>("Delete Profile", nuski::ui::ButtonVariant::Danger);
        del_btn.semanticId = "settings/profiles/delete";
        del_btn.minSize = {120.f, 32.f};
        del_btn.flexShrink = 0.f;

        keep(save_btn.clicked.connect(nuski::WeakRef<SettingsDialog>(*this),
                                      [](SettingsDialog& self) { self.onSaveProfile(); }));
        keep(test_btn.clicked.connect(nuski::WeakRef<SettingsDialog>(*this),
                                      [](SettingsDialog& self) { self.onTestProfile(); }));
        keep(del_btn.clicked.connect(nuski::WeakRef<SettingsDialog>(*this),
                                     [](SettingsDialog& self) { self.onDeleteProfile(); }));
    }

    // Row 9: Connection test badge + live status text
    {
        auto& status_row = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        status_row.semanticId = "settings/profiles/status_row";
        status_row.align = nuski::ui::Align::Center;
        status_row.flexShrink = 0.f;

        auto& badge = status_row.emplace<nuski::ui::StatusPill>(
            "Untested", nuski::ui::StatusPill::Tone::Neutral);
        badge.semanticId = "settings/profiles/test_badge";
        badge.flexShrink = 0.f;
        prof_test_badge_ = &badge;

        auto& status = status_row.emplace<nuski::ui::Label>("Ready.", 12.f, true);
        status.semanticId = "settings/profiles/status";
        status.allowElide = true;
        status.flexGrow = 1.f;
        prof_status_ = &status;
    }

    // Reset connection test badge whenever SMTP parameters are edited.
    auto resetOnChange = [](SettingsDialog& self) { self.resetProfileTestIndicator(); };
    if (prof_kind_) {
        keep(prof_kind_->changed.connect(nuski::WeakRef<SettingsDialog>(*this),
                                         [resetOnChange](SettingsDialog& self, std::size_t) { resetOnChange(self); }));
    }
    if (prof_host_) {
        keep(prof_host_->changed.connect(nuski::WeakRef<SettingsDialog>(*this),
                                         [resetOnChange](SettingsDialog& self, const std::string&) { resetOnChange(self); }));
    }
    if (prof_port_) {
        keep(prof_port_->changed.connect(nuski::WeakRef<SettingsDialog>(*this),
                                         [resetOnChange](SettingsDialog& self, const std::string&) { resetOnChange(self); }));
    }
    if (prof_tls_) {
        keep(prof_tls_->changed.connect(nuski::WeakRef<SettingsDialog>(*this),
                                        [resetOnChange](SettingsDialog& self, std::size_t) { resetOnChange(self); }));
    }
    if (prof_username_) {
        keep(prof_username_->changed.connect(nuski::WeakRef<SettingsDialog>(*this),
                                             [resetOnChange](SettingsDialog& self, const std::string&) { resetOnChange(self); }));
    }
    if (prof_password_) {
        keep(prof_password_->secretChanged.connect(nuski::WeakRef<SettingsDialog>(*this), resetOnChange));
    }
}

void SettingsDialog::buildMailhostsTab(nuski::ui::FlexBox& page) {
    // Section 1: User Identities
    {
        auto& h = page.emplace<nuski::ui::Label>("User Identities (Privacy Munge)", 15.f, false);
        h.semanticId = "settings/mailhosts/id_heading";
        h.allowElide = true;
        h.flexShrink = 0.f;

        auto& row = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        row.align = nuski::ui::Align::Center;
        row.flexShrink = 0.f;

        auto& email_lbl = row.emplace<nuski::ui::Label>("Email:", 13.f, true);
        email_lbl.preferred = {64.f, 24.f};
        email_lbl.flexShrink = 0.f;

        auto& email = row.emplace<nuski::ui::LineEdit>();
        email.semanticId = "settings/mailhosts/id_email";
        email.accessibleName = "Identity Email";
        email.placeholder = "you@example.com";
        email.preferred = {140.f, 34.f};
        email.minSize = {100.f, 32.f};
        email.flexGrow = 1.f;
        id_email_ = &email;

        auto& name_lbl = row.emplace<nuski::ui::Label>("Name:", 13.f, true);
        name_lbl.preferred = {60.f, 24.f};
        name_lbl.flexShrink = 0.f;

        auto& name = row.emplace<nuski::ui::LineEdit>();
        name.semanticId = "settings/mailhosts/id_name";
        name.accessibleName = "Identity Display Name";
        name.placeholder = "Display Name";
        name.preferred = {120.f, 34.f};
        name.minSize = {90.f, 32.f};
        name.flexGrow = 1.f;
        id_name_ = &name;

        auto& add_btn = row.emplace<nuski::ui::Button>("Add Identity", nuski::ui::ButtonVariant::Primary);
        add_btn.semanticId = "settings/mailhosts/add_identity";
        add_btn.minSize = {112.f, 32.f};
        add_btn.flexShrink = 0.f;

        keep(add_btn.clicked.connect(nuski::WeakRef<SettingsDialog>(*this),
                                     [](SettingsDialog& self) { self.onAddIdentity(); }));

        auto& sum = page.emplace<nuski::ui::Label>("Configured identities: none", 12.f, true);
        sum.semanticId = "settings/mailhosts/identities_summary";
        sum.allowElide = true;
        sum.flexShrink = 0.f;
        id_summary_ = &sum;
    }

    page.emplace<nuski::ui::Divider>();

    // Section 2: Trusted Mailhosts
    {
        auto& h = page.emplace<nuski::ui::Label>("Trusted Mailhosts (Received Boundary)", 15.f, false);
        h.semanticId = "settings/mailhosts/mh_heading";
        h.allowElide = true;
        h.flexShrink = 0.f;

        auto& row1 = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        row1.align = nuski::ui::Align::Center;
        row1.flexShrink = 0.f;

        auto& kind_lbl = row1.emplace<nuski::ui::Label>("Kind:", 13.f, true);
        kind_lbl.preferred = {58.f, 24.f};
        kind_lbl.flexShrink = 0.f;

        auto& kind = row1.emplace<nuski::ui::SegmentedControl>(
            std::vector<std::string>{"DirectIngress", "TrustedForwarder"}, 0U);
        kind.semanticId = "settings/mailhosts/kind";
        kind.accessibleName = "Mailhost Kind";
        kind.flexShrink = 0.f;
        mh_kind_ = &kind;

        auto& row2 = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        row2.align = nuski::ui::Align::Center;
        row2.flexShrink = 0.f;

        auto& lbl_lbl = row2.emplace<nuski::ui::Label>("Label:", 13.f, true);
        lbl_lbl.preferred = {58.f, 24.f};
        lbl_lbl.flexShrink = 0.f;

        auto& lbl_edit = row2.emplace<nuski::ui::LineEdit>();
        lbl_edit.semanticId = "settings/mailhosts/mh_label";
        lbl_edit.accessibleName = "Mailhost Label";
        lbl_edit.placeholder = "Primary MX";
        lbl_edit.preferred = {120.f, 34.f};
        lbl_edit.minSize = {90.f, 32.f};
        lbl_edit.flexGrow = 1.f;
        mh_label_ = &lbl_edit;

        auto& tgt_lbl = row2.emplace<nuski::ui::Label>("Domains/CIDRs:", 13.f, true);
        tgt_lbl.preferred = {120.f, 24.f};
        tgt_lbl.flexShrink = 0.f;

        auto& tgt_edit = row2.emplace<nuski::ui::LineEdit>();
        tgt_edit.semanticId = "settings/mailhosts/mh_targets";
        tgt_edit.accessibleName = "Mailhost Domains and CIDRs";
        tgt_edit.placeholder = "mx.example.com, 198.51.100.0/24";
        tgt_edit.preferred = {160.f, 34.f};
        tgt_edit.minSize = {110.f, 32.f};
        tgt_edit.flexGrow = 1.f;
        mh_targets_ = &tgt_edit;

        auto& row3 = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        row3.align = nuski::ui::Align::Center;
        row3.flexShrink = 0.f;

        auto& add_btn = row3.emplace<nuski::ui::Button>("Add Mailhost", nuski::ui::ButtonVariant::Primary);
        add_btn.semanticId = "settings/mailhosts/add_mailhost";
        add_btn.minSize = {116.f, 32.f};
        add_btn.flexShrink = 0.f;

        keep(add_btn.clicked.connect(nuski::WeakRef<SettingsDialog>(*this),
                                     [](SettingsDialog& self) { self.onAddMailhost(); }));

        auto& sum = page.emplace<nuski::ui::Label>("Configured mailhosts: none", 12.f, true);
        sum.semanticId = "settings/mailhosts/mailhosts_summary";
        sum.allowElide = true;
        sum.flexShrink = 0.f;
        mh_summary_ = &sum;
    }

    page.emplace<nuski::ui::Divider>();

    // Section 3: Auto-Calibrate
    {
        auto& h = page.emplace<nuski::ui::Label>("Auto-Calibrate Direct Ingress", 15.f, false);
        h.semanticId = "settings/mailhosts/cal_heading";
        h.allowElide = true;
        h.flexShrink = 0.f;

        auto& row = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        row.align = nuski::ui::Align::Center;
        row.flexShrink = 0.f;

        auto& dir_lbl = row.emplace<nuski::ui::Label>("Sample Dir:", 13.f, true);
        dir_lbl.preferred = {96.f, 24.f};
        dir_lbl.flexShrink = 0.f;

        auto& dir = row.emplace<nuski::ui::LineEdit>();
        dir.semanticId = "settings/mailhosts/calibrate_dir";
        dir.accessibleName = "Calibration Sample Directory";
        dir.placeholder = "Path to directory with >= 5 good .eml samples";
        dir.preferred = {180.f, 34.f};
        dir.minSize = {120.f, 32.f};
        dir.flexGrow = 1.f;
        cal_dir_ = &dir;

        auto& cal_btn = row.emplace<nuski::ui::Button>("Auto-Calibrate", nuski::ui::ButtonVariant::Tonal);
        cal_btn.semanticId = "settings/mailhosts/calibrate_btn";
        cal_btn.minSize = {124.f, 32.f};
        cal_btn.flexShrink = 0.f;

        keep(cal_btn.clicked.connect(nuski::WeakRef<SettingsDialog>(*this),
                                     [](SettingsDialog& self) { self.onAutoCalibrate(); }));

        auto& status = page.emplace<nuski::ui::Label>("Ready.", 12.f, true);
        status.semanticId = "settings/mailhosts/status";
        status.allowElide = true;
        status.flexShrink = 0.f;
        mh_status_ = &status;
    }
}

void SettingsDialog::buildAutomationTab(nuski::ui::FlexBox& page) {
    // Section 1: Canary Gate
    {
        auto& h = page.emplace<nuski::ui::Label>("Canary Gate (Auto-Send Verification)", 15.f, false);
        h.semanticId = "settings/automation/canary_heading";
        h.allowElide = true;
        h.flexShrink = 0.f;

        auto& row1 = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        row1.align = nuski::ui::Align::Center;
        row1.flexShrink = 0.f;

        auto& s_lbl = row1.emplace<nuski::ui::Label>("Sender:", 13.f, true);
        s_lbl.preferred = {60.f, 24.f};
        s_lbl.flexShrink = 0.f;

        auto& sender = row1.emplace<nuski::ui::LineEdit>();
        sender.semanticId = "settings/automation/canary_sender";
        sender.accessibleName = "Canary Sender Email";
        sender.placeholder = "reporter@example.com";
        sender.preferred = {140.f, 34.f};
        sender.minSize = {100.f, 32.f};
        sender.flexGrow = 1.f;
        canary_sender_ = &sender;

        auto& t_lbl = row1.emplace<nuski::ui::Label>("Test Mailbox:", 13.f, true);
        t_lbl.preferred = {112.f, 24.f};
        t_lbl.flexShrink = 0.f;

        auto& target = row1.emplace<nuski::ui::LineEdit>();
        target.semanticId = "settings/automation/canary_target";
        target.accessibleName = "Canary Test Mailbox";
        target.placeholder = "canary-inbox@example.com";
        target.preferred = {140.f, 34.f};
        target.minSize = {100.f, 32.f};
        target.flexGrow = 1.f;
        canary_target_ = &target;

        auto& row2 = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        row2.align = nuski::ui::Align::Center;
        row2.flexShrink = 0.f;

        auto& send_btn = row2.emplace<nuski::ui::Button>("Send Canary", nuski::ui::ButtonVariant::Primary);
        send_btn.semanticId = "settings/automation/send_canary";
        send_canary_btn_ = &send_btn;
        send_btn.minSize = {112.f, 32.f};
        send_btn.flexShrink = 0.f;

        auto& tok_lbl = row2.emplace<nuski::ui::Label>("Token:", 13.f, true);
        tok_lbl.preferred = {60.f, 24.f};
        tok_lbl.flexShrink = 0.f;

        auto& tok = row2.emplace<nuski::ui::LineEdit>();
        tok.semanticId = "settings/automation/canary_token";
        tok.accessibleName = "Canary Challenge Token";
        tok.placeholder = "Paste challenge token from test mailbox";
        tok.preferred = {140.f, 34.f};
        tok.minSize = {100.f, 32.f};
        tok.flexGrow = 1.f;
        canary_token_ = &tok;

        auto& conf_btn = row2.emplace<nuski::ui::Button>("Confirm Canary", nuski::ui::ButtonVariant::Tonal);
        conf_btn.semanticId = "settings/automation/confirm_canary";
        conf_btn.minSize = {128.f, 32.f};
        conf_btn.flexShrink = 0.f;

        keep(send_btn.clicked.connect(nuski::WeakRef<SettingsDialog>(*this),
                                      [](SettingsDialog& self) { self.onSendCanary(); }));
        keep(conf_btn.clicked.connect(nuski::WeakRef<SettingsDialog>(*this),
                                      [](SettingsDialog& self) { self.onConfirmCanary(); }));

        auto& st = page.emplace<nuski::ui::Label>("Canary Gate: Locked", 12.f, true);
        st.semanticId = "settings/automation/canary_status";
        st.allowElide = true;
        st.flexShrink = 0.f;
        canary_status_ = &st;
    }

    page.emplace<nuski::ui::Divider>();

    // Section 2: Watch Folder
    {
        auto& h = page.emplace<nuski::ui::Label>("Watch Folder", 15.f, false);
        h.semanticId = "settings/automation/watch_heading";
        h.allowElide = true;
        h.flexShrink = 0.f;

        auto& row = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        row.align = nuski::ui::Align::Center;
        row.flexShrink = 0.f;

        auto& lbl = row.emplace<nuski::ui::Label>("Path:", 13.f, true);
        lbl.preferred = {60.f, 24.f};
        lbl.flexShrink = 0.f;

        auto& dir = row.emplace<nuski::ui::LineEdit>();
        dir.semanticId = "settings/automation/watch_dir";
        dir.accessibleName = "Watch Folder Path";
        dir.placeholder = "Directory to watch for incoming .eml files";
        dir.preferred = {160.f, 34.f};
        dir.minSize = {120.f, 32.f};
        dir.flexGrow = 1.f;
        watch_dir_ = &dir;

        auto& start_btn = row.emplace<nuski::ui::Button>("Start Watch", nuski::ui::ButtonVariant::Tonal);
        start_btn.semanticId = "settings/automation/watch_start";
        start_btn.minSize = {104.f, 32.f};
        start_btn.flexShrink = 0.f;

        auto& stop_btn = row.emplace<nuski::ui::Button>("Stop Watch", nuski::ui::ButtonVariant::Ghost);
        stop_btn.semanticId = "settings/automation/watch_stop";
        stop_btn.minSize = {96.f, 32.f};
        stop_btn.flexShrink = 0.f;

        keep(start_btn.clicked.connect(nuski::WeakRef<SettingsDialog>(*this),
                                       [](SettingsDialog& self) { self.onStartWatch(); }));
        keep(stop_btn.clicked.connect(nuski::WeakRef<SettingsDialog>(*this),
                                      [](SettingsDialog& self) { self.onStopWatch(); }));

        auto& st = page.emplace<nuski::ui::Label>("Watch Folder: Stopped", 12.f, true);
        st.semanticId = "settings/automation/watch_status";
        st.allowElide = true;
        st.flexShrink = 0.f;
        watch_status_ = &st;
    }

    page.emplace<nuski::ui::Divider>();

    // Section 3: OpSec Mode & SOCKS5h Proxy
    {
        auto& h = page.emplace<nuski::ui::Label>("OpSec Mode & Proxy", 15.f, false);
        h.semanticId = "settings/automation/opsec_heading";
        h.allowElide = true;
        h.flexShrink = 0.f;

        auto& row1 = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        row1.align = nuski::ui::Align::Center;
        row1.flexShrink = 0.f;

        auto& lbl = row1.emplace<nuski::ui::Label>("OpSec:", 13.f, true);
        lbl.preferred = {92.f, 24.f};
        lbl.flexShrink = 0.f;

        auto& seg = row1.emplace<nuski::ui::SegmentedControl>(
            std::vector<std::string>{"Passive", "Active"}, 0U);
        seg.semanticId = "settings/automation/opsec";
        seg.accessibleName = "OpSec Mode";
        seg.flexShrink = 0.f;
        opsec_seg_ = &seg;

        auto& row2 = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        row2.align = nuski::ui::Align::Center;
        row2.flexShrink = 0.f;

        auto& plbl = row2.emplace<nuski::ui::Label>("Proxy URL:", 13.f, true);
        plbl.preferred = {92.f, 24.f};
        plbl.flexShrink = 0.f;

        auto& proxy = row2.emplace<nuski::ui::LineEdit>();
        proxy.semanticId = "settings/automation/proxy_url";
        proxy.accessibleName = "SOCKS5h Proxy URL";
        proxy.placeholder = "socks5h://127.0.0.1:9050";
        proxy.preferred = {180.f, 34.f};
        proxy.minSize = {140.f, 32.f};
        proxy.flexGrow = 1.f;
        proxy_edit_ = &proxy;

        auto& apply_btn = row2.emplace<nuski::ui::Button>("Apply", nuski::ui::ButtonVariant::Primary);
        apply_btn.semanticId = "settings/automation/apply_opsec";
        apply_btn.minSize = {76.f, 32.f};
        apply_btn.flexShrink = 0.f;

        keep(apply_btn.clicked.connect(nuski::WeakRef<SettingsDialog>(*this),
                                       [](SettingsDialog& self) { self.onApplyOpSec(); }));

        auto& st = page.emplace<nuski::ui::Label>("OpSec: Passive (no active unrolling).", 12.f, true);
        st.semanticId = "settings/automation/status";
        st.allowElide = true;
        st.flexShrink = 0.f;
        auto_status_ = &st;
    }
}

void SettingsDialog::buildWhitelistTab(nuski::ui::FlexBox& page) {
    auto& input = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
    input.flexShrink = 0.f;
    auto& entry = input.emplace<nuski::ui::LineEdit>();
    entry.semanticId = "settings/whitelist/entry";
    entry.accessibleName = "Sender address or domain";
    entry.placeholder = "sender@company.example or company.example";
    entry.flexGrow = 1.f;
    entry.minSize = {200.f, 34.f};
    whitelist_entry_ = &entry;

    auto& add = input.emplace<nuski::ui::Button>("Add Whitelist", nuski::ui::ButtonVariant::Primary);
    add.semanticId = "settings/whitelist/add";
    add.flexShrink = 0.f;
    add.states.enabled = engine_ != nullptr;
    keep(add.clicked.connect(nuski::WeakRef<SettingsDialog>(*this), &SettingsDialog::onAddWhitelist));
    keep(entry.enterPressed.connect(nuski::WeakRef<SettingsDialog>(*this), &SettingsDialog::onAddWhitelist));

    auto& status = page.emplace<nuski::ui::Label>(
        "Matching senders are marked OK automatically. Use a full address for freemail.", 13.f, false);
    status.semanticId = "settings/whitelist/status";
    status.allowElide = true;
    whitelist_status_ = &status;
    auto& summary = page.emplace<nuski::ui::Label>("", 14.f, true);
    summary.semanticId = "settings/whitelist/summary";
    whitelist_summary_ = &summary;
    auto& list = page.emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Column, 6.f, 0.f);
    list.semanticId = "settings/whitelist/list";
    list.flexShrink = 0.f;
    whitelist_list_ = &list;
}

void SettingsDialog::onAddWhitelist() {
    if (!engine_) return;
    const auto entry = trimAscii(whitelist_entry_->text());
    const bool domain = entry.find('@') == entry.npos;
    std::string error;
    if (!engine_->addWhitelist(entry, domain ? "domain" : "address", "Added in Settings", &error)) {
        whitelist_status_->accessibleName =
            "Cannot add " + toSafeAsciiLine(error) + (domain ? ". For freemail, enter the full address." : ".");
        return;
    }
    whitelist_entry_->setText("");
    whitelist_status_->accessibleName = "Whitelisted " + toSafeAsciiLine(entry);
    rebuildWhitelist();
    whitelistChanged.emit(domain ? core::canonicalizeDomain(entry).ascii_domain : core::toLowerAscii(entry));
}

void SettingsDialog::rebuildWhitelist() {
    if (!engine_) return;
    // A Remove button can still be emitting clicked while its row is retired.
    if (auto* ctx = contextPtr()) {
        for (const auto& row : whitelist_list_->children()) {
            if (!row->visible) continue;
            row->semanticId.clear();
            for (const auto& child : row->children()) child->semanticId.clear();
            ctx->destroyLater(*row);
        }
    } else {
        while (!whitelist_list_->children().empty()) {
            (void)whitelist_list_->take(*whitelist_list_->children().back());
        }
    }

    const auto records = engine_->listWhitelist();
    whitelist_summary_->accessibleName = "Whitelisted senders and domains (" + std::to_string(records.size()) + ")";
    for (std::size_t i = 0; i < records.size(); ++i) {
        const auto& record = records[i];
        auto& row = whitelist_list_->emplace<nuski::ui::FlexBox>(nuski::ui::Direction::Row, 8.f, 0.f);
        row.align = nuski::ui::Align::Center;
        row.flexShrink = 0.f;
        auto& label = row.emplace<nuski::ui::Label>(record.kind + "  " + toSafeAsciiLine(record.entry), 13.f, false);
        label.semanticId = "settings/whitelist/label_" + std::to_string(i);
        label.flexGrow = 1.f;
        label.allowElide = true;
        auto& remove = row.emplace<nuski::ui::Button>("Remove", nuski::ui::ButtonVariant::Danger);
        remove.semanticId = "settings/whitelist/remove_" + std::to_string(i);
        remove.flexShrink = 0.f;
        remove.keep(
            remove.clicked.connect(nuski::WeakRef<SettingsDialog>(*this), [entry = record.entry](SettingsDialog& self) {
                std::string error;
                if (!self.engine_->removeWhitelist(entry, &error)) {
                    self.whitelist_status_->accessibleName = "Cannot remove entry: " + toSafeAsciiLine(error);
                    return;
                }
                self.whitelist_status_->accessibleName = "Removed " + toSafeAsciiLine(entry);
                self.rebuildWhitelist();
                self.whitelistChanged.emit(entry);
            }));
    }
}

void SettingsDialog::selectTab(std::string_view key) {
    if (tab_bar_) {
        (void)tab_bar_->selectKey(key);
    }
}

std::string_view SettingsDialog::currentTabKey() const noexcept {
    return tab_bar_ ? tab_bar_->currentKey() : std::string_view{};
}

std::string SettingsDialog::canaryStatusText() const {
    return canary_status_ ? canary_status_->accessibleName : std::string{};
}

std::string SettingsDialog::profileStatusText() const {
    return prof_status_ ? prof_status_->accessibleName : std::string{};
}

void SettingsDialog::refreshFromEngine() {
    if (engine_) {
        cached_profiles_ = engine_->listProfiles();
    } else {
        cached_profiles_.clear();
    }
    rebuildProfileSelector();
    refreshMailhostsAndIdentitiesSummary();
    refreshAutomationStatus();
    rebuildWhitelist();
}

void SettingsDialog::rebuildProfileSelector() {
    if (!prof_selector_slot_) {
        return;
    }
    if (prof_selector_) {
        prof_selector_slot_->take(*prof_selector_);
        prof_selector_ = nullptr;
    }

    std::vector<std::string> options;
    options.push_back("(New Profile)");
    std::size_t selected_idx = 0U;

    for (std::size_t i = 0; i < cached_profiles_.size(); ++i) {
        const auto& p = cached_profiles_[i];
        std::string label = "[" + std::string(p.kind == core::ProfileKind::Smtp ? "SMTP" : "IMAP") +
                            "] " + toSafeAsciiLine(p.label.empty() ? p.host : p.label, 48U);
        options.push_back(std::move(label));
        if (editing_profile_id_.has_value() && p.id == *editing_profile_id_) {
            selected_idx = i + 1U;
        }
    }

    auto& combo = prof_selector_slot_->emplace<nuski::ui::ComboBox>(std::move(options), selected_idx);
    combo.semanticId = "settings/profiles/selector";
    combo.accessibleName = "Profile Selector";
    combo.allowElide = true;
    combo.flexGrow = 1.f;
    combo.minSize = {140.f, 32.f};
    prof_selector_ = &combo;

    combo.keep(combo.changed.connect(nuski::WeakRef<SettingsDialog>(*this),
                                     [](SettingsDialog& self, std::size_t idx) {
                                         if (idx == 0U || idx > self.cached_profiles_.size()) {
                                             self.clearProfileForm();
                                         } else {
                                             self.loadProfileIntoForm(self.cached_profiles_[idx - 1U].id);
                                         }
                                     }));
}

void SettingsDialog::loadProfileIntoForm(std::optional<int64_t> profile_id) {
    if (!profile_id.has_value()) {
        clearProfileForm();
        return;
    }
    for (const auto& p : cached_profiles_) {
        if (p.id != *profile_id) {
            continue;
        }
        editing_profile_id_ = p.id;
        if (prof_kind_) prof_kind_->select(p.kind == core::ProfileKind::Smtp ? 0U : 1U);
        if (prof_rate_) {
            const bool dedicated = p.rate_preset == "dedicated" || p.rate_preset == "high" ||
                                   p.rate_preset == "high_volume";
            prof_rate_->select(dedicated ? 1U : 0U);
        }
        if (prof_label_) prof_label_->setText(p.label);
        if (prof_host_) prof_host_->setText(p.host);
        if (prof_port_) prof_port_->setText(std::to_string(p.port));
        if (prof_tls_) prof_tls_->select(p.tls_mode == core::TlsMode::StartTls ? 0U : 1U);
        if (prof_username_) prof_username_->setText(p.username);
        if (prof_password_) prof_password_->clearSecret();
        resetProfileTestIndicator();
        if (prof_status_) {
            prof_status_->accessibleName = "Loaded profile #" + std::to_string(p.id) +
                                           " (leave password blank to keep stored secret).";
        }
        return;
    }
}

void SettingsDialog::clearProfileForm() {
    editing_profile_id_.reset();
    if (prof_kind_) prof_kind_->select(0U);
    if (prof_rate_) prof_rate_->select(0U);
    if (prof_label_) prof_label_->setText("");
    if (prof_host_) prof_host_->setText("");
    if (prof_port_) prof_port_->setText("587");
    if (prof_tls_) prof_tls_->select(0U);
    if (prof_username_) prof_username_->setText("");
    if (prof_password_) prof_password_->clearSecret();
    resetProfileTestIndicator();
    if (prof_status_) prof_status_->accessibleName = "Creating new profile.";
}

void SettingsDialog::showSendingSetupHint() {
    prof_status_->accessibleName = "Save an SMTP profile, then return to Report to send. Nothing has been sent.";
}

void SettingsDialog::resetProfileTestIndicator() {
    ++test_request_gen_;
    if (prof_test_btn_) {
        prof_test_btn_->setLoading(false);
    }
    if (prof_test_badge_) {
        prof_test_badge_->accessibleName = "Untested";
        prof_test_badge_->tone = nuski::ui::StatusPill::Tone::Neutral;
    }
}

void SettingsDialog::onTestProfile() {
    if (!engine_) {
        return;
    }
    if (prof_kind_ && prof_kind_->currentIndex() == 1U) {
        if (prof_test_badge_) {
            prof_test_badge_->accessibleName = "IMAP N/A";
            prof_test_badge_->tone = nuski::ui::StatusPill::Tone::Warning;
        }
        if (prof_status_) {
            prof_status_->accessibleName = "Connection test is for SMTP profiles.";
        }
        return;
    }

    const std::string host = trimAscii(prof_host_ ? prof_host_->text() : std::string{});
    if (host.empty()) {
        if (prof_test_badge_) {
            prof_test_badge_->accessibleName = "Invalid";
            prof_test_badge_->tone = nuski::ui::StatusPill::Tone::Warning;
        }
        if (prof_status_) prof_status_->accessibleName = "Host is required to test SMTP connection.";
        return;
    }

    const std::string port_str = trimAscii(prof_port_ ? prof_port_->text() : std::string{"587"});
    char* endp = nullptr;
    const long port_val = std::strtol(port_str.c_str(), &endp, 10);
    if (endp == port_str.c_str() || port_val <= 0 || port_val > 65535) {
        if (prof_test_badge_) {
            prof_test_badge_->accessibleName = "Invalid";
            prof_test_badge_->tone = nuski::ui::StatusPill::Tone::Warning;
        }
        if (prof_status_) prof_status_->accessibleName = "Port must be between 1 and 65535.";
        return;
    }

    core::ProfileRecord rec;
    rec.id = editing_profile_id_.value_or(0);
    rec.kind = core::ProfileKind::Smtp;
    rec.label = trimAscii(prof_label_ ? prof_label_->text() : std::string{});
    if (rec.label.empty()) {
        rec.label = host;
    }
    rec.host = host;
    rec.port = static_cast<uint16_t>(port_val);
    rec.tls_mode = (prof_tls_ && prof_tls_->currentIndex() == 1U)
        ? core::TlsMode::ImplicitTls
        : core::TlsMode::StartTls;
    rec.username = trimAscii(prof_username_ ? prof_username_->text() : std::string{});
    rec.rate_preset = (prof_rate_ && prof_rate_->currentIndex() == 1U) ? "dedicated" : "consumer";

    std::optional<std::string_view> secret_opt;
    if (prof_password_ && !prof_password_->secretEmpty()) {
        secret_opt = prof_password_->secretView();
    }

    const uint64_t req_gen = ++test_request_gen_;
    if (prof_test_btn_) {
        prof_test_btn_->setLoading(true);
    }
    if (prof_test_badge_) {
        prof_test_badge_->accessibleName = "Testing";
        prof_test_badge_->tone = nuski::ui::StatusPill::Tone::Info;
    }
    if (prof_status_) {
        prof_status_->accessibleName =
            "Testing SMTP connection to " + toSafeAsciiLine(host, 48U) + ":" +
            std::to_string(rec.port);
    }

    nuski::WeakRef<SettingsDialog> weak_self(*this);
    std::optional<nuski::EventLoop::Poster> poster;
    if (loop_ != nullptr) {
        poster.emplace(loop_->poster());
    }

    engine_->testSmtpProfileAsync(
        std::move(rec),
        secret_opt,
        [weak_self, poster, req_gen](bool ok, dispatch::SmtpSendResult /*res*/, std::string summary) mutable {
            auto apply = [weak_self, req_gen, ok, summary = std::move(summary)]() {
                weak_self.invoke([req_gen, ok, &summary](SettingsDialog& self) {
                    if (self.test_request_gen_ != req_gen) {
                        return;
                    }
                    if (self.prof_test_btn_) {
                        self.prof_test_btn_->setLoading(false);
                    }
                    if (self.prof_test_badge_) {
                        self.prof_test_badge_->accessibleName = ok ? "SMTP OK" : "SMTP Failed";
                        self.prof_test_badge_->tone = ok
                            ? nuski::ui::StatusPill::Tone::Success
                            : nuski::ui::StatusPill::Tone::Danger;
                    }
                    if (self.prof_status_) {
                        self.prof_status_->accessibleName =
                            (ok ? "OK: " : "FAILED: ") + toSafeAsciiLine(summary, 110U);
                    }
                    self.statusMessage.emit(
                        ok ? "SMTP connection test succeeded." : "SMTP connection test failed.");
                    if (auto* c = self.contextPtr(); c && c->window) {
                        c->window->requestFrame();
                    }
                });
            };
            if (poster.has_value()) {
                (void)poster->post(std::move(apply));
            } else {
                apply();
            }
        });
}

void SettingsDialog::onSaveProfile() {
    if (!engine_) {
        return;
    }
    const std::string host = trimAscii(prof_host_ ? prof_host_->text() : std::string{});
    if (host.empty()) {
        if (prof_status_) prof_status_->accessibleName = "Host is required.";
        return;
    }
    const std::string port_str = trimAscii(prof_port_ ? prof_port_->text() : std::string{"587"});
    char* endp = nullptr;
    const long port_val = std::strtol(port_str.c_str(), &endp, 10);
    if (endp == port_str.c_str() || port_val <= 0 || port_val > 65535) {
        if (prof_status_) prof_status_->accessibleName = "Port must be between 1 and 65535.";
        return;
    }

    core::ProfileRecord rec;
    rec.kind = (prof_kind_ && prof_kind_->currentIndex() == 1U)
        ? core::ProfileKind::Imap
        : core::ProfileKind::Smtp;
    rec.label = trimAscii(prof_label_ ? prof_label_->text() : std::string{});
    if (rec.label.empty()) {
        rec.label = host;
    }
    rec.host = host;
    rec.port = static_cast<uint16_t>(port_val);
    rec.tls_mode = (prof_tls_ && prof_tls_->currentIndex() == 1U)
        ? core::TlsMode::ImplicitTls
        : core::TlsMode::StartTls;
    rec.username = trimAscii(prof_username_ ? prof_username_->text() : std::string{});
    rec.rate_preset = (prof_rate_ && prof_rate_->currentIndex() == 1U) ? "dedicated" : "consumer";

    std::optional<std::string_view> secret_opt;
    if (prof_password_ && !prof_password_->secretEmpty()) {
        secret_opt = prof_password_->secretView();
    }

    std::string err;
    if (editing_profile_id_.has_value()) {
        rec.id = *editing_profile_id_;
        if (const auto existing = engine_->getProfile(rec.id); existing.has_value()) {
            rec.secret_ref = existing->secret_ref;
            rec.canary_verified_at = existing->canary_verified_at;
        }
        if (!engine_->updateProfile(rec, secret_opt, &err)) {
            if (prof_status_) {
                prof_status_->accessibleName = "Update failed: " + toSafeAsciiLine(err, 80U);
            }
            return;
        }
        if (prof_password_) prof_password_->clearSecret();
        if (prof_status_) {
            prof_status_->accessibleName = "Updated profile #" + std::to_string(rec.id) + ".";
        }
    } else {
        const auto new_id = engine_->saveProfile(rec, secret_opt, &err);
        if (!new_id.has_value()) {
            if (prof_status_) {
                prof_status_->accessibleName = "Save failed: " + toSafeAsciiLine(err, 80U);
            }
            return;
        }
        editing_profile_id_ = *new_id;
        if (prof_password_) prof_password_->clearSecret();
        if (prof_status_) {
            prof_status_->accessibleName = "Saved profile #" + std::to_string(*new_id) + ".";
        }
    }

    cached_profiles_ = engine_->listProfiles();
    rebuildProfileSelector();
    refreshAutomationStatus();
    profilesChanged.emit();
    autoSendEligibilityChanged.emit(engine_->canEnableAutoSend(resolveActiveSmtpProfileId()));
    statusMessage.emit("Profile saved.");
}

void SettingsDialog::onDeleteProfile() {
    if (!engine_ || !editing_profile_id_.has_value()) {
        if (prof_status_) prof_status_->accessibleName = "Select an existing profile to delete.";
        return;
    }
    std::string err;
    const int64_t target_id = *editing_profile_id_;
    if (!engine_->deleteProfile(target_id, &err)) {
        if (prof_status_) {
            prof_status_->accessibleName = "Delete failed: " + toSafeAsciiLine(err, 80U);
        }
        return;
    }
    clearProfileForm();
    cached_profiles_ = engine_->listProfiles();
    rebuildProfileSelector();
    refreshAutomationStatus();
    profilesChanged.emit();
    if (prof_status_) {
        prof_status_->accessibleName = "Deleted profile #" + std::to_string(target_id) + ".";
    }
    statusMessage.emit("Profile deleted.");
}

void SettingsDialog::onAddIdentity() {
    if (!engine_) {
        return;
    }
    const std::string email = core::toLowerAscii(trimAscii(id_email_ ? id_email_->text() : std::string{}));
    if (email.empty() || email.find('@') == std::string::npos) {
        if (mh_status_) mh_status_->accessibleName = "Enter a valid identity email address.";
        return;
    }
    core::UserIdentityRecord rec;
    rec.email_lower = email;
    rec.display_name = trimAscii(id_name_ ? id_name_->text() : std::string{});

    std::string err;
    const auto id = engine_->addUserIdentity(rec, &err);
    if (!id.has_value()) {
        if (mh_status_) mh_status_->accessibleName = "Add identity failed: " + toSafeAsciiLine(err, 80U);
        return;
    }
    if (id_email_) id_email_->setText("");
    if (id_name_) id_name_->setText("");
    refreshMailhostsAndIdentitiesSummary();
    if (mh_status_) mh_status_->accessibleName = "Added identity: " + toSafeAsciiLine(email, 64U);
    statusMessage.emit("User identity added.");
}

void SettingsDialog::onAddMailhost() {
    if (!engine_) {
        return;
    }
    const auto tokens = splitCsv(mh_targets_ ? mh_targets_->text() : std::string{});
    if (tokens.empty()) {
        if (mh_status_) mh_status_->accessibleName = "Enter at least one trusted domain or CIDR.";
        return;
    }

    core::MailhostRecord mh;
    mh.kind = (mh_kind_ && mh_kind_->currentIndex() == 1U)
        ? core::MailhostKind::TrustedForwarder
        : core::MailhostKind::DirectIngress;
    mh.label = trimAscii(mh_label_ ? mh_label_->text() : std::string{});
    if (mh.label.empty()) {
        mh.label = tokens.front();
    }
    for (const auto& tok : tokens) {
        if (tok.find('/') != std::string::npos) {
            mh.trusted_cidrs.push_back(tok);
        } else {
            mh.trusted_domains.push_back(core::toLowerAscii(tok));
        }
    }

    std::string err;
    const auto id = engine_->addMailhost(mh, &err);
    if (!id.has_value()) {
        if (mh_status_) mh_status_->accessibleName = "Add mailhost failed: " + toSafeAsciiLine(err, 80U);
        return;
    }
    if (mh_label_) mh_label_->setText("");
    if (mh_targets_) mh_targets_->setText("");
    refreshMailhostsAndIdentitiesSummary();
    refreshAutomationStatus();
    autoSendEligibilityChanged.emit(engine_->canEnableAutoSend());
    if (mh_status_) mh_status_->accessibleName = "Added mailhost #" + std::to_string(*id) + ".";
    statusMessage.emit("Trusted mailhost added.");
}

void SettingsDialog::onAutoCalibrate() {
    if (!engine_) {
        return;
    }
    const std::string dir = trimAscii(cal_dir_ ? cal_dir_->text() : std::string{});
    if (dir.empty() || dir.find('\0') != dir.npos || !core::isValidUtf8(dir)) {
        if (mh_status_) mh_status_->accessibleName = "Enter a sample directory path first.";
        return;
    }
    const auto res = engine_->calibrateMailhostsFromDir(core::utf8ToPath(dir), true);
    refreshMailhostsAndIdentitiesSummary();
    refreshAutomationStatus();
    autoSendEligibilityChanged.emit(engine_->canEnableAutoSend());
    if (mh_status_) {
        if (res.ok) {
            mh_status_->accessibleName =
                "Calibrated mailhost from " + std::to_string(res.sample_count) + " samples.";
        } else {
            mh_status_->accessibleName = "Calibration failed: " + toSafeAsciiLine(res.error, 80U);
        }
    }
}

void SettingsDialog::refreshMailhostsAndIdentitiesSummary() {
    if (!engine_) {
        return;
    }
    const auto ids = engine_->listUserIdentities();
    if (id_summary_) {
        if (ids.empty()) {
            id_summary_->accessibleName = "Configured identities: none";
        } else {
            std::string s = "Configured identities (" + std::to_string(ids.size()) + "): ";
            for (std::size_t i = 0; i < ids.size() && i < 4U; ++i) {
                if (i > 0U) s += ", ";
                s += toSafeAsciiLine(ids[i].email_lower, 40U);
            }
            if (ids.size() > 4U) s += " and " + std::to_string(ids.size() - 4U) + " more";
            id_summary_->accessibleName = std::move(s);
        }
    }

    const auto mhs = engine_->listMailhosts();
    if (mh_summary_) {
        if (mhs.empty()) {
            mh_summary_->accessibleName = "Configured mailhosts: none";
        } else {
            std::string s = "Configured mailhosts (" + std::to_string(mhs.size()) + "): ";
            for (std::size_t i = 0; i < mhs.size() && i < 4U; ++i) {
                if (i > 0U) s += ", ";
                s += toSafeAsciiLine(mhs[i].label, 32U) + " [" +
                     std::string(core::toString(mhs[i].kind)) + "]";
            }
            if (mhs.size() > 4U) s += " and " + std::to_string(mhs.size() - 4U) + " more";
            mh_summary_->accessibleName = std::move(s);
        }
    }
}

int64_t SettingsDialog::resolveActiveSmtpProfileId() const {
    if (editing_profile_id_.has_value()) {
        for (const auto& p : cached_profiles_) {
            if (p.id == *editing_profile_id_ && p.kind == core::ProfileKind::Smtp) {
                return p.id;
            }
        }
    }
    for (const auto& p : cached_profiles_) {
        if (p.kind == core::ProfileKind::Smtp) {
            return p.id;
        }
    }
    return 0;
}

void SettingsDialog::onSendCanary() {
    if (!engine_) {
        return;
    }
    const int64_t pid = resolveActiveSmtpProfileId();
    if (pid <= 0) {
        if (canary_status_) canary_status_->accessibleName = "Canary Gate: Save an SMTP profile first.";
        return;
    }
    const std::string sender = trimAscii(canary_sender_ ? canary_sender_->text() : std::string{});
    const std::string target = trimAscii(canary_target_ ? canary_target_->text() : std::string{});
    if (sender.empty() || target.empty()) {
        if (canary_status_) {
            canary_status_->accessibleName = "Canary Gate: Enter both Sender and Test Mailbox.";
        }
        return;
    }
    send_canary_btn_->setLoading(true);
    if (canary_status_) {
        canary_status_->accessibleName = "Canary Gate: Sending benign probe";
    }

    nuski::WeakRef<SettingsDialog> weak_self(*this);
    std::optional<nuski::EventLoop::Poster> poster;
    if (loop_ != nullptr) {
        poster.emplace(loop_->poster());
    }

    engine_->sendCanaryChallengeAsync(
        pid,
        sender,
        target,
        [weak_self, poster](bool ok, std::string /*token*/, dispatch::SmtpSendResult /*res*/, std::string err) mutable {
            auto apply = [weak_self, ok, err = std::move(err)]() {
                weak_self.invoke([ok, &err](SettingsDialog& self) {
                    self.send_canary_btn_->setLoading(false);
                    if (self.canary_status_) {
                        self.canary_status_->accessibleName = ok
                            ? "Canary sent. Paste the received challenge token and click Confirm Canary."
                            : ("Canary send failed: " + toSafeAsciiLine(err, 80U));
                    }
                    self.statusMessage.emit(ok ? "Canary probe sent." : "Canary probe failed.");
                });
            };
            if (poster.has_value()) {
                (void)poster->post(std::move(apply));
            } else {
                apply();
            }
        });
}

void SettingsDialog::onConfirmCanary() {
    if (!engine_) {
        return;
    }
    const int64_t pid = resolveActiveSmtpProfileId();
    if (pid <= 0) {
        if (canary_status_) canary_status_->accessibleName = "Canary Gate: No SMTP profile configured.";
        return;
    }
    const std::string token = trimAscii(canary_token_ ? canary_token_->text() : std::string{});
    if (token.empty()) {
        if (canary_status_) canary_status_->accessibleName = "Canary Gate: Paste a challenge token first.";
        return;
    }
    const bool ok = engine_->confirmCanaryChallenge(pid, token);
    refreshAutomationStatus();
    autoSendEligibilityChanged.emit(engine_->canEnableAutoSend());
    if (!ok && canary_status_) {
        canary_status_->accessibleName = "Canary Gate: Token did not match pending challenge.";
    }
}

void SettingsDialog::onStartWatch() {
    if (!engine_) {
        return;
    }
    const std::string dir = trimAscii(watch_dir_ ? watch_dir_->text() : std::string{});
    if (dir.empty() || dir.find('\0') != dir.npos || !core::isValidUtf8(dir)) {
        if (watch_status_) watch_status_->accessibleName = "Watch Folder: Enter a directory path.";
        return;
    }
    std::string err;
    const auto path = core::utf8ToPath(dir);
    const bool ok = engine_->startWatchFolder(path, &err);
    if (watch_status_) {
        if (ok) {
            auto label = core::stripCrLf(core::pathToUtf8(path));
            label.resize(utf8ByteOffsetForIndex(label, 64U));
            watch_status_->accessibleName = "Watch Folder: Running on " + label;
        } else {
            watch_status_->accessibleName = "Watch Folder error: " + toSafeAsciiLine(err, 80U);
        }
    }
}

void SettingsDialog::onStopWatch() {
    if (!engine_) {
        return;
    }
    engine_->stopWatchFolder();
    if (watch_status_) {
        watch_status_->accessibleName = "Watch Folder: Stopped";
    }
}

void SettingsDialog::onApplyOpSec() {
    if (!engine_) {
        return;
    }
    const core::OpSecMode mode = (opsec_seg_ && opsec_seg_->currentIndex() == 1U)
        ? core::OpSecMode::Active
        : core::OpSecMode::Passive;
    const std::string proxy = trimAscii(proxy_edit_ ? proxy_edit_->text() : std::string{});
    if (!proxy.empty() && proxy.rfind("socks5h://", 0) != 0U) {
        if (auto_status_) {
            auto_status_->accessibleName = "Proxy URL must use socks5h:// (DNS over proxy) or be empty.";
        }
        return;
    }

    configured_proxy_url_ = proxy;
    engine_->setUnrollerProxyUrl(proxy);
    engine_->setOpSecMode(mode);
    opsecModeChanged.emit(mode);
    if (auto_status_) {
        auto_status_->accessibleName =
            std::string("OpSec: ") + (mode == core::OpSecMode::Active ? "Active" : "Passive") +
            (proxy.empty() ? " (direct)" : (" via " + toSafeAsciiLine(proxy, 48U)));
    }
    statusMessage.emit("OpSec settings applied.");
}

void SettingsDialog::refreshAutomationStatus() {
    if (!engine_) {
        return;
    }
    const auto st = engine_->status();
    configured_proxy_url_ = engine_->unrollerProxyUrl();
    if (proxy_edit_ && proxy_edit_->text() != configured_proxy_url_) {
        proxy_edit_->setText(configured_proxy_url_);
    }
    if (opsec_seg_) {
        opsec_seg_->select(st.opsec_mode == core::OpSecMode::Active ? 1U : 0U);
    }
    if (canary_status_) {
        canary_status_->accessibleName = engine_->canEnableAutoSend(resolveActiveSmtpProfileId())
            ? "Canary Gate: Verified (Auto-Send unlocked)"
            : "Canary Gate: Locked (requires DirectIngress mailhost + verified canary)";
    }
    if (watch_status_) {
        watch_status_->accessibleName = engine_->isWatchingFolder()
            ? "Watch Folder: Running"
            : "Watch Folder: Stopped";
    }
}

} // namespace spamsheriff::ui
